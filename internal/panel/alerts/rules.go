package alerts

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/billyriantono/dnsjos/internal/panel/db"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

// Rules (api.Alert.Rule).
const (
	ruleNodeOffline      = "node_offline"
	ruleNodeDegraded     = "node_degraded"
	ruleRecursorOffline  = "recursor_offline"
	ruleRecursorDegraded = "recursor_degraded"
	ruleBuildFailed      = "build_failed"
	ruleBuildStuck       = "build_stuck"
	ruleRPZSync          = "rpz_sync"
	ruleBlockedDrop      = "blocked_drop"
	ruleTrafficDrop      = "traffic_drop"
	ruleNXDomainHigh     = "nxdomain_high"
	ruleServfailHigh     = "servfail_high"
	ruleBackupFailed     = "backup_failed"
)

// holdFor is how long a condition must last before it is announced; brief blips (a
// dnsdist restart during an apply, one failed RPZ attempt) resolve unannounced.
var holdFor = map[string]time.Duration{
	ruleNodeOffline:      2 * time.Minute,
	ruleNodeDegraded:     5 * time.Minute,
	ruleRecursorOffline:  2 * time.Minute,
	ruleRecursorDegraded: 5 * time.Minute,
	ruleRPZSync:          20 * time.Minute, // two failed attempts at the default 15 min interval
	ruleTrafficDrop:      10 * time.Minute,
	ruleNXDomainHigh:     10 * time.Minute,
	ruleServfailHigh:     10 * time.Minute,
}

// Thresholds. An open alert is held at the lower "hold" value so a reading that wobbles
// around the line does not fire and resolve over and over.
const (
	buildStuckAfter  = time.Hour
	backupStaleAfter = 26 * time.Hour // a daily backup, with slack

	blockedDropFire, blockedDropHold = 0.5, 0.6 // yesterday below this share of the 7-day median
	blockedMinDaily                  = 1000     // median blocked per day below this: too quiet to judge

	trafficMinHourly                 = 600 // queries per hour below this: too quiet to judge
	trafficDropFire, trafficDropHold = 0.5, 0.6
	nxHighFire, nxHighHold           = 0.25, 0.20 // NXDOMAIN share of queries
	nxJumpFire, nxJumpHold           = 0.15, 0.10 // NXDOMAIN share above the usual one
	sfHighFire, sfHighHold           = 0.05, 0.03 // SERVFAIL share of queries
)

type key struct{ rule, subject string }

// finding is a condition a rule sees now.
type finding struct {
	key
	severity, summary string
}

// evaluate runs every rule against the database as of now; open holds the alerts that are
// currently open (for the hold thresholds).
func evaluate(ctx context.Context, q db.Querier, now time.Time, open map[key]bool) ([]finding, error) {
	var out []finding
	for _, r := range []func(context.Context, db.Querier, time.Time, map[key]bool) ([]finding, error){
		hosts, builds, rpz, blocked, traffic, backups,
	} {
		fs, err := r(ctx, q, now, open)
		if err != nil {
			return nil, err
		}
		out = append(out, fs...)
	}
	return out, nil
}

func hosts(ctx context.Context, q db.Querier, _ time.Time, _ map[key]bool) ([]finding, error) {
	var out []finding
	for _, t := range []struct{ table, label, offline, degraded, why string }{
		{"nodes", "Node", ruleNodeOffline, ruleNodeDegraded, "dnsdist is down or a backend is down"},
		{"recursors", "Recursor", ruleRecursorOffline, ruleRecursorDegraded, "the resolver or its test lookup fails"},
	} {
		rows, err := q.Query(ctx, `SELECT id::text, name, status, last_error FROM `+t.table+`
			WHERE deleted_at IS NULL AND status IN ('offline', 'degraded')`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, name, status, lastErr string
			if err := rows.Scan(&id, &name, &status, &lastErr); err != nil {
				rows.Close()
				return nil, err
			}
			if status == api.NodeOffline {
				out = append(out, finding{key{t.offline, id}, api.AlertCritical, fmt.Sprintf("%s %s is offline", t.label, name)})
				continue
			}
			why := cmp.Or(clip(lastErr, 200), t.why)
			out = append(out, finding{key{t.degraded, id}, api.AlertWarning, fmt.Sprintf("%s %s is degraded: %s", t.label, name, why)})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func builds(ctx context.Context, q db.Querier, now time.Time, _ map[key]bool) ([]finding, error) {
	var out []finding
	// The latest finished build of each scope (global or one profile) failed.
	rows, err := q.Query(ctx, `SELECT * FROM (
		SELECT DISTINCT ON (b.profile_id) coalesce(b.profile_id::text, ''), b.id, b.status, b.error, coalesce(p.name, '')
		FROM blocklist_builds b LEFT JOIN config_profiles p ON p.id = b.profile_id
		WHERE b.status IN ('ok', 'failed') ORDER BY b.profile_id, b.id DESC) last WHERE status = 'failed'`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var scope, status, msg, profile string
		var id int64
		if err := rows.Scan(&scope, &id, &status, &msg, &profile); err != nil {
			rows.Close()
			return nil, err
		}
		s := fmt.Sprintf("Blocklist build #%d failed", id)
		if profile != "" {
			s += fmt.Sprintf(" (profile %s)", profile)
		}
		if msg != "" {
			s += ": " + clip(msg, 200)
		}
		out = append(out, finding{key{ruleBuildFailed, scope}, api.AlertWarning, s})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `SELECT id FROM blocklist_builds WHERE status = 'running' AND started_at < $1`, now.Add(-buildStuckAfter))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, finding{key{ruleBuildStuck, strconv.FormatInt(id, 10)}, api.AlertWarning,
			fmt.Sprintf("Blocklist build #%d has been running for over an hour", id)})
	}
	return out, rows.Err()
}

func rpz(ctx context.Context, q db.Querier, _ time.Time, _ map[key]bool) ([]finding, error) {
	rows, err := q.Query(ctx, `SELECT u.id::text, u.name, u.last_error FROM rpz_upstreams u
		JOIN blocklist_sources s ON s.id = u.source_id WHERE s.enabled AND u.last_error <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []finding
	for rows.Next() {
		var id, name, msg string
		if err := rows.Scan(&id, &name, &msg); err != nil {
			return nil, err
		}
		out = append(out, finding{key{ruleRPZSync, id}, api.AlertWarning, fmt.Sprintf("RPZ upstream %s does not sync: %s", name, clip(msg, 200))})
	}
	return out, rows.Err()
}

// blocked compares the last complete day with the median of the 7 days before. Days are
// the agents' local days: "today" is the newest day the nodes report, not the panel's.
func blocked(ctx context.Context, q db.Querier, _ time.Time, open map[key]bool) ([]finding, error) {
	var day *time.Time
	var n int64
	var median *float64
	var baseDays int
	if err := q.QueryRow(ctx, `WITH t AS (SELECT coalesce((SELECT max(day) FROM analytics_daily_totals),
			(SELECT max(day) FROM blocked_daily)) AS today),
		d AS (SELECT day, sum(count) AS n FROM blocked_daily, t WHERE day BETWEEN t.today - 8 AND t.today - 1 GROUP BY day)
		SELECT (SELECT today - 1 FROM t),
			coalesce((SELECT d.n FROM d, t WHERE d.day = t.today - 1), 0),
			(SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY d.n) FROM d, t WHERE d.day < t.today - 1),
			(SELECT count(*) FROM d, t WHERE d.day < t.today - 1)`).Scan(&day, &n, &median, &baseDays); err != nil {
		return nil, err
	}
	if day == nil || median == nil || baseDays < 4 || *median < blockedMinDaily {
		return nil, nil
	}
	k := key{ruleBlockedDrop, ""}
	if float64(n) >= *median*pick(open[k], blockedDropHold, blockedDropFire) {
		return nil, nil
	}
	return []finding{{k, api.AlertCritical, fmt.Sprintf("Blocked answers fell to %s on %s (usually about %s a day): check the blocklist build and the nodes",
		count(n), day.Format("2 Jan"), count(int64(*median)))}}, nil
}

// traffic compares each node's last hour with the same hour yesterday and a week ago
// (node counters, per minute so gaps do not count as zero traffic).
func traffic(ctx context.Context, q db.Querier, now time.Time, open map[key]bool) ([]finding, error) {
	rows, err := q.Query(ctx, `SELECT n.id::text, n.name,
			coalesce(sum(m.queries) FILTER (WHERE m.ts > $1::timestamptz - interval '1 hour'), 0),
			coalesce(sum(m.nxdomain) FILTER (WHERE m.ts > $1::timestamptz - interval '1 hour'), 0),
			coalesce(sum(m.servfail) FILTER (WHERE m.ts > $1::timestamptz - interval '1 hour'), 0),
			count(*) FILTER (WHERE m.ts > $1::timestamptz - interval '1 hour'),
			coalesce(sum(m.queries) FILTER (WHERE m.ts <= $1::timestamptz - interval '1 hour'), 0),
			coalesce(sum(m.nxdomain) FILTER (WHERE m.ts <= $1::timestamptz - interval '1 hour'), 0),
			coalesce(sum(m.servfail) FILTER (WHERE m.ts <= $1::timestamptz - interval '1 hour'), 0),
			count(*) FILTER (WHERE m.ts <= $1::timestamptz - interval '1 hour')
		FROM nodes n JOIN metrics_minutely m ON m.node_id = n.id
		WHERE n.deleted_at IS NULL AND n.status IN ('online', 'degraded') AND m.ts <= $1::timestamptz
			AND (m.ts > $1::timestamptz - interval '1 hour'
				OR (m.ts > $1::timestamptz - interval '1 day 1 hour' AND m.ts <= $1::timestamptz - interval '1 day')
				OR (m.ts > $1::timestamptz - interval '7 days 1 hour' AND m.ts <= $1::timestamptz - interval '7 days'))
		GROUP BY n.id, n.name`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []finding
	for rows.Next() {
		var id, name string
		var qs, nx, sf, mins, bq, bnx, bsf, bmins int64
		if err := rows.Scan(&id, &name, &qs, &nx, &sf, &mins, &bq, &bnx, &bsf, &bmins); err != nil {
			return nil, err
		}
		if mins < 45 { // the node missed most of the hour: the offline rule speaks for it
			continue
		}
		hour := float64(qs) * 60 / float64(mins)
		var usual float64
		if bmins >= 45 {
			usual = float64(bq) * 60 / float64(bmins)
		}
		if k := (key{ruleTrafficDrop, id}); usual >= trafficMinHourly && hour < usual*pick(open[k], trafficDropHold, trafficDropFire) {
			out = append(out, finding{k, api.AlertWarning, fmt.Sprintf("Node %s traffic is down %d%% from usual for this hour (%s queries, usually %s)",
				name, int(100-hour*100/usual), count(int64(hour)), count(int64(usual)))})
		}
		if hour < trafficMinHourly {
			continue
		}
		share, base := float64(nx)/float64(qs), ratio(bnx, bq)
		if k := (key{ruleNXDomainHigh, id}); share >= pick(open[k], nxHighHold, nxHighFire) ||
			(bq > 0 && share-base >= pick(open[k], nxJumpHold, nxJumpFire)) {
			out = append(out, finding{k, api.AlertWarning, fmt.Sprintf("Node %s: NXDOMAIN is %s of queries in the last hour%s; see Analytics → NXDOMAIN by pattern",
				name, pct(share), usually(base, bq))})
		}
		share, base = float64(sf)/float64(qs), ratio(bsf, bq)
		if k := (key{ruleServfailHigh, id}); share >= pick(open[k], sfHighHold, sfHighFire) {
			out = append(out, finding{k, api.AlertWarning, fmt.Sprintf("Node %s: SERVFAIL is %s of queries in the last hour%s: check its upstreams",
				name, pct(share), usually(base, bq))})
		}
	}
	return out, rows.Err()
}

func pick(held bool, hold, fire float64) float64 {
	if held {
		return hold
	}
	return fire
}

func ratio(a, b int64) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// usually is " (usually 4.2%)", or "" without a baseline.
func usually(base float64, baseQueries int64) string {
	if baseQueries == 0 {
		return ""
	}
	return " (usually " + pct(base) + ")"
}

func pct(r float64) string {
	if r < 0.1 {
		return strconv.FormatFloat(r*100, 'f', 1, 64) + "%"
	}
	return strconv.Itoa(int(r*100+0.5)) + "%"
}

// count formats 1234 as "1,234" and larger numbers as "12.3K" / "4.5M".
func count(n int64) string {
	switch {
	case n >= 1_000_000:
		return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) + "M"
	case n >= 10_000:
		return strconv.FormatFloat(float64(n)/1e3, 'f', 1, 64) + "K"
	case n >= 1000:
		return fmt.Sprintf("%d,%03d", n/1000, n%1000)
	}
	return strconv.FormatInt(n, 10)
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// backups (SPEC §22), while scheduled backups are on: the latest attempt failed, or none
// succeeded for over a day.
func backups(ctx context.Context, q db.Querier, now time.Time, _ map[key]bool) ([]finding, error) {
	var status, msg string
	var lastOK *time.Time
	err := q.QueryRow(ctx, `SELECT b.status, b.error, (SELECT max(started_at) FROM backups WHERE status = 'ok')
		FROM backups b
		WHERE b.status <> 'running' AND coalesce((SELECT (value->>'enabled')::boolean FROM settings WHERE key = 'backup'), false)
		ORDER BY b.id DESC LIMIT 1`).Scan(&status, &msg, &lastOK)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k := key{ruleBackupFailed, ""}
	switch {
	case status == "failed":
		return []finding{{k, api.AlertCritical, "Database backup failed: " + clip(msg, 200)}}, nil
	case lastOK != nil && now.Sub(*lastOK) > backupStaleAfter:
		return []finding{{k, api.AlertCritical, fmt.Sprintf("No database backup for %s: check Settings → Database backups", duration(now.Sub(*lastOK)))}}, nil
	}
	return nil, nil
}
