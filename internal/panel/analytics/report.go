package analytics

import (
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/billyriantono/dnsjos/internal/panel/db"
	"github.com/billyriantono/dnsjos/internal/panel/httpx"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

const maxRangeDays = 3660

type filter struct {
	from, to                  time.Time
	nodeID, kind, group, gkey string
	limit                     int
}

func parse(q url.Values, now time.Time) (f filter, err error) {
	f = filter{to: now.UTC().Truncate(24 * time.Hour), nodeID: q.Get("node_id"), kind: q.Get("kind"), limit: api.AnalyticsDefaultLimit}
	if s := q.Get("to"); s != "" {
		if f.to, err = time.Parse(time.DateOnly, s); err != nil {
			return f, errors.New("to: want YYYY-MM-DD")
		}
	}
	f.from = f.to.AddDate(0, 0, 1-api.AnalyticsDefaultDays)
	if s := q.Get("from"); s != "" {
		if f.from, err = time.Parse(time.DateOnly, s); err != nil {
			return f, errors.New("from: want YYYY-MM-DD")
		}
	}
	switch {
	case f.from.After(f.to):
		return f, errors.New("from must not be after to")
	case f.to.Sub(f.from) >= maxRangeDays*24*time.Hour:
		return f, fmt.Errorf("range: at most %d days", maxRangeDays)
	}
	if f.kind == "" {
		f.kind = api.AnalyticsQueried
	} else if !slices.Contains(api.AnalyticsKinds, f.kind) {
		return f, errors.New("kind: want one of " + strings.Join(api.AnalyticsKinds, ", "))
	}
	if s := q.Get("limit"); s != "" {
		if f.limit, err = strconv.Atoi(s); err != nil || f.limit < 1 || f.limit > api.AnalyticsMaxLimit {
			return f, fmt.Errorf("limit: want 1..%d", api.AnalyticsMaxLimit)
		}
	}
	f.group, f.gkey = q.Get("group"), q.Get("group_key")
	switch {
	case f.group == "" && f.gkey != "":
		return f, errors.New("group_key: needs group")
	case f.group == "":
	case f.kind != api.AnalyticsNXDomain && f.kind != api.AnalyticsServfail:
		return f, errors.New("group: only with kind nxdomain or servfail")
	case f.group == api.AnalyticsGroupPattern && f.kind != api.AnalyticsNXDomain:
		return f, errors.New("group pattern: only with kind nxdomain")
	case f.group != api.AnalyticsGroupDomain && f.group != api.AnalyticsGroupPattern:
		return f, errors.New("group: want domain or pattern")
	}
	return f, nil
}

func (s *svc) build(r *http.Request, f filter) (api.AnalyticsReport, error) {
	ctx := r.Context()
	rep := api.AnalyticsReport{From: f.from.Format(time.DateOnly), To: f.to.Format(time.DateOnly),
		ByQType: map[string]int64{}, ByRcode: map[string]int64{}, ByNode: []api.AnalyticsNode{},
		Events: []api.AnalyticsEvent{}, Top: []api.AnalyticsTopEntry{}}
	args := []any{rep.From, rep.To, f.nodeID}
	const node = " AND ($3 = '' OR node_id = nullif($3, '')::uuid)"

	idx := map[string]int{}
	for d := f.from; !d.After(f.to); d = d.AddDate(0, 0, 1) {
		idx[d.Format(time.DateOnly)] = len(rep.ByDay)
		rep.ByDay = append(rep.ByDay, api.AnalyticsDay{Day: d.Format(time.DateOnly), ByRcode: map[string]int64{}})
	}
	nodes := map[string]*api.AnalyticsNode{}
	rows, _ := s.d.Pool.Query(ctx, `SELECT t.day::text, t.node_id::text, coalesce(n.name, ''), t.total, t.by_qtype, t.by_rcode
		FROM analytics_daily_totals t LEFT JOIN nodes n ON n.id = t.node_id
		WHERE t.day BETWEEN $1::date AND $2::date AND ($3 = '' OR t.node_id = nullif($3, '')::uuid)`, args...)
	var day, id, name string
	var total int64
	var qt, rc map[string]int64
	_, err := pgx.ForEachRow(rows, []any{&day, &id, &name, &total, &qt, &rc}, func() error {
		i := idx[day]
		nd := nodes[id]
		if nd == nil {
			nd = &api.AnalyticsNode{NodeID: id, Name: cmp.Or(name, id), ByRcode: map[string]int64{}, ByDay: make([]int64, len(rep.ByDay))}
			nodes[id] = nd
		}
		rep.Total += total
		rep.ByDay[i].Total += total
		nd.Total += total
		nd.ByDay[i] += total
		if total > 0 {
			nd.Days++
		}
		for k, v := range qt {
			rep.ByQType[k] += v
		}
		for k, v := range rc {
			rep.ByRcode[k] += v
			rep.ByDay[i].ByRcode[k] += v
			nd.ByRcode[k] += v
		}
		qt, rc = nil, nil // Scan would merge into the previous row's maps
		return nil
	})
	if err != nil {
		return rep, err
	}
	for _, nd := range nodes {
		rep.ByNode = append(rep.ByNode, *nd)
	}
	slices.SortFunc(rep.ByNode, func(a, b api.AnalyticsNode) int {
		return cmp.Or(cmp.Compare(b.Total, a.Total), cmp.Compare(a.Name, b.Name))
	})

	rows, _ = s.d.Pool.Query(ctx, `SELECT day::text, sum(count)::bigint FROM blocked_daily
		WHERE day BETWEEN $1::date AND $2::date`+node+` GROUP BY day`, args...)
	if _, err = pgx.ForEachRow(rows, []any{&day, &total}, func() error {
		rep.ByDay[idx[day]].Blocked = total
		rep.Blocked += total
		return nil
	}); err != nil {
		return rep, err
	}
	// Node counters bucket by UTC minute while the days above are the agents' local days:
	// close enough for a ratio over whole days.
	if err = s.d.Pool.QueryRow(ctx, `SELECT coalesce(sum(cache_hits), 0)::bigint, coalesce(sum(cache_misses), 0)::bigint
		FROM metrics_minutely WHERE ts >= $1::date AND ts < $2::date + 1`+node, args...).Scan(&rep.CacheHits, &rep.CacheMisses); err != nil {
		return rep, err
	}
	if rep.Events, err = s.events(ctx, f); err != nil {
		return rep, err
	}

	base := rep.Total
	switch f.kind {
	case api.AnalyticsNXDomain, api.AnalyticsNXDomainClients:
		base = rep.ByRcode["NXDOMAIN"]
	case api.AnalyticsServfail:
		base = rep.ByRcode["SERVFAIL"]
	}
	if f.group != "" {
		return rep, s.groups(ctx, f, &rep, base)
	}
	rows, _ = s.d.Pool.Query(ctx, namesSelect+" GROUP BY t.name ORDER BY c DESC, t.name LIMIT $5", append(args, f.kind, f.limit)...)
	var e api.AnalyticsTopEntry
	_, err = pgx.ForEachRow(rows, []any{&e.Name, &e.Count, &e.Approximate}, func() error {
		e.Rank = len(rep.Top) + 1
		e.Share = share(e.Count, base)
		rep.Top = append(rep.Top, e)
		return nil
	})
	return rep, err
}

// namesSelect: $1 from, $2 to, $3 node ("" = all), $4 kind; one row per name (append GROUP BY).
const namesSelect = `
	SELECT t.name, sum(t.base + t.count)::bigint AS c, bool_or(t.error > 0 OR t.base_error > 0 OR coalesce(d.sampled, false))
	FROM analytics_top_daily t
	LEFT JOIN analytics_daily_totals d ON d.day = t.day AND d.node_id = t.node_id
	WHERE t.day BETWEEN $1::date AND $2::date AND ($3 = '' OR t.node_id = nullif($3, '')::uuid) AND t.kind = $4`

// share is count/base, capped at 1: Space-Saving can over-estimate.
func share(count, base int64) float64 {
	if base <= 0 {
		return 0
	}
	return min(1, float64(count)/float64(base))
}

// groups folds every stored name of the kind into rep.Groups (and, with group_key, that
// group's names into rep.Top).
// ponytail: classifies each stored name of the range per request; weeks take
// milliseconds, a year of NXDOMAIN names seconds. Store the group at ingest if that hurts.
func (s *svc) groups(ctx context.Context, f filter, rep *api.AnalyticsReport, base int64) error {
	type grp struct {
		api.AnalyticsGroup
		top []api.AnalyticsTopEntry // its largest names, at most 3
	}
	by := map[string]*grp{}
	rows, _ := s.d.Pool.Query(ctx, namesSelect+" GROUP BY t.name", rep.From, rep.To, f.nodeID, f.kind)
	var e api.AnalyticsTopEntry
	_, err := pgx.ForEachRow(rows, []any{&e.Name, &e.Count, &e.Approximate}, func() error {
		rep.Itemised += e.Count
		key := groupOf(f.group, e.Name)
		g := by[key]
		if g == nil {
			g = &grp{AnalyticsGroup: api.AnalyticsGroup{Key: key}}
			by[key] = g
		}
		g.Names++
		g.Count += e.Count
		g.Approximate = g.Approximate || e.Approximate
		if g.top = append(g.top, e); len(g.top) > 3 {
			slices.SortFunc(g.top, byCount)
			g.top = g.top[:3]
		}
		if key == f.gkey {
			rep.Top = append(rep.Top, e)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, g := range by {
		slices.SortFunc(g.top, byCount)
		g.Examples = []string{}
		for _, t := range g.top {
			g.Examples = append(g.Examples, t.Name)
		}
		g.Share = share(g.Count, base)
		rep.Groups = append(rep.Groups, g.AnalyticsGroup)
	}
	slices.SortFunc(rep.Groups, func(a, b api.AnalyticsGroup) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Key, b.Key))
	})
	rep.GroupsTotal = len(rep.Groups)
	rep.Groups = rep.Groups[:min(len(rep.Groups), f.limit)]
	slices.SortFunc(rep.Top, byCount)
	rep.Top = rep.Top[:min(len(rep.Top), f.limit)]
	for i := range rep.Top {
		rep.Top[i].Rank, rep.Top[i].Share = i+1, share(rep.Top[i].Count, base)
	}
	return nil
}

func byCount(a, b api.AnalyticsTopEntry) int {
	return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
}

// eventActions are the audited changes that can move the analytics numbers.
var eventActions = []string{"config_version.publish", "upgrade.create", "node.enroll", "node.delete", "node.command",
	"blocklist.source.create", "blocklist.source.update", "blocklist.source.delete",
	"blocklist.rpz.create", "blocklist.rpz.update", "blocklist.rpz.delete", "recursor.enroll", "recursor.delete"}

// events lists the range's changes. The window is a day wider on each side because the
// range is in the agents' local days; the page places each event on its local day.
func (s *svc) events(ctx context.Context, f filter) ([]api.AnalyticsEvent, error) {
	rows, _ := s.d.Pool.Query(ctx, `SELECT at, action, target_type, target_id, details FROM audit_log
		WHERE at >= $1::date - 1 AND at < $2::date + 2 AND action = ANY($3) ORDER BY at, id LIMIT 200`,
		f.from.Format(time.DateOnly), f.to.Format(time.DateOnly), eventActions)
	out := []api.AnalyticsEvent{}
	var ev api.AnalyticsEvent
	var ttype, tid string
	var d map[string]any
	_, err := pgx.ForEachRow(rows, []any{&ev.At, &ev.Action, &ttype, &tid, &d}, func() error {
		ev.NodeID = ""
		if ttype == "node" {
			ev.NodeID = tid
		}
		ids, _ := d["node_ids"].([]any)
		if f.nodeID != "" && (ev.NodeID != "" && ev.NodeID != f.nodeID || len(ids) > 0 && !slices.Contains(ids, any(f.nodeID))) {
			d = nil
			return nil
		}
		ev.Label, d = eventLabel(ev.Action, d), nil
		out = append(out, ev)
		return nil
	})
	return out, err
}

func eventLabel(action string, d map[string]any) string {
	str := func(k string) string { v, _ := d[k].(string); return v }
	quoted := func(what, k, verb string) string {
		if n := str(k); n != "" {
			return fmt.Sprintf("%s %q %s", what, n, verb)
		}
		return what + " " + verb
	}
	verb := map[string]string{"create": "added", "update": "changed", "delete": "removed", "enroll": "added"}
	kind := action[strings.LastIndexByte(action, '.')+1:]
	switch action {
	case "config_version.publish":
		if v, ok := d["version"].(float64); ok {
			return fmt.Sprintf("Config v%d published", int(v))
		}
		return "Config published"
	case "upgrade.create":
		return strings.TrimSpace(cmp.Or(str("kind"), "node") + " upgrade to " + str("target_version"))
	case "node.command":
		return "Node command " + strings.ReplaceAll(cmp.Or(str("type"), "sent"), "_", " ")
	case "node.enroll", "node.delete":
		return quoted("Node", "name", verb[kind])
	case "recursor.enroll", "recursor.delete":
		return quoted("Recursor", "name", verb[kind])
	case "blocklist.rpz.create", "blocklist.rpz.update", "blocklist.rpz.delete":
		return quoted("RPZ", "name", verb[kind])
	}
	return quoted("Blocklist source", "name", verb[kind])
}

func (s *svc) handle(w http.ResponseWriter, r *http.Request) (f filter, rep api.AnalyticsReport, ok bool) {
	f, err := parse(r.URL.Query(), time.Now())
	if err != nil {
		httpx.BadRequest(w, err.Error())
		return f, rep, false
	}
	if rep, err = s.build(r, f); err != nil {
		if db.IsInvalidInput(err) {
			httpx.BadRequest(w, "invalid node_id")
		} else {
			httpx.WriteDBError(w, r, err)
		}
		return f, rep, false
	}
	return f, rep, true
}

func (s *svc) report(w http.ResponseWriter, r *http.Request) {
	if _, rep, ok := s.handle(w, r); ok {
		httpx.WriteJSON(w, http.StatusOK, rep)
	}
}

func (s *svc) csv(w http.ResponseWriter, r *http.Request) {
	f, rep, ok := s.handle(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="analytics-%s%s-%s_%s.csv"`, f.kind, csvGroup(f), rep.From, rep.To))
	cw := csv.NewWriter(w)
	if f.group != "" && f.gkey == "" {
		cw.Write([]string{"group", "names", "count", "share", "approximate", "examples"})
		for _, g := range rep.Groups {
			cw.Write([]string{httpx.CSVCell(g.Key), strconv.Itoa(g.Names), strconv.FormatInt(g.Count, 10),
				strconv.FormatFloat(g.Share, 'f', 6, 64), strconv.FormatBool(g.Approximate), httpx.CSVCell(strings.Join(g.Examples, " "))})
		}
		cw.Flush()
		return
	}
	cw.Write([]string{"rank", "name", "count", "share", "approximate"})
	for _, e := range rep.Top {
		cw.Write([]string{strconv.Itoa(e.Rank), httpx.CSVCell(e.Name), strconv.FormatInt(e.Count, 10),
			strconv.FormatFloat(e.Share, 'f', 6, 64), strconv.FormatBool(e.Approximate)})
	}
	cw.Flush()
}

// csvGroup names a grouped export: "-by-pattern", "-pattern-random".
func csvGroup(f filter) string {
	switch {
	case f.group == "":
		return ""
	case f.gkey == "":
		return "-by-" + f.group
	}
	return "-" + f.group + "-" + strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, f.gkey)
}

// name serves GET /api/v1/analytics/name: one name's days and nodes.
func (s *svc) name(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := parse(q, time.Now())
	n := normName(q.Get("name"))
	switch {
	case err != nil:
		httpx.BadRequest(w, err.Error())
		return
	case q.Get("name") == "" || len(n) > 255:
		httpx.BadRequest(w, "name: required, at most 255 bytes")
		return
	}
	rep := api.AnalyticsNameReport{Name: n, Kind: f.kind, From: f.from.Format(time.DateOnly), To: f.to.Format(time.DateOnly),
		ByDay: []api.AnalyticsNameDay{}, ByNode: []api.AnalyticsNameNode{}}
	idx := map[string]int{}
	for d := f.from; !d.After(f.to); d = d.AddDate(0, 0, 1) {
		idx[d.Format(time.DateOnly)] = len(rep.ByDay)
		rep.ByDay = append(rep.ByDay, api.AnalyticsNameDay{Day: d.Format(time.DateOnly)})
	}
	nodes := map[string]*api.AnalyticsNameNode{}
	rows, _ := s.d.Pool.Query(r.Context(), `
		SELECT t.day::text, t.node_id::text, coalesce(n.name, ''), (t.base + t.count)::bigint,
		       t.error > 0 OR t.base_error > 0 OR coalesce(d.sampled, false)
		FROM analytics_top_daily t
		LEFT JOIN nodes n ON n.id = t.node_id
		LEFT JOIN analytics_daily_totals d ON d.day = t.day AND d.node_id = t.node_id
		WHERE t.day BETWEEN $1::date AND $2::date AND ($3 = '' OR t.node_id = nullif($3, '')::uuid)
		  AND t.kind = $4 AND t.name = $5`, rep.From, rep.To, f.nodeID, f.kind, n)
	var day, id, name string
	var c int64
	var approx bool
	_, err = pgx.ForEachRow(rows, []any{&day, &id, &name, &c, &approx}, func() error {
		rep.ByDay[idx[day]].Count += c
		rep.Total += c
		rep.Approximate = rep.Approximate || approx
		if nodes[id] == nil {
			nodes[id] = &api.AnalyticsNameNode{NodeID: id, Name: cmp.Or(name, id)}
		}
		nodes[id].Count += c
		return nil
	})
	if err != nil {
		if db.IsInvalidInput(err) {
			httpx.BadRequest(w, "invalid node_id")
		} else {
			httpx.WriteDBError(w, r, err)
		}
		return
	}
	for _, nd := range nodes {
		rep.ByNode = append(rep.ByNode, *nd)
	}
	slices.SortFunc(rep.ByNode, func(a, b api.AnalyticsNameNode) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
	httpx.WriteJSON(w, http.StatusOK, rep)
}
