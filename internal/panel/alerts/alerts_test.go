package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/billyriantono/dnsjos/internal/panel/app"
	"github.com/billyriantono/dnsjos/internal/panel/db/dbtest"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

func setup(t *testing.T) (*svc, *pgxpool.Pool) {
	pool := dbtest.New(t, "alerts")
	st := app.NewSettings(pool, "https://panel.test/")
	if err := st.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := &app.Deps{Pool: pool, Settings: st, Log: slog.New(slog.DiscardHandler)}
	return &svc{d: d, client: &http.Client{Timeout: 5 * time.Second}}, pool
}

func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
}

func id(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) string {
	t.Helper()
	var s string
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
	return s
}

func TestRules(t *testing.T) {
	_, pool := setup(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	off := id(t, pool, "INSERT INTO nodes (name, status) VALUES ('dns-off', 'offline') RETURNING id::text")
	deg := id(t, pool, "INSERT INTO nodes (name, status, last_error) VALUES ('dns-deg', 'degraded', 'apply: dnsdist check failed') RETURNING id::text")
	nx := id(t, pool, "INSERT INTO nodes (name, status) VALUES ('dns-nx', 'online') RETURNING id::text")
	quiet := id(t, pool, "INSERT INTO nodes (name, status) VALUES ('dns-quiet', 'online') RETURNING id::text")
	exec(t, pool, "INSERT INTO nodes (name, status, deleted_at) VALUES ('gone', 'offline', now())")
	rec := id(t, pool, "INSERT INTO recursors (name, kind, status) VALUES ('rec1', 'unbound', 'degraded') RETURNING id::text")
	prof := id(t, pool, "INSERT INTO config_profiles (name) VALUES ('isp') RETURNING id::text")

	// Global scope: ok then failed (alert). Profile scope: failed then ok (fine). One stuck.
	exec(t, pool, `INSERT INTO blocklist_builds (status, trigger, error, finished_at) VALUES
		('ok', 'schedule', '', now()), ('failed', 'schedule', 'source trustpositif: HTTP 503', now())`)
	exec(t, pool, `INSERT INTO blocklist_builds (status, trigger, profile_id, finished_at) VALUES ('failed', 'schedule', $1, now()), ('ok', 'schedule', $1, now())`, prof)
	stuck := id(t, pool, `INSERT INTO blocklist_builds (status, trigger, started_at) VALUES ('running', 'manual', $1) RETURNING id::text`, now.Add(-90*time.Minute))
	exec(t, pool, `INSERT INTO blocklist_builds (status, trigger, started_at) VALUES ('running', 'manual', $1)`, now.Add(-10*time.Minute))

	src := id(t, pool, "INSERT INTO blocklist_sources (name, kind) VALUES ('rpz a', 'rpz_domains') RETURNING id::text")
	up := id(t, pool, `INSERT INTO rpz_upstreams (name, upstream, zone, source_id, last_error) VALUES ('Komdigi', '192.0.2.1:53', 'rpz.example', $1, 'REFUSED') RETURNING id::text`, src)
	src2 := id(t, pool, "INSERT INTO blocklist_sources (name, kind, enabled) VALUES ('rpz b', 'rpz_domains', false) RETURNING id::text")
	exec(t, pool, `INSERT INTO rpz_upstreams (name, upstream, zone, source_id, last_error) VALUES ('Off', '192.0.2.2:53', 'rpz2.example', $1, 'timeout')`, src2)

	// Blocked: ~2,000 a day for a week, then 600 yesterday. "Today" = the newest analytics day.
	exec(t, pool, `INSERT INTO analytics_daily_totals (day, node_id, total) VALUES ('2026-12-14', $1, 5)`, nx)
	exec(t, pool, `INSERT INTO blocked_daily (day, node_id, qname, qtype, count)
		SELECT d::date, $1, 'x.example', 'A', CASE WHEN d::date = '2026-12-13' THEN 600 ELSE 2000 + extract(day FROM d)::int END
		FROM generate_series('2026-12-06'::date, '2026-12-13'::date, '1 day') d`, nx)

	// dns-nx: 1,200 queries an hour, 40% NXDOMAIN now, 2% usually. dns-quiet: 3,000 an hour
	// usually, 600 now (down 80%), 10% SERVFAIL.
	metrics := func(node string, from time.Time, perMin, nxPerMin, sfPerMin int) {
		exec(t, pool, `INSERT INTO metrics_minutely (node_id, ts, queries, nxdomain, servfail)
			SELECT $1, $2::timestamptz + make_interval(mins => m), $3, $4, $5 FROM generate_series(1, 60) m`, node, from, perMin, nxPerMin, sfPerMin)
	}
	for _, back := range []time.Duration{0, 24 * time.Hour, 7 * 24 * time.Hour} {
		start := now.Add(-back - time.Hour)
		if back == 0 {
			metrics(nx, start, 20, 8, 0)
			metrics(quiet, start, 10, 0, 1)
		} else {
			metrics(nx, start, 20, 0, 0)
			metrics(quiet, start, 50, 0, 0)
		}
	}
	exec(t, pool, "UPDATE metrics_minutely SET nxdomain = 1 WHERE node_id = $1 AND ts < $2 AND extract(minute FROM ts)::int % 50 = 0", nx, now.Add(-time.Hour))

	fs, err := evaluate(ctx, pool, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[key]finding{}
	for _, f := range fs {
		got[f.key] = f
	}
	want := map[key]string{
		{ruleNodeOffline, off}:      "Node dns-off is offline",
		{ruleNodeDegraded, deg}:     "Node dns-deg is degraded: apply: dnsdist check failed",
		{ruleRecursorDegraded, rec}: "Recursor rec1 is degraded: the resolver or its test lookup fails",
		{ruleBuildFailed, ""}:       "failed: source trustpositif: HTTP 503",
		{ruleBuildStuck, stuck}:     "has been running for over an hour",
		{ruleRPZSync, up}:           "RPZ upstream Komdigi does not sync: REFUSED",
		{ruleBlockedDrop, ""}:       "Blocked answers fell to 600 on 13 Dec (usually about 2,0",
		{ruleNXDomainHigh, nx}:      "Node dns-nx: NXDOMAIN is 40% of queries in the last hour (usually 0.2%)",
		{ruleTrafficDrop, quiet}:    "Node dns-quiet traffic is down 80% from usual for this hour (600 queries, usually 3,000)",
		{ruleServfailHigh, quiet}:   "Node dns-quiet: SERVFAIL is 10% of queries",
	}
	for k, sub := range want {
		if f, ok := got[k]; !ok || !strings.Contains(f.summary, sub) {
			t.Errorf("%v: got %q, want it to contain %q", k, f.summary, sub)
		}
		delete(got, k)
	}
	for k, f := range got {
		t.Errorf("unexpected %v: %s", k, f.summary)
	}

	// Held alerts use the lower thresholds: 12.5% NXDOMAIN (12 points over usual) keeps an
	// open alert and opens none.
	exec(t, pool, "UPDATE metrics_minutely SET nxdomain = 2 + extract(minute FROM ts)::int % 2 WHERE node_id = $1 AND ts > $2", nx, now.Add(-time.Hour))
	has := func(open map[key]bool) bool {
		fs, err := evaluate(ctx, pool, now, open)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(fs, func(f finding) bool { return f.key == key{ruleNXDomainHigh, nx} })
	}
	if has(nil) || !has(map[key]bool{{ruleNXDomainHigh, nx}: true}) {
		t.Error("hold threshold not applied")
	}
}

// fakeChannels records Telegram and webhook deliveries; fail makes both refuse.
type fakeChannels struct {
	mu   sync.Mutex
	msgs []string
	fail bool
}

func (f *fakeChannels) handler(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		http.Error(w, `{"ok":false,"description":"Bad Request: chat not found"}`, http.StatusBadRequest)
		return
	}
	var m struct{ Text, Status string }
	_ = json.Unmarshal(b, &m)
	f.msgs = append(f.msgs, r.URL.Path+" "+m.Status+" "+m.Text)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (f *fakeChannels) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.msgs
	f.msgs = nil
	return m
}

func TestLifecycle(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	fake := &fakeChannels{}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	old := telegramAPI
	telegramAPI = srv.URL
	defer func() { telegramAPI = old }()
	if err := saveChannels(ctx, pool, channels{Enabled: true, TelegramBotToken: "123456:" + strings.Repeat("A", 35), TelegramChatID: "-100", WebhookURL: srv.URL + "/hook"}); err != nil {
		t.Fatal(err)
	}

	node := id(t, pool, "INSERT INTO nodes (name, status) VALUES ('dns2', 'offline') RETURNING id::text")
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	tick := func(at time.Duration) {
		t.Helper()
		if err := s.tick(ctx, t0.Add(at)); err != nil {
			t.Fatal(err)
		}
	}
	tick(0)
	if m := fake.take(); len(m) != 0 {
		t.Fatalf("announced before the hold time: %q", m)
	}
	tick(3 * time.Minute)
	m := fake.take()
	if len(m) != 2 || !strings.HasPrefix(m[0], "/bot123456:") || !strings.Contains(m[0], "🔴 Node dns2 is offline\nhttps://panel.test/nodes/"+node) ||
		!strings.HasPrefix(m[1], "/hook firing 🔴 Node dns2 is offline") {
		t.Fatalf("firing: %q", m)
	}
	tick(4 * time.Minute)
	if m := fake.take(); len(m) != 0 {
		t.Fatalf("sent twice: %q", m)
	}

	// Back online: resolves once the condition has been gone for resolveAfter.
	exec(t, pool, "UPDATE nodes SET status = 'online'")
	tick(6 * time.Minute)
	if m := fake.take(); len(m) != 0 {
		t.Fatalf("resolved too early: %q", m)
	}
	fake.fail = true // the resolved message is retried until it goes out
	tick(10 * time.Minute)
	if m := fake.take(); len(m) != 0 {
		t.Fatalf("failing channels recorded: %q", m)
	}
	if s.lastErr == "" || !strings.Contains(s.lastErr, "chat not found") {
		t.Fatalf("lastErr: %q", s.lastErr)
	}
	fake.fail = false
	tick(11 * time.Minute)
	m = fake.take()
	if len(m) != 2 || !strings.Contains(m[0], "✅ Resolved after 4m: Node dns2 is offline") || !strings.Contains(m[1], "/hook resolved") {
		t.Fatalf("resolved: %q", m)
	}

	// A blip shorter than the hold time resolves without a word.
	exec(t, pool, "UPDATE nodes SET status = 'offline'")
	tick(20 * time.Minute)
	exec(t, pool, "UPDATE nodes SET status = 'online'")
	for at := 21; at <= 30; at++ {
		tick(time.Duration(at) * time.Minute)
	}
	if m := fake.take(); len(m) != 0 {
		t.Fatalf("blip announced: %q", m)
	}
	var open, resolved int
	if err := pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_notified_at IS NOT NULL) FROM alerts").Scan(&open, &resolved); err != nil || open != 0 || resolved != 2 {
		t.Fatalf("rows: open %d, resolved+notified %d, %v", open, resolved, err)
	}

	// Disabled: alerts are still tracked, nothing is sent.
	if err := saveChannels(ctx, pool, channels{TelegramBotToken: "123456:" + strings.Repeat("A", 35), TelegramChatID: "-100"}); err != nil {
		t.Fatal(err)
	}
	exec(t, pool, "UPDATE nodes SET status = 'offline'")
	tick(40 * time.Minute)
	tick(45 * time.Minute)
	if m := fake.take(); len(m) != 0 {
		t.Fatalf("sent while disabled: %q", m)
	}
	rec := httptest.NewRecorder()
	s.list(rec, httptest.NewRequest("GET", "/api/v1/alerts", nil))
	var list api.List[api.Alert]
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Items) != 3 || list.Items[0].State != api.AlertFiring ||
		list.Items[0].Link != "/nodes/"+node || list.Items[1].State != api.AlertResolved {
		t.Fatalf("list: %v %s", err, rec.Body)
	}
}

func TestChannelsAPI(t *testing.T) {
	s, pool := setup(t)
	token := "123456789:" + strings.Repeat("x", 35)
	put := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.putChannels(rec, httptest.NewRequest("PUT", "/api/v1/alerts/channels", strings.NewReader(body)))
		return rec
	}
	for _, bad := range []string{
		`{"enabled": true}`,
		`{"telegram_bot_token": "nope", "telegram_chat_id": "-1"}`,
		`{"telegram_bot_token": "` + token + `"}`,
		`{"telegram_bot_token": "` + token + `", "telegram_chat_id": "chat"}`,
		`{"webhook_url": "ftp://x"}`,
	} {
		if rec := put(bad); rec.Code != 400 {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}
	rec := put(`{"enabled": true, "telegram_bot_token": "` + token + `", "telegram_chat_id": "-1001234", "webhook_url": "https://hooks.example/services/SECRET"}`)
	var v api.AlertChannels
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 || !v.Enabled || !v.HasTelegramToken || !v.HasWebhook ||
		v.WebhookHost != "hooks.example" || v.TelegramChatID != "-1001234" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "SECRET") || strings.Contains(rec.Body.String(), token) {
		t.Fatalf("secret in response: %s", rec.Body)
	}
	var details string
	if err := pool.QueryRow(context.Background(), "SELECT details::text FROM audit_log WHERE action = 'alerts.channels.update'").Scan(&details); err != nil ||
		strings.Contains(details, "SECRET") || strings.Contains(details, token) {
		t.Fatalf("audit: %v %s", err, details)
	}

	// nil keeps, "" removes; removing every channel of an enabled config is refused.
	if rec := put(`{"webhook_url": ""}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"has_telegram_token":true`) || !strings.Contains(rec.Body.String(), `"has_webhook":false`) {
		t.Fatalf("remove webhook: %s", rec.Body)
	}
	if rec := put(`{"telegram_bot_token": "", "telegram_chat_id": ""}`); rec.Code != 400 {
		t.Fatalf("emptied while enabled: %d", rec.Code)
	}

	// Delivery errors never carry the token: here the Telegram API refuses connections.
	old := telegramAPI
	telegramAPI = "http://127.0.0.1:1"
	defer func() { telegramAPI = old }()
	rec = httptest.NewRecorder()
	s.test(rec, httptest.NewRequest("POST", "/api/v1/alerts/test", bytes.NewReader(nil)))
	var res []api.AlertTestResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || len(res) != 1 || res[0].OK || res[0].Error == "" || strings.Contains(res[0].Error, token) {
		t.Fatalf("test: %v %s", err, rec.Body)
	}
}

func TestBackupRule(t *testing.T) {
	_, pool := setup(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	got := func(at time.Time) string {
		t.Helper()
		fs, err := backups(ctx, pool, at, nil)
		if err != nil || len(fs) > 1 {
			t.Fatal(err, fs)
		}
		if len(fs) == 0 {
			return ""
		}
		return fs[0].summary
	}
	exec(t, pool, `INSERT INTO backups (status, trigger, started_at, error) VALUES ('ok', 'schedule', $1, ''), ('failed', 'schedule', $2, 'R2: HTTP 403 AccessDenied')`,
		now.Add(-3*time.Hour), now.Add(-time.Hour))
	if s := got(now); s != "" {
		t.Fatalf("backups off: %q", s)
	}
	exec(t, pool, `INSERT INTO settings (key, value) VALUES ('backup', '{"enabled": true}')`)
	if s := got(now); s != "Database backup failed: R2: HTTP 403 AccessDenied" {
		t.Fatalf("failed: %q", s)
	}
	exec(t, pool, `INSERT INTO backups (status, trigger, started_at) VALUES ('ok', 'schedule', $1), ('running', 'manual', $1)`, now)
	if s := got(now.Add(time.Hour)); s != "" {
		t.Fatalf("fine: %q", s)
	}
	if s := got(now.Add(27 * time.Hour)); s != "No database backup for 1d 3h: check Settings → Database backups" {
		t.Fatalf("stale: %q", s)
	}
}
