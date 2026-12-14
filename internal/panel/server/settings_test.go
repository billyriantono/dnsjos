package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/billyriantono/dnsjos/internal/panel/app"
	"github.com/billyriantono/dnsjos/internal/panel/db/dbtest"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

// Turning client tracking off deletes the stored client addresses, and only those.
func TestSettingsClientTrackingOff(t *testing.T) {
	pool := dbtest.New(t, "server")
	ctx := context.Background()
	d := &app.Deps{Pool: pool, Log: slog.New(slog.DiscardHandler), Settings: app.NewSettings(pool, "")}
	if err := d.Settings.Load(ctx); err != nil {
		t.Fatal(err)
	}
	cookie := app.NewToken()
	if _, err := pool.Exec(ctx, `WITH u AS (INSERT INTO users (email, password_hash, role) VALUES ('a@example.com', 'x', 'admin') RETURNING id),
		s AS (INSERT INTO sessions (id_hash, user_id, expires_at) SELECT $1, id, now() + interval '1 hour' FROM u),
		n AS (INSERT INTO nodes (name) VALUES ('ns1') RETURNING id)
		INSERT INTO analytics_top_daily (day, node_id, kind, name, count, error)
		SELECT current_date, n.id, k, 'x', 1, 0 FROM n, unnest(ARRAY['nxdomain_clients', 'nxdomain']) k`, app.HashToken(cookie)); err != nil {
		t.Fatal(err)
	}
	r := app.NewRouter(d)
	registerSettings(r, d)
	put := func(body string) api.Settings {
		t.Helper()
		req := httptest.NewRequest("PUT", "/api/v1/settings", strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: app.SessionCookie, Value: cookie})
		req.Header.Set("X-Requested-With", "dnsjos")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var s api.Settings
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &s) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return s
	}
	rows := func() (clients, names int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE kind = 'nxdomain_clients'), count(*) FILTER (WHERE kind = 'nxdomain')
			FROM analytics_top_daily`).Scan(&clients, &names); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !d.Settings.Get().AnalyticsClientTracking {
		t.Fatal("client tracking should default to on")
	}
	if s := put(`{"metrics_retention_days": 40}`); !s.AnalyticsClientTracking {
		t.Fatal("other settings must not turn it off")
	}
	if c, n := rows(); c != 1 || n != 1 {
		t.Fatalf("kept while on: %d %d", c, n)
	}
	if s := put(`{"analytics_client_tracking": false}`); s.AnalyticsClientTracking || s.MetricsRetentionDays != 40 {
		t.Fatalf("%+v", s)
	}
	if c, n := rows(); c != 0 || n != 1 {
		t.Fatalf("after off: clients %d, names %d", c, n)
	}
}
