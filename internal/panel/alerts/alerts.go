// Package alerts evaluates health rules every minute and notifies Telegram and a webhook
// when an alert starts and when it ends (SPEC §21).
package alerts

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/billyriantono/dnsjos/internal/panel/app"
	"github.com/billyriantono/dnsjos/internal/panel/audit"
	"github.com/billyriantono/dnsjos/internal/panel/db"
	"github.com/billyriantono/dnsjos/internal/panel/httpx"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

const (
	// resolveAfter: a condition must be gone this long before its alert resolves.
	resolveAfter = 5 * time.Minute
	keepResolved = 90 * 24 * time.Hour
	shownFor     = 24 * time.Hour // resolved alerts in GET /alerts
)

type svc struct {
	d      *app.Deps
	client *http.Client

	mu       sync.Mutex
	lastSent *time.Time
	lastErr  string
}

func Register(r *app.Router, d *app.Deps) {
	// The env proxy is kept (cloned default transport); a stuck endpoint must not hold
	// the minute job, so there is an overall timeout.
	s := &svc{d: d, client: &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone(), Timeout: 10 * time.Second}}
	r.Viewer("GET /api/v1/alerts", s.list)
	r.Admin("GET /api/v1/alerts/channels", s.getChannels)
	r.Admin("PUT /api/v1/alerts/channels", s.putChannels)
	r.Admin("POST /api/v1/alerts/test", s.test)
	if d.Jobs != nil {
		d.Jobs.Every("alerts", time.Minute, func(ctx context.Context) error { return s.tick(ctx, time.Now()) })
	}
}

// tick evaluates the rules, opens, updates and resolves alerts, and sends what is due. A
// transaction-scoped advisory lock keeps a second panel instance from sending twice.
func (s *svc) tick(ctx context.Context, now time.Time) error {
	return pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		var mine bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('dnsjos.alerts'))").Scan(&mine); err != nil || !mine {
			return err
		}
		open := map[key]bool{}
		rows, err := tx.Query(ctx, "SELECT rule, subject FROM alerts WHERE resolved_at IS NULL")
		if err != nil {
			return err
		}
		for rows.Next() {
			var k key
			if err := rows.Scan(&k.rule, &k.subject); err != nil {
				rows.Close()
				return err
			}
			open[k] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		fs, err := evaluate(ctx, tx, now, open)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if _, err := tx.Exec(ctx, `INSERT INTO alerts (rule, subject, severity, summary, started_at, last_seen_at)
				VALUES ($1, $2, $3, $4, $5, $5)
				ON CONFLICT (rule, subject) WHERE resolved_at IS NULL
				DO UPDATE SET severity = EXCLUDED.severity, summary = EXCLUDED.summary, last_seen_at = EXCLUDED.last_seen_at`,
				f.rule, f.subject, f.severity, f.summary, now); err != nil {
				return err
			}
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE alerts SET resolved_at = $1 WHERE resolved_at IS NULL AND last_seen_at < $2`, []any{now, now.Add(-resolveAfter)}},
			// Never announced (a blip, or alerts were off): nothing to take back.
			{`UPDATE alerts SET resolved_notified_at = resolved_at WHERE resolved_at IS NOT NULL AND notified_at IS NULL AND resolved_notified_at IS NULL`, nil},
			{`DELETE FROM alerts WHERE resolved_at < $1`, []any{now.Add(-keepResolved)}},
		} {
			if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return s.notify(ctx, tx, now)
	})
}

// notify sends the due "firing" and "resolved" messages, oldest first. It stops at the
// first failure; the rest are retried on the next tick.
func (s *svc) notify(ctx context.Context, tx pgx.Tx, now time.Time) error {
	c, err := loadChannels(ctx, tx)
	if err != nil || !c.Enabled || !c.any() {
		return err
	}
	due, err := query(ctx, tx, `WHERE (resolved_at IS NULL AND notified_at IS NULL)
		OR (resolved_at IS NOT NULL AND notified_at IS NOT NULL AND resolved_notified_at IS NULL) ORDER BY id`)
	if err != nil {
		return err
	}
	base := s.d.Settings.PublicURL()
	for _, a := range due {
		if a.State == api.AlertPending {
			continue
		}
		if err := s.send(ctx, c, message(a, base), a.State, &a); err != nil {
			s.d.Log.Warn("alert notification failed", "alert", a.ID, "err", err)
			return nil
		}
		col := "notified_at"
		if a.ResolvedAt != nil {
			col = "resolved_notified_at"
		}
		if _, err := tx.Exec(ctx, "UPDATE alerts SET "+col+" = $2 WHERE id = $1", a.ID, now); err != nil {
			return err
		}
	}
	return nil
}

const alertCols = `SELECT id, rule, subject, severity, summary, started_at, last_seen_at, resolved_at FROM alerts `

// query reads alerts and fills State and Link.
func query(ctx context.Context, q db.Querier, where string, args ...any) ([]api.Alert, error) {
	rows, err := q.Query(ctx, alertCols+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Alert{}
	for rows.Next() {
		var a api.Alert
		if err := rows.Scan(&a.ID, &a.Rule, &a.Subject, &a.Severity, &a.Summary, &a.StartedAt, &a.LastSeenAt, &a.ResolvedAt); err != nil {
			return nil, err
		}
		switch {
		case a.ResolvedAt != nil:
			a.State = api.AlertResolved
		case a.LastSeenAt.Sub(a.StartedAt) < holdFor[a.Rule]:
			a.State = api.AlertPending
		default:
			a.State = api.AlertFiring
		}
		a.Link = link(a.Rule, a.Subject)
		out = append(out, a)
	}
	return out, rows.Err()
}

// list is GET /api/v1/alerts: open alerts (critical first), then those resolved in the
// last 24 hours.
func (s *svc) list(w http.ResponseWriter, r *http.Request) {
	items, err := query(r.Context(), s.d.Pool, `WHERE resolved_at IS NULL OR resolved_at > $1
		ORDER BY resolved_at IS NOT NULL, severity = 'warning', coalesce(resolved_at, started_at) DESC LIMIT 200`, time.Now().Add(-shownFor))
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, api.List[api.Alert]{Items: items, Total: len(items)})
}

func (s *svc) getChannels(w http.ResponseWriter, r *http.Request) {
	c, err := loadChannels(r.Context(), s.d.Pool)
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.withStatus(c.view()))
}

func (s *svc) withStatus(v api.AlertChannels) api.AlertChannels {
	s.mu.Lock()
	defer s.mu.Unlock()
	v.LastSentAt, v.LastError = s.lastSent, s.lastErr
	return v
}

var (
	botToken = regexp.MustCompile(`^[0-9]{5,}:[A-Za-z0-9_-]{30,}$`)
	chatID   = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
)

func (s *svc) putChannels(w http.ResponseWriter, r *http.Request) {
	var req api.AlertChannelsUpdate
	if err := httpx.ReadJSON(r, &req, httpx.MaxJSON); err != nil {
		httpx.BadRequest(w, err.Error())
		return
	}
	var out api.AlertChannels
	err := pgx.BeginFunc(r.Context(), s.d.Pool, func(tx pgx.Tx) error {
		c, err := loadChannels(r.Context(), tx)
		if err != nil {
			return err
		}
		set := func(dst *string, v *string) {
			if v != nil {
				*dst = *v
			}
		}
		set(&c.TelegramBotToken, req.TelegramBotToken)
		set(&c.TelegramChatID, req.TelegramChatID)
		set(&c.WebhookURL, req.WebhookURL)
		if req.Enabled != nil {
			c.Enabled = *req.Enabled
		}
		if msg := validate(c); msg != "" {
			return badRequest(msg)
		}
		if err := saveChannels(r.Context(), tx, c); err != nil {
			return err
		}
		out = c.view()
		return audit.Record(r, tx, "alerts.channels.update", "settings", "alert_channels", out) // no secrets
	})
	if msg, ok := err.(badRequest); ok {
		httpx.BadRequest(w, string(msg))
		return
	}
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.withStatus(out))
}

type badRequest string

func (b badRequest) Error() string { return string(b) }

func validate(c channels) string {
	switch {
	case c.TelegramBotToken != "" && !botToken.MatchString(c.TelegramBotToken):
		return "telegram_bot_token: not a bot token (123456789:AA…, from @BotFather)"
	case c.TelegramChatID != "" && !chatID.MatchString(c.TelegramChatID):
		return "telegram_chat_id: a numeric chat ID (groups start with -) or @channelname"
	case (c.TelegramBotToken == "") != (c.TelegramChatID == ""):
		return "telegram: set both the bot token and the chat ID, or neither"
	case c.WebhookURL != "" && !webURL(c.WebhookURL):
		return "webhook_url: an http(s) URL"
	case c.Enabled && !c.any():
		return "enabled: set up Telegram or a webhook first"
	}
	return ""
}

func webURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && len(s) <= 2048 && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// test is POST /api/v1/alerts/test: one message to each configured channel, enabled or not.
func (s *svc) test(w http.ResponseWriter, r *http.Request) {
	c, err := loadChannels(r.Context(), s.d.Pool)
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	if !c.any() {
		httpx.BadRequest(w, "set up Telegram or a webhook first")
		return
	}
	name := cmp.Or(s.d.Cfg.BrandName, "DnsJos")
	text := "🔔 Test from " + name + ": alerts will arrive here.\n" + s.d.Settings.PublicURL()
	httpx.WriteJSON(w, http.StatusOK, s.deliver(r.Context(), c, text, "test", nil))
}
