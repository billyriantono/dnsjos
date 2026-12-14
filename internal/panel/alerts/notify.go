package alerts

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/billyriantono/dnsjos/internal/panel/db"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

// telegramAPI is var for tests.
var telegramAPI = "https://api.telegram.org"

// channels is the settings row "alert_channels". It is kept out of api.Settings: that is
// readable by viewers and API tokens and audited whole.
type channels struct {
	Enabled          bool   `json:"enabled"`
	TelegramBotToken string `json:"telegram_bot_token"`
	TelegramChatID   string `json:"telegram_chat_id"`
	WebhookURL       string `json:"webhook_url"`
}

func (c channels) telegram() bool { return c.TelegramBotToken != "" && c.TelegramChatID != "" }
func (c channels) any() bool      { return c.telegram() || c.WebhookURL != "" }

func loadChannels(ctx context.Context, q db.Querier) (channels, error) {
	var c channels
	var raw []byte
	err := q.QueryRow(ctx, "SELECT value FROM settings WHERE key = 'alert_channels'").Scan(&raw)
	if err != nil {
		if db.IsNotFound(err) {
			return c, nil
		}
		return c, err
	}
	return c, json.Unmarshal(raw, &c)
}

func saveChannels(ctx context.Context, q db.Querier, c channels) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO settings (key, value) VALUES ('alert_channels', $1)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, b)
	return err
}

// view is what the API shows of c: no secrets.
func (c channels) view() api.AlertChannels {
	v := api.AlertChannels{Enabled: c.Enabled, TelegramChatID: c.TelegramChatID, HasTelegramToken: c.TelegramBotToken != "", HasWebhook: c.WebhookURL != ""}
	if u, err := url.Parse(c.WebhookURL); err == nil {
		v.WebhookHost = u.Host
	}
	return v
}

// webhookBody is POSTed to the webhook: "text" is what Slack, Mattermost and Google Chat
// show, "content" what Discord shows; the rest is for anything that parses it.
type webhookBody struct {
	Text    string     `json:"text"`
	Content string     `json:"content"`
	Status  string     `json:"status"` // firing, resolved, test
	Alert   *api.Alert `json:"alert,omitempty"`
}

// send delivers text to every configured channel. It succeeds when one channel took it;
// the error lists the channels that failed.
func (s *svc) send(ctx context.Context, c channels, text, status string, a *api.Alert) error {
	var errs []error
	sent := false
	for _, r := range s.deliver(ctx, c, text, status, a) {
		if r.OK {
			sent = true
		} else {
			errs = append(errs, fmt.Errorf("%s: %s", r.Channel, r.Error))
		}
	}
	err := errors.Join(errs...)
	s.mu.Lock()
	if sent {
		now := time.Now()
		s.lastSent = &now
	}
	if err != nil {
		s.lastErr = err.Error()
	} else if sent {
		s.lastErr = ""
	}
	s.mu.Unlock()
	if !sent {
		return cmp.Or(err, errors.New("no channel configured"))
	}
	return nil
}

// deliver tries each configured channel once.
func (s *svc) deliver(ctx context.Context, c channels, text, status string, a *api.Alert) []api.AlertTestResult {
	var out []api.AlertTestResult
	if c.telegram() {
		err := s.post(ctx, telegramAPI+"/bot"+c.TelegramBotToken+"/sendMessage",
			map[string]any{"chat_id": c.TelegramChatID, "text": text, "disable_web_page_preview": true})
		out = append(out, result("telegram", err))
	}
	if c.WebhookURL != "" {
		err := s.post(ctx, c.WebhookURL, webhookBody{Text: text, Content: text, Status: status, Alert: a})
		out = append(out, result("webhook", err))
	}
	return out
}

func result(ch string, err error) api.AlertTestResult {
	if err != nil {
		return api.AlertTestResult{Channel: ch, Error: err.Error()}
	}
	return api.AlertTestResult{Channel: ch, OK: true}
}

// post sends body as JSON. Errors never carry the URL: Telegram's holds the bot token and a
// webhook's often holds one too.
func (s *svc) post(ctx context.Context, target string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return errors.New("invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dnsjos-panel")
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	// Telegram explains itself in "description" (e.g. "Bad Request: chat not found").
	var tg struct {
		Description string `json:"description"`
	}
	if json.Unmarshal(msg, &tg) == nil && tg.Description != "" {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, clip(tg.Description, 200))
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}

// message is the notification text of a.
func message(a api.Alert, base string) string {
	link := strings.TrimRight(base, "/") + a.Link
	if a.ResolvedAt != nil {
		return fmt.Sprintf("✅ Resolved after %s: %s\n%s", duration(a.LastSeenAt.Sub(a.StartedAt)), a.Summary, link)
	}
	icon := "🟠"
	if a.Severity == api.AlertCritical {
		icon = "🔴"
	}
	return fmt.Sprintf("%s %s\n%s", icon, a.Summary, link)
}

// duration formats d as "45s", "12m", "3h 5m" or "2d 4h".
func duration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
}

// link is the panel page an alert points at.
func link(rule, subject string) string {
	switch rule {
	case ruleNodeOffline, ruleNodeDegraded:
		return "/nodes/" + subject
	case ruleRecursorOffline, ruleRecursorDegraded:
		return "/recursors/" + subject
	case ruleNXDomainHigh: // the clients getting them; the page falls back to names when tracking is off
		return "/analytics?range=today&kind=nxdomain_clients&node=" + subject
	case ruleTrafficDrop, ruleServfailHigh:
		return "/analytics?range=today&node=" + subject
	case ruleBlockedDrop:
		return "/reports"
	case ruleBackupFailed:
		return "/settings"
	}
	return "/blocklist"
}
