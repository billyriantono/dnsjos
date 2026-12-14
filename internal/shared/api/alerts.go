package api

import "time"

// Alert is one row of GET /api/v1/alerts (SPEC §21).
type Alert struct {
	ID         int64      `json:"id"`
	Rule       string     `json:"rule"`    // node_offline, build_failed, nxdomain_high, …
	Subject    string     `json:"subject"` // node/recursor/RPZ upstream id, build id, profile id; "" = fleet
	Severity   string     `json:"severity"`
	Summary    string     `json:"summary"`
	State      string     `json:"state"` // pending (not announced yet), firing, resolved
	Link       string     `json:"link"`  // panel path, e.g. /nodes/<id>
	StartedAt  time.Time  `json:"started_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
}

// Alert severities and states.
const (
	AlertWarning  = "warning"
	AlertCritical = "critical"

	AlertPending  = "pending"
	AlertFiring   = "firing"
	AlertResolved = "resolved"
)

// AlertChannels is GET /api/v1/alerts/channels: where notifications go. Secrets are
// write-only: only whether they are set comes back.
type AlertChannels struct {
	Enabled          bool       `json:"enabled"`
	TelegramChatID   string     `json:"telegram_chat_id"`
	HasTelegramToken bool       `json:"has_telegram_token"`
	HasWebhook       bool       `json:"has_webhook"`
	WebhookHost      string     `json:"webhook_host"` // host part only: the URL may carry a token
	LastSentAt       *time.Time `json:"last_sent_at"` // since the panel started
	LastError        string     `json:"last_error"`   // last delivery failure since the panel started
}

// AlertChannelsUpdate is PUT /api/v1/alerts/channels. A nil field keeps its value, ""
// removes it.
type AlertChannelsUpdate struct {
	Enabled          *bool   `json:"enabled"`
	TelegramBotToken *string `json:"telegram_bot_token"`
	TelegramChatID   *string `json:"telegram_chat_id"`
	WebhookURL       *string `json:"webhook_url"`
}

// AlertTestResult is one channel's outcome of POST /api/v1/alerts/test.
type AlertTestResult struct {
	Channel string `json:"channel"` // telegram, webhook
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}
