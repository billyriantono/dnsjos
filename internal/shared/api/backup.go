package api

import "time"

// Backup is one database backup attempt (SPEC §22).
type Backup struct {
	ID         int64      `json:"id"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Status     string     `json:"status"`  // running, ok, failed
	Trigger    string     `json:"trigger"` // schedule, manual
	ObjectKey  string     `json:"object_key"`
	SizeBytes  int64      `json:"size_bytes"`
	SHA256     string     `json:"sha256"` // of the encrypted object
	Error      string     `json:"error"`
}

// BackupSettings is GET /api/v1/backups/settings. The R2 secret is write-only.
type BackupSettings struct {
	Enabled       bool   `json:"enabled"`
	Time          string `json:"time"`     // HH:MM in Timezone
	Timezone      string `json:"timezone"` // IANA name, e.g. Asia/Jakarta
	R2AccountID   string `json:"r2_account_id"`
	R2Bucket      string `json:"r2_bucket"`
	R2AccessKeyID string `json:"r2_access_key_id"`
	HasR2Secret   bool   `json:"has_r2_secret"`
	// Passphrase reports DNSJOS_BACKUP_PASSPHRASE: "ok", "missing" or "short" (under 16
	// characters). Backups are always encrypted; without a usable passphrase none run.
	Passphrase string     `json:"passphrase"`
	NextRunAt  *time.Time `json:"next_run_at"` // when enabled
}

// BackupSettingsUpdate is PUT /api/v1/backups/settings. A nil field keeps its value; ""
// removes the secret.
type BackupSettingsUpdate struct {
	Enabled           *bool   `json:"enabled"`
	Time              *string `json:"time"`
	Timezone          *string `json:"timezone"`
	R2AccountID       *string `json:"r2_account_id"`
	R2Bucket          *string `json:"r2_bucket"`
	R2AccessKeyID     *string `json:"r2_access_key_id"`
	R2SecretAccessKey *string `json:"r2_secret_access_key"`
}
