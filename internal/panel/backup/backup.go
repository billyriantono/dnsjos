// Package backup dumps the panel database every day, encrypts it with age and uploads it
// to a Cloudflare R2 bucket (SPEC §22).
package backup

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/jackc/pgx/v5"

	"github.com/billyriantono/dnsjos/internal/panel/app"
	"github.com/billyriantono/dnsjos/internal/panel/audit"
	"github.com/billyriantono/dnsjos/internal/panel/db"
	"github.com/billyriantono/dnsjos/internal/panel/httpx"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

const (
	minPassphrase = 16
	retryAfter    = time.Hour // after a failed attempt
	runTimeout    = time.Hour
	keepRows      = 400 * 24 * time.Hour
)

// conf is the settings row "backup", kept out of api.Settings (readable by viewers and
// audited whole) because it holds the R2 secret.
type conf struct {
	Enabled           bool   `json:"enabled"`
	Time              string `json:"time"`
	Timezone          string `json:"timezone"`
	R2AccountID       string `json:"r2_account_id"`
	R2Bucket          string `json:"r2_bucket"`
	R2AccessKeyID     string `json:"r2_access_key_id"`
	R2SecretAccessKey string `json:"r2_secret_access_key"`
}

func (c conf) r2() bool {
	return c.R2AccountID != "" && c.R2Bucket != "" && c.R2AccessKeyID != "" && c.R2SecretAccessKey != ""
}

func load(ctx context.Context, q db.Querier) (conf, error) {
	c := conf{Time: "02:00", Timezone: "Asia/Jakarta"}
	var raw []byte
	err := q.QueryRow(ctx, "SELECT value FROM settings WHERE key = 'backup'").Scan(&raw)
	if err != nil {
		if db.IsNotFound(err) {
			return c, nil
		}
		return c, err
	}
	return c, json.Unmarshal(raw, &c)
}

func save(ctx context.Context, q db.Querier, c conf) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO settings (key, value) VALUES ('backup', $1)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, b)
	return err
}

// slot is the latest scheduled time at or before now.
func (c conf) slot(now time.Time) (time.Time, error) {
	loc, err := time.LoadLocation(c.Timezone)
	if err != nil {
		return time.Time{}, err
	}
	var h, m int
	if _, err := fmt.Sscanf(c.Time, "%d:%d", &h, &m); err != nil {
		return time.Time{}, err
	}
	l := now.In(loc)
	t := time.Date(l.Year(), l.Month(), l.Day(), h, m, 0, 0, loc)
	if t.After(now) {
		t = t.AddDate(0, 0, -1) // keeps the wall-clock time across DST changes
	}
	return t, nil
}

type svc struct {
	d      *app.Deps
	client *http.Client
}

func Register(r *app.Router, d *app.Deps) {
	s := &svc{d: d, client: &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}}
	r.Admin("GET /api/v1/backups", s.list)
	r.Admin("POST /api/v1/backups", s.runNow)
	r.Admin("GET /api/v1/backups/settings", s.getSettings)
	r.Admin("PUT /api/v1/backups/settings", s.putSettings)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = d.Pool.Exec(ctx, `UPDATE backups SET status = 'failed', finished_at = now(),
		error = 'interrupted (panel restarted)' WHERE status = 'running'`)
	if d.Jobs != nil {
		d.Jobs.Every("backup", time.Minute, func(ctx context.Context) error { return s.tick(ctx, time.Now()) })
	}
}

func (s *svc) passphrase() string {
	switch p := s.d.Cfg.BackupPassphrase; {
	case p == "":
		return "missing"
	case len([]rune(p)) < minPassphrase:
		return "short"
	}
	return "ok"
}

// tick starts the scheduled backup when its time has come and none succeeded since; a
// failed attempt is retried every hour until the next scheduled time.
func (s *svc) tick(ctx context.Context, now time.Time) error {
	c, err := load(ctx, s.d.Pool)
	if err != nil || !c.Enabled {
		return err
	}
	slot, err := c.slot(now)
	if err != nil {
		return err
	}
	var busy bool
	if err := s.d.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM backups WHERE status = 'ok' AND started_at >= $1)
		OR EXISTS (SELECT 1 FROM backups WHERE started_at > $2)`, slot, now.Add(-retryAfter)).Scan(&busy); err != nil || busy {
		return err
	}
	b, err := s.start(ctx, "schedule", now)
	if errors.Is(err, errRunning) {
		return nil // a manual one is under way
	}
	if err != nil {
		return err
	}
	return s.finish(ctx, c, b)
}

// start claims the single running slot (backups_one_running) and returns the new row.
func (s *svc) start(ctx context.Context, trigger string, now time.Time) (api.Backup, error) {
	b := api.Backup{Status: "running", Trigger: trigger}
	err := s.d.Pool.QueryRow(ctx, `INSERT INTO backups (status, trigger, started_at) VALUES ('running', $1, $2)
		ON CONFLICT DO NOTHING RETURNING id, started_at`, trigger, now).Scan(&b.ID, &b.StartedAt)
	if db.IsNotFound(err) {
		return b, errRunning
	}
	return b, err
}

var errRunning = errors.New("a backup is already running")

// finish runs the backup for row b and records the outcome.
func (s *svc) finish(ctx context.Context, c conf, b api.Backup) error {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	key, size, sum, err := s.run(ctx, c, b.StartedAt)
	status, msg := "ok", ""
	if err != nil {
		status, msg = "failed", clip(err.Error(), 1000)
		s.d.Log.Warn("database backup failed", "backup", b.ID, "err", err)
	}
	// The job context may be done (timeout, shutdown): record the outcome regardless.
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer wcancel()
	if _, err := s.d.Pool.Exec(wctx, `UPDATE backups SET status = $2, finished_at = now(), object_key = $3,
		size_bytes = $4, sha256 = $5, error = $6 WHERE id = $1`, b.ID, status, key, size, sum, msg); err != nil {
		return err
	}
	_, err = s.d.Pool.Exec(wctx, "DELETE FROM backups WHERE started_at < $1", time.Now().Add(-keepRows))
	return err
}

// run dumps the database with pg_dump, encrypts it to a temporary file and uploads it.
func (s *svc) run(ctx context.Context, c conf, at time.Time) (key string, size int64, sum string, err error) {
	if s.passphrase() != "ok" {
		return "", 0, "", fmt.Errorf("DNSJOS_BACKUP_PASSPHRASE is %s: set at least %d characters in the panel environment", s.passphrase(), minPassphrase)
	}
	if !c.r2() {
		return "", 0, "", errors.New("R2 is not fully set up")
	}
	dir := filepath.Join(s.d.Cfg.DataDir, "backup")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, "", err
	}
	f, err := os.CreateTemp(dir, "dump-*.age")
	if err != nil {
		return "", 0, "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	h := sha256.New()
	if err := dump(ctx, s.d.Cfg.DatabaseURL, s.d.Cfg.BackupPassphrase, io.MultiWriter(f, h)); err != nil {
		return "", 0, "", err
	}
	if size, err = f.Seek(0, io.SeekCurrent); err != nil {
		return "", 0, "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", 0, "", err
	}
	at = at.UTC()
	key = fmt.Sprintf("dnsjos/%s/dnsjos-%s-%s.dump.age", at.Format("2006/01"), at.Format("20060102T150405Z"), cmp.Or(s.d.Version, "dev"))
	sum = hex.EncodeToString(h.Sum(nil))
	if err := put(ctx, s.client, c, key, f, size, sum); err != nil {
		return "", 0, "", err
	}
	return key, size, sum, nil
}

// dump writes pg_dump's custom-format (compressed) output, age-encrypted with passphrase,
// to w. The password stays out of pg_dump's command line (visible in ps).
// ponytail: only URL-form DSNs have their password moved to PGPASSWORD; a key=value DSN
// is passed as is.
func dump(ctx context.Context, dsn, passphrase string, w io.Writer) error {
	env := os.Environ()
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			env = append(env, "PGPASSWORD="+pw)
			u.User = url.User(u.User.Username())
			dsn = u.String()
		}
	}
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return err
	}
	enc, err := age.Encrypt(w, r)
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "pg_dump", "--format=custom", "--no-password", "--dbname="+dsn)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, enc, &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pg_dump: %w: %s", err, clip(strings.TrimSpace(stderr.String()), 500))
	}
	return enc.Close()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// list is GET /api/v1/backups: the latest 30 attempts.
func (s *svc) list(w http.ResponseWriter, r *http.Request) {
	rows, err := s.d.Pool.Query(r.Context(), `SELECT id, started_at, finished_at, status, trigger, object_key, size_bytes, sha256, error
		FROM backups ORDER BY id DESC LIMIT 30`)
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (api.Backup, error) {
		var b api.Backup
		err := row.Scan(&b.ID, &b.StartedAt, &b.FinishedAt, &b.Status, &b.Trigger, &b.ObjectKey, &b.SizeBytes, &b.SHA256, &b.Error)
		return b, err
	})
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, api.List[api.Backup]{Items: items, Total: len(items)})
}

// runNow is POST /api/v1/backups: start a backup now; it runs in the background.
func (s *svc) runNow(w http.ResponseWriter, r *http.Request) {
	c, err := load(r.Context(), s.d.Pool)
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	if msg := ready(c, s.passphrase()); msg != "" {
		httpx.BadRequest(w, msg)
		return
	}
	b, err := s.start(r.Context(), "manual", time.Now())
	if errors.Is(err, errRunning) {
		httpx.WriteError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	_ = audit.Record(r, s.d.Pool, "backup.run", "backup", fmt.Sprint(b.ID), nil)
	go func() { _ = s.finish(context.WithoutCancel(r.Context()), c, b) }()
	httpx.WriteJSON(w, http.StatusAccepted, b)
}

// ready says why backups cannot run, or "".
func ready(c conf, passphrase string) string {
	switch {
	case passphrase == "missing":
		return fmt.Sprintf("set DNSJOS_BACKUP_PASSPHRASE (at least %d characters) in the panel environment and restart the panel", minPassphrase)
	case passphrase == "short":
		return fmt.Sprintf("DNSJOS_BACKUP_PASSPHRASE is too short: use at least %d characters", minPassphrase)
	case !c.r2():
		return "set the R2 account ID, bucket, access key ID and secret first"
	}
	return ""
}

func (s *svc) view(c conf) api.BackupSettings {
	v := api.BackupSettings{Enabled: c.Enabled, Time: c.Time, Timezone: c.Timezone, R2AccountID: c.R2AccountID, R2Bucket: c.R2Bucket,
		R2AccessKeyID: c.R2AccessKeyID, HasR2Secret: c.R2SecretAccessKey != "", Passphrase: s.passphrase()}
	if slot, err := c.slot(time.Now()); err == nil && c.Enabled {
		next := slot.AddDate(0, 0, 1)
		v.NextRunAt = &next
	}
	return v
}

func (s *svc) getSettings(w http.ResponseWriter, r *http.Request) {
	c, err := load(r.Context(), s.d.Pool)
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.view(c))
}

var (
	hhmm      = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	accountID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	bucket    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	accessKey = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
)

type badRequest string

func (b badRequest) Error() string { return string(b) }

func (s *svc) putSettings(w http.ResponseWriter, r *http.Request) {
	var req api.BackupSettingsUpdate
	if err := httpx.ReadJSON(r, &req, httpx.MaxJSON); err != nil {
		httpx.BadRequest(w, err.Error())
		return
	}
	var out api.BackupSettings
	err := pgx.BeginFunc(r.Context(), s.d.Pool, func(tx pgx.Tx) error {
		c, err := load(r.Context(), tx)
		if err != nil {
			return err
		}
		for dst, v := range map[*string]*string{&c.Time: req.Time, &c.Timezone: req.Timezone, &c.R2AccountID: req.R2AccountID,
			&c.R2Bucket: req.R2Bucket, &c.R2AccessKeyID: req.R2AccessKeyID, &c.R2SecretAccessKey: req.R2SecretAccessKey} {
			if v != nil {
				*dst = strings.TrimSpace(*v)
			}
		}
		if req.Enabled != nil {
			c.Enabled = *req.Enabled
		}
		if msg := s.validate(c); msg != "" {
			return badRequest(msg)
		}
		if err := save(r.Context(), tx, c); err != nil {
			return err
		}
		out = s.view(c)
		return audit.Record(r, tx, "backup.settings.update", "settings", "backup", out) // no secret
	})
	if msg, ok := err.(badRequest); ok {
		httpx.BadRequest(w, string(msg))
		return
	}
	if err != nil {
		httpx.WriteDBError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *svc) validate(c conf) string {
	_, tzErr := time.LoadLocation(c.Timezone)
	switch {
	case !hhmm.MatchString(c.Time):
		return "time: HH:MM, 24-hour"
	case c.Timezone == "" || c.Timezone == "Local" || tzErr != nil:
		return "timezone: an IANA name such as Asia/Jakarta"
	case c.R2AccountID != "" && !accountID.MatchString(c.R2AccountID):
		return "r2_account_id: the 32-character account ID from the Cloudflare dashboard"
	case c.R2Bucket != "" && !bucket.MatchString(c.R2Bucket):
		return "r2_bucket: 3-63 lowercase letters, digits and hyphens"
	case c.R2AccessKeyID != "" && !accessKey.MatchString(c.R2AccessKeyID):
		return "r2_access_key_id: the Access Key ID of an R2 API token"
	case len(c.R2SecretAccessKey) > 256 || strings.ContainsAny(c.R2SecretAccessKey, " \t\r\n"):
		return "r2_secret_access_key: the Secret Access Key of the same token"
	case c.Enabled:
		return ready(c, s.passphrase())
	}
	return ""
}
