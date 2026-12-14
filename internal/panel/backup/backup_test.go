package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/billyriantono/dnsjos/internal/panel/app"
	"github.com/billyriantono/dnsjos/internal/panel/config"
	"github.com/billyriantono/dnsjos/internal/panel/db/dbtest"
)

const pass = "correct horse battery staple"

func setup(t *testing.T) (*svc, *pgxpool.Pool) {
	pool := dbtest.New(t, "backup")
	d := &app.Deps{Pool: pool, Log: slog.New(slog.DiscardHandler), Version: "test",
		Cfg: config.Config{DatabaseURL: pool.Config().ConnString(), DataDir: t.TempDir(), BackupPassphrase: pass}}
	return &svc{d: d, client: &http.Client{Timeout: 30 * time.Second}}, pool
}

// The "GET Object" example of the AWS Signature Version 4 documentation for S3.
func TestSign(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	req.Header.Set("X-Amz-Content-Sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	sign(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestSlot(t *testing.T) {
	c := conf{Time: "02:00", Timezone: "Asia/Jakarta"} // UTC+7
	for now, want := range map[string]string{
		"2026-12-14T18:59:00Z": "2026-12-13T19:00:00Z", // 01:59 WIB on the 15th: yesterday's run
		"2026-12-14T19:00:00Z": "2026-12-14T19:00:00Z", // 02:00 WIB exactly
		"2026-12-15T03:00:00Z": "2026-12-14T19:00:00Z",
	} {
		n, _ := time.Parse(time.RFC3339, now)
		got, err := c.slot(n)
		if err != nil || got.UTC().Format(time.RFC3339) != want {
			t.Errorf("slot(%s) = %s, %v; want %s", now, got.UTC().Format(time.RFC3339), err, want)
		}
	}
}

// fakeR2 records PUTs; fail makes it refuse them like R2 does.
type fakeR2 struct {
	mu   sync.Mutex
	puts []*http.Request
	body [][]byte
	fail bool
}

func (f *fakeR2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match</Message></Error>`))
		return
	}
	f.puts, f.body = append(f.puts, r), append(f.body, b)
}

func (f *fakeR2) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.puts)
}

func TestBackup(t *testing.T) {
	if _, err := exec.LookPath("pg_dump"); err != nil {
		t.Skip("pg_dump not installed")
	}
	s, pool := setup(t)
	ctx := context.Background()
	r2 := &fakeR2{}
	srv := httptest.NewServer(r2)
	defer srv.Close()
	old := r2Endpoint
	r2Endpoint = func(string) string { return srv.URL }
	defer func() { r2Endpoint = old }()

	now := time.Now().UTC().Truncate(time.Minute)
	c := conf{Enabled: true, Time: now.Add(-2 * time.Hour).Format("15:04"), Timezone: "UTC", R2AccountID: strings.Repeat("a1", 16),
		R2Bucket: "dnsjos-backups", R2AccessKeyID: "AKIAEXAMPLEKEY0001", R2SecretAccessKey: "s3cr3t"}
	if err := save(ctx, pool, c); err != nil {
		t.Fatal(err)
	}
	tick := func(at time.Time) {
		t.Helper()
		if err := s.tick(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	tick(now)
	if r2.count() != 1 {
		t.Fatalf("puts: %d", r2.count())
	}
	req, body := r2.puts[0], r2.body[0]
	sum := sha256.Sum256(body)
	if !strings.HasPrefix(req.URL.Path, "/dnsjos-backups/dnsjos/"+now.Format("2006/01")+"/dnsjos-") || !strings.HasSuffix(req.URL.Path, "-test.dump.age") ||
		req.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) || int(req.ContentLength) != len(body) ||
		!strings.Contains(req.Header.Get("Authorization"), "Credential=AKIAEXAMPLEKEY0001/"+now.Format("20060102")+"/auto/s3/aws4_request") {
		t.Fatalf("put %s %v", req.URL.Path, req.Header)
	}
	var status, key string
	var size int64
	if err := pool.QueryRow(ctx, "SELECT status, object_key, size_bytes FROM backups").Scan(&status, &key, &size); err != nil ||
		status != "ok" || "/dnsjos-backups/"+key != req.URL.Path || size != int64(len(body)) {
		t.Fatalf("row: %s %s %d %v", status, key, size, err)
	}

	// The object is an age file that only the passphrase opens, holding a pg_dump archive
	// that pg_restore can read.
	if bytes.Contains(body, []byte("PGDMP")) {
		t.Fatal("dump not encrypted")
	}
	id, _ := age.NewScryptIdentity(pass)
	plain, err := age.Decrypt(bytes.NewReader(body), id)
	if err != nil {
		t.Fatal(err)
	}
	dumpFile := filepath.Join(t.TempDir(), "x.dump")
	b, _ := io.ReadAll(plain)
	if err := os.WriteFile(dumpFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("pg_restore", "--list", dumpFile).CombinedOutput(); err != nil || !bytes.Contains(out, []byte("TABLE public backups")) {
		t.Fatalf("pg_restore: %v\n%s", err, out)
	}
	// A full restore into an empty database (OPERATIONS.md) brings the rows back.
	restored := pool.Config().ConnConfig.Database + "_restore"
	if _, err := pool.Exec(ctx, "DROP DATABASE IF EXISTS "+restored); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "CREATE DATABASE "+restored); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(context.Background(), "DROP DATABASE IF EXISTS "+restored) //nolint:errcheck
	rcfg := pool.Config().ConnConfig.Copy()
	rcfg.Database = restored
	restoreURL := strings.Replace(pool.Config().ConnString(), "/"+pool.Config().ConnConfig.Database, "/"+restored, 1)
	if out, err := exec.Command("pg_restore", "--no-owner", "--exit-on-error", "--dbname="+restoreURL, dumpFile).CombinedOutput(); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	rconn, err := pgx.ConnectConfig(ctx, rcfg)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	err = rconn.QueryRow(ctx, "SELECT count(*) FROM settings WHERE key = 'backup'").Scan(&n)
	rconn.Close(ctx)
	if err != nil || n != 1 {
		t.Fatalf("restored settings rows: %d %v", n, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(s.d.Cfg.DataDir, "backup")); len(ents) != 0 {
		t.Fatalf("temporary files left: %v", ents)
	}

	// Once a day: nothing more today, the next one tomorrow.
	tick(now.Add(10 * time.Minute))
	tick(now.Add(24 * time.Hour))
	if r2.count() != 2 {
		t.Fatalf("puts after a day: %d", r2.count())
	}

	// A refused upload fails, is retried hourly and raises nothing here (alerts read it).
	r2.fail = true
	day3 := now.Add(48 * time.Hour)
	tick(day3)
	tick(day3.Add(30 * time.Minute))
	var failed int
	var msg string
	if err := pool.QueryRow(ctx, "SELECT count(*), max(error) FROM backups WHERE status = 'failed'").Scan(&failed, &msg); err != nil ||
		failed != 1 || msg != "R2: HTTP 403 SignatureDoesNotMatch: The request signature we calculated does not match" {
		t.Fatalf("failed rows %d %q %v", failed, msg, err)
	}
	r2.fail = false
	tick(day3.Add(61 * time.Minute))
	if r2.count() != 3 {
		t.Fatalf("retry: %d puts", r2.count())
	}

	// Manual: refused while one is running, and without a usable passphrase.
	if _, err := pool.Exec(ctx, "INSERT INTO backups (status, trigger) VALUES ('running', 'manual')"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.runNow(rec, httptest.NewRequest("POST", "/api/v1/backups", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("running: %d %s", rec.Code, rec.Body)
	}
	s.d.Cfg.BackupPassphrase = "short"
	rec = httptest.NewRecorder()
	s.runNow(rec, httptest.NewRequest("POST", "/api/v1/backups", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "too short") {
		t.Fatalf("short passphrase: %d %s", rec.Code, rec.Body)
	}
}

func TestSettingsAPI(t *testing.T) {
	s, pool := setup(t)
	put := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.putSettings(rec, httptest.NewRequest("PUT", "/api/v1/backups/settings", strings.NewReader(body)))
		return rec
	}
	for _, bad := range []string{
		`{"time": "25:00"}`,
		`{"timezone": "Mars/Olympus"}`,
		`{"r2_account_id": "nope"}`,
		`{"r2_bucket": "Bad_Bucket"}`,
		`{"r2_access_key_id": "has space"}`,
		`{"enabled": true}`,
	} {
		if rec := put(bad); rec.Code != 400 {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}
	rec := put(`{"enabled": true, "time": "23:30", "timezone": "Asia/Makassar", "r2_account_id": "` + strings.Repeat("0f", 16) +
		`", "r2_bucket": "noc-backups", "r2_access_key_id": "` + strings.Repeat("A", 32) + `", "r2_secret_access_key": "TOPSECRETVALUE"}`)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `"has_r2_secret":true`) || !strings.Contains(body, `"passphrase":"ok"`) ||
		!strings.Contains(body, `"next_run_at":"`) || strings.Contains(body, "TOPSECRET") {
		t.Fatalf("%d %s", rec.Code, body)
	}
	var details string
	if err := pool.QueryRow(context.Background(), "SELECT details::text FROM audit_log WHERE action = 'backup.settings.update'").Scan(&details); err != nil ||
		strings.Contains(details, "TOPSECRET") {
		t.Fatalf("audit: %v %s", err, details)
	}
	// Removing the secret of an enabled conf is refused; so is enabling without a passphrase.
	if rec := put(`{"r2_secret_access_key": ""}`); rec.Code != 400 {
		t.Fatalf("secret removed while enabled: %d", rec.Code)
	}
	s.d.Cfg.BackupPassphrase = ""
	rec = put(`{"time": "01:00"}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "DNSJOS_BACKUP_PASSPHRASE") {
		t.Fatalf("no passphrase: %d %s", rec.Code, rec.Body)
	}
	if rec := put(`{"enabled": false}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"passphrase":"missing"`) ||
		!strings.Contains(rec.Body.String(), `"next_run_at":null`) {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
}
