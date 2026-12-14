package blocklist

// RPZ slave (SPEC §7.7): the panel pulls the blocklist zone from an RPZ master over
// AXFR/IXFR and writes the transferred domain list to the linked source's file
// (sourcePath), so the build reads it exactly like a downloaded URL source. Only the panel
// needs the upstream's allow-IP/TSIG; nodes keep downloading the CDB from the panel.
//
// Memory does not grow with the zone: an AXFR streams names straight into the new file,
// and an IXFR keeps only the names its delta touches, then streams the old file through.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/miekg/dns"

	"github.com/billyriantono/dnsjos/internal/panel/audit"
	"github.com/billyriantono/dnsjos/internal/panel/db"
)

// rpzMaxZoneDomains caps how many domains one transfer may write (and how many names an
// IXFR delta may touch): a sanity bound on a misbehaving master, far above any real zone.
const rpzMaxZoneDomains = 30_000_000

// rpzMaxMasters caps the masters one upstream lists.
const rpzMaxMasters = 8

// rpzReadTimeout gives a 10M+ record TCP transfer room to finish. The server
// dribbles hundreds of messages; a 60s idle deadline kills a healthy but slow
// stream and surfaces as unpack/reset errors mid-transfer.
const rpzReadTimeout = 20 * time.Minute

// rpzUpstream mirrors one rpz_upstreams row joined to its source.
type rpzUpstream struct {
	ID, Name, Zone string
	// Upstream is one master or several, separated by commas or spaces (see masters).
	Upstream     string
	TSIGKey      string
	TSIGSecret   string
	IntervalS    int
	Serial       uint32
	TotalDomains int
	LastError    string
	SourceID     string
	ProfileIDs   []string
}

const rpzCols = `u.id, u.name, u.upstream, u.zone, u.tsig_key, u.tsig_secret,
	u.interval_s, u.serial, u.total_domains, coalesce(u.last_error, ''), u.source_id,
	array(SELECT sp.profile_id::text FROM blocklist_source_profiles sp WHERE sp.source_id = s.id ORDER BY sp.profile_id)`

func scanRPZUpstream(row pgx.Row) (rpzUpstream, error) {
	var u rpzUpstream
	err := row.Scan(&u.ID, &u.Name, &u.Upstream, &u.Zone, &u.TSIGKey, &u.TSIGSecret,
		&u.IntervalS, &u.Serial, &u.TotalDomains, &u.LastError, &u.SourceID, &u.ProfileIDs)
	if u.ProfileIDs == nil {
		u.ProfileIDs = []string{}
	}
	return u, err
}

// masters lists the upstream's RPZ masters in the order they are preferred, each as
// host:port (port 53 when left out).
func (u rpzUpstream) masters() []string {
	var out []string
	for _, f := range strings.FieldsFunc(u.Upstream, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, withDefaultPort(f))
	}
	return out
}

// withDefaultPort appends DNS port 53 to a bare host or IP ("10.0.0.1", "2001:db8::1",
// "[2001:db8::1]"); miekg/dns dials need host:port. host:port passes through unchanged.
func withDefaultPort(hostport string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil || hostport == "" {
		return hostport
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), "53")
}

// validMasters returns a 400 message for an upstream list that cannot be dialed, or "".
func validMasters(upstream string) string {
	ms := rpzUpstream{Upstream: upstream}.masters()
	switch {
	case len(ms) == 0:
		return "upstream is required (host or host:port; several masters comma-separated)"
	case len(ms) > rpzMaxMasters:
		return fmt.Sprintf("upstream: at most %d masters", rpzMaxMasters)
	}
	for _, m := range ms {
		host, port, err := net.SplitHostPort(m)
		if err == nil && strings.Contains(host, ":") {
			_, err = netip.ParseAddr(host)
		}
		if p, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || p < 1 || p > 65535 {
			return fmt.Sprintf("upstream: %q is not host or host:port", m)
		}
	}
	return ""
}

// rpzSyncAll is the scheduled job: sync every upstream whose source is still enabled and
// whose interval has passed. A failing upstream must not stop the others.
func (s *Service) rpzSyncAll(ctx context.Context) error {
	rows, err := s.d.Pool.Query(ctx, `SELECT `+rpzCols+` FROM rpz_upstreams u
		JOIN blocklist_sources s ON s.id = u.source_id
		WHERE s.enabled ORDER BY u.id`)
	if err != nil {
		return err
	}
	ups, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (rpzUpstream, error) { return scanRPZUpstream(row) })
	if err != nil {
		return err
	}
	var errs []error
	for _, up := range ups {
		if err := s.rpzSyncUpstream(ctx, up, false); err != nil {
			errs = append(errs, fmt.Errorf("rpz %s: %w", up.Name, err))
		}
	}
	return errors.Join(errs...)
}

// serialNewer reports whether serial a is after b in RFC 1982 serial arithmetic.
func serialNewer(a, b uint32) bool { return a != b && int32(a-b) > 0 }

type rpzMaster struct {
	addr   string
	serial uint32
}

// rpzSyncUpstream serves both the interval job and a manual sync. force skips the interval
// check. It asks every master for the zone SOA, then transfers from the first master (in
// list order) that is ahead of the local copy, falling over to the next one when a
// transfer fails. A master that is behind is never transferred from while another is
// level or ahead; when every master that answers is behind, the zone was reset and the
// sync follows it.
func (s *Service) rpzSyncUpstream(ctx context.Context, up rpzUpstream, force bool) error {
	if !force {
		last, err := lastRPZSync(ctx, s.d.Pool, up.ID)
		if err != nil {
			return err
		}
		if last != nil && time.Since(*last) < time.Duration(up.IntervalS)*time.Second {
			return nil
		}
	}
	zone := dns.Fqdn(up.Zone)
	path := s.sourcePath(up.SourceID)
	have := up.Serial
	if _, err := os.Stat(path); err != nil {
		have = 0 // no local copy (new data dir): any serial is ahead, and it comes in full
	}
	var msgs []string
	var live []rpzMaster
	for _, m := range up.masters() {
		serial, err := s.rpzSOA(ctx, up, m, zone)
		if err != nil {
			msgs = append(msgs, m+": "+err.Error())
			continue
		}
		live = append(live, rpzMaster{m, serial})
	}
	var ahead []rpzMaster
	current := false
	for _, m := range live {
		switch {
		case have == 0 || serialNewer(m.serial, have):
			ahead = append(ahead, m)
		case m.serial == have:
			current = true
		}
	}
	if len(ahead) == 0 && current {
		// Up to date: no transfer; stamp the check so the interval gate holds.
		_, err := s.d.Pool.Exec(ctx, `UPDATE rpz_upstreams SET last_sync_at = now(), last_error = '' WHERE id = $1`, up.ID)
		return err
	}
	if len(ahead) == 0 {
		ahead = live // every master that answered is behind: the zone was reset
	}
	for _, m := range ahead {
		err := s.syncFrom(ctx, up, m, zone, path)
		if err == nil {
			return nil
		}
		msgs = append(msgs, m.addr+": "+err.Error())
	}
	if len(msgs) == 0 {
		msgs = append(msgs, "no master configured")
	}
	err := errors.New(strings.Join(msgs, "; "))
	s.recordRPZError(ctx, up.ID, err)
	return err
}

// syncFrom transfers the zone from one master into a new file and, if no other sync moved
// the serial meanwhile, installs it together with the master's serial.
func (s *Service) syncFrom(ctx context.Context, up rpzUpstream, m rpzMaster, zone, path string) error {
	tmp, n, err := s.transferRPZ(ctx, up, m.addr, zone, path)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // no-op after the rename
	// Never install a zero-domain transfer over a zone that last synced non-empty: a
	// truncated/garbage response (or one with no blocking records) must not wipe the
	// known-good blocklist. ponytail: a master that truly empties a non-empty zone is
	// refused too; clear it by deleting/recreating the upstream if that ever happens.
	if n == 0 && up.TotalDomains > 0 {
		return fmt.Errorf("ignoring empty transfer at serial %d (last sync had %d domains)", m.serial, up.TotalDomains)
	}
	// File and serial move together (an IXFR applies onto the file at that serial), and
	// only if no other sync wrote since this one read up.Serial: a concurrent manual and
	// scheduled sync both transfer, but only the first to commit is kept. The rename runs
	// under the row lock, before commit: a failed commit then leaves a newer file under the
	// old serial, which the next IXFR re-applies harmlessly.
	stale := false
	err = pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE rpz_upstreams SET serial = $2, total_domains = $3,
			last_sync_at = now(), last_error = '' WHERE id = $1 AND serial = $4`,
			up.ID, m.serial, n, up.Serial)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			stale = true
			return nil
		}
		// content = '' frees a zone an earlier build of this feature kept in the DB.
		if _, err := tx.Exec(ctx, `UPDATE blocklist_sources SET content = '', updated_at = now() WHERE id = $1`,
			up.SourceID); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	})
	if err != nil || stale {
		return err // stale: another sync (or an upstream edit) moved the serial first
	}
	s.markDirty(ctx, up.SourceID)
	_ = audit.Log(ctx, s.d.Pool, nil, "blocklist.rpz.sync", "rpz_upstream", up.ID,
		map[string]any{"serial": m.serial, "domains": n, "master": m.addr}, "")
	return nil
}

func lastRPZSync(ctx context.Context, q db.Querier, id string) (*time.Time, error) {
	var last *time.Time
	err := q.QueryRow(ctx, "SELECT last_sync_at FROM rpz_upstreams WHERE id = $1", id).Scan(&last)
	return last, err
}

func (s *Service) recordRPZError(ctx context.Context, id string, err error) {
	// last_sync_at is the last attempt: stamping failures too keeps a dead master on the
	// upstream's interval instead of re-dialing it every scheduler tick.
	_, _ = s.d.Pool.Exec(ctx, "UPDATE rpz_upstreams SET last_error = $2, last_sync_at = now() WHERE id = $1", id, err.Error())
}

// tsigSecret returns the miekg/dns TSIG map for the upstream, or nil without TSIG.
func (u rpzUpstream) tsigSecret() map[string]string {
	if u.TSIGKey == "" || u.TSIGSecret == "" {
		return nil
	}
	return map[string]string{dns.Fqdn(u.TSIGKey): u.TSIGSecret}
}

func (u rpzUpstream) sign(m *dns.Msg) {
	if u.TSIGKey != "" {
		m.SetTsig(dns.Fqdn(u.TSIGKey), dns.HmacSHA256, 300, time.Now().Unix())
	}
}

// startTransfer sends one AXFR/IXFR request to master. The returned stop must always be
// called: it closes the connection and drains the stream, so the reader goroutine
// miekg/dns started cannot block forever on its unbuffered channel when a sync gives up
// early (an error, the size cap, or a cancelled request).
func (u rpzUpstream) startTransfer(master string, req *dns.Msg) (chan *dns.Envelope, func(), error) {
	u.sign(req)
	tr := &dns.Transfer{DialTimeout: 30 * time.Second, ReadTimeout: rpzReadTimeout,
		WriteTimeout: 30 * time.Second, TsigSecret: u.tsigSecret()}
	envs, err := tr.In(req, master)
	if err != nil {
		return nil, nil, fmt.Errorf("transfer: %w", err)
	}
	return envs, func() {
		tr.Close()
		go func() {
			for range envs {
			}
		}()
	}, nil
}

// zoneWriter writes a transferred zone, one domain per line, to a temp file beside the
// source file; the caller renames it into place. A name equal to the previous one is
// skipped: a transfer lists an owner's records together, and in DNS order "*.x"
// (normalized to x) directly follows x. ponytail: repeats that are not adjacent stay in
// the file (the build writes each key once) and count twice in total_domains.
type zoneWriter struct {
	f    *os.File
	w    *bufio.Writer
	last string
	n    int
}

func newZoneWriter(path string) (*zoneWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".rpz-*.tmp")
	if err != nil {
		return nil, err
	}
	return &zoneWriter{f: f, w: bufio.NewWriterSize(f, 1<<20)}, nil
}

func (z *zoneWriter) add(name string) error {
	if name == z.last {
		return nil
	}
	if z.n >= rpzMaxZoneDomains {
		return fmt.Errorf("transfer exceeds %d domains", rpzMaxZoneDomains)
	}
	z.last = name
	z.w.WriteString(name)
	z.w.WriteByte('\n')
	z.n++
	return nil
}

// close flushes and syncs the file and returns its name and domain count.
func (z *zoneWriter) close() (string, int, error) {
	if err := errors.Join(z.w.Flush(), z.f.Sync(), z.f.Close()); err != nil {
		os.Remove(z.f.Name())
		return "", 0, fmt.Errorf("write zone file: %w", err)
	}
	return z.f.Name(), z.n, nil
}

func (z *zoneWriter) abort() {
	z.f.Close()
	os.Remove(z.f.Name())
}

// transferRPZ pulls the zone from master into a temp file beside path and returns it with
// its domain count: IXFR onto the current file when there is a local serial, else AXFR.
//
// An IXFR answer is a DELTA (deleted records then added records), not a full zone. The
// delta must be applied on top of the last-known full domain set; treating the delta
// itself as the whole zone would silently drop every pre-existing domain.
func (s *Service) transferRPZ(ctx context.Context, up rpzUpstream, master, zone, path string) (string, int, error) {
	if up.Serial != 0 {
		tmp, n, ok, err := s.ixfrToFile(ctx, up, master, zone, path)
		if err != nil || ok {
			return tmp, n, err
		}
		// No local file to apply a delta onto, or a bare-SOA answer: fall back to a full
		// AXFR so the file is always the complete zone, never a bare delta.
	}
	return s.axfrToFile(ctx, up, master, zone, path)
}

// axfrToFile streams a full zone transfer straight into a new file.
func (s *Service) axfrToFile(ctx context.Context, up rpzUpstream, master, zone, path string) (tmp string, n int, err error) {
	req := new(dns.Msg)
	req.SetAxfr(zone)
	envs, stop, err := up.startTransfer(master, req)
	if err != nil {
		return "", 0, err
	}
	defer stop()
	zw, err := newZoneWriter(path)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if err != nil {
			zw.abort()
		}
	}()
	for env := range envs {
		if env.Error != nil {
			return "", 0, fmt.Errorf("transfer stream: %w", env.Error)
		}
		for _, rr := range env.RR {
			names, err := ownerNames(rr, zone)
			if err != nil {
				return "", 0, err
			}
			for _, name := range names {
				if err := zw.add(name); err != nil {
					return "", 0, err
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
	}
	return zw.close()
}

// ixfrToFile applies an IXFR answer onto the current file. It returns ok=false when there
// is no file to apply onto or the answer is a bare SOA; the caller then falls back to AXFR.
//
// RFC 1995 answer layouts, as miekg/dns Transfer.In passes them through (first SOA
// included):
//
//	incremental: SOA(new), [SOA(old_i), deletions..., SOA(new_i), additions...]..., SOA(new)
//	full zone:   SOA(new), records..., SOA(new)
//
// The second record tells them apart: an SOA with a serial other than the first is
// the start of a difference sequence. Inside the deltas every SOA toggles between
// deleting and adding, so multi-step answers are applied in order.
func (s *Service) ixfrToFile(ctx context.Context, up rpzUpstream, master, zone, path string) (tmp string, n int, ok bool, err error) {
	if _, err := os.Stat(path); err != nil {
		return "", 0, false, nil
	}
	req := new(dns.Msg)
	req.SetIxfr(zone, up.Serial, "ns1."+zone, "hostmaster."+zone)
	envs, stop, err := up.startTransfer(master, req)
	if err != nil {
		return "", 0, false, err
	}
	defer stop()
	const (
		modeUnknown = iota // only the opening SOA seen so far
		modeFull           // the server answered with the whole zone
		modeDelta          // RFC 1995 difference sequences
	)
	mode := modeUnknown
	var newSerial uint32
	records := 0
	deleting := false
	var zw *zoneWriter         // modeFull: the answer streams into a new file
	delta := map[string]bool{} // modeDelta: name -> present after every step so far
	defer func() {
		if err != nil && zw != nil {
			zw.abort()
		}
	}()
	for env := range envs {
		if env.Error != nil {
			return "", 0, false, fmt.Errorf("transfer stream: %w", env.Error)
		}
		for _, rr := range env.RR {
			records++
			soa, isSOA := rr.(*dns.SOA)
			if records == 1 {
				if !isSOA {
					return "", 0, false, errors.New("IXFR answer does not start with SOA")
				}
				newSerial = soa.Serial
				continue
			}
			if records == 2 {
				mode = modeFull
				if isSOA && soa.Serial != newSerial {
					mode = modeDelta
				} else if zw, err = newZoneWriter(path); err != nil {
					return "", 0, false, err
				}
			}
			if isSOA {
				if mode == modeDelta {
					deleting = !deleting // SOA(old_i) opens deletions, SOA(new_i) additions
				}
				continue
			}
			names, err := ownerNames(rr, zone)
			if err != nil {
				return "", 0, false, err
			}
			for _, name := range names {
				if mode == modeFull {
					if err := zw.add(name); err != nil {
						return "", 0, false, err
					}
					continue
				}
				// ponytail: per-name delete; a name kept by another record of the same
				// owner (A+AAAA, *.x and x) is dropped too.
				delta[name] = !deleting
			}
			if len(delta) > rpzMaxZoneDomains {
				return "", 0, false, fmt.Errorf("IXFR delta exceeds %d names", rpzMaxZoneDomains)
			}
		}
		if err := ctx.Err(); err != nil {
			return "", 0, false, err
		}
	}
	switch mode {
	case modeUnknown:
		return "", 0, false, nil // bare SOA: no usable answer
	case modeFull:
		tmp, n, err = zw.close()
		return tmp, n, true, err
	}
	// A complete delta answer ends on the closing SOA(new) right after additions, which
	// leaves deleting toggled on; anything else is a truncated stream.
	if !deleting {
		return "", 0, false, errors.New("IXFR answer truncated mid-delta")
	}
	tmp, n, err = applyDelta(path, delta)
	return tmp, n, true, err
}

// applyDelta streams the current zone file into a new one, leaving out every name the
// delta touched, then appends the names the delta left present. Memory is the delta,
// not the zone.
func applyDelta(path string, delta map[string]bool) (string, int, error) {
	in, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	zw, err := newZoneWriter(path)
	if err != nil {
		return "", 0, err
	}
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		name := sc.Text()
		if _, touched := delta[name]; touched || name == "" {
			continue
		}
		if err := zw.add(name); err != nil {
			zw.abort()
			return "", 0, err
		}
	}
	if err := sc.Err(); err != nil {
		zw.abort()
		return "", 0, err
	}
	for name, present := range delta {
		if !present {
			continue
		}
		if err := zw.add(name); err != nil {
			zw.abort()
			return "", 0, err
		}
	}
	return zw.close()
}

// ownerNames returns the normalized blocked-domain name of a single delta record,
// or nil for records that carry no blocked domain. An owner outside the RPZ zone
// is a protocol error.
func ownerNames(rr dns.RR, zone string) ([]string, error) {
	owner := strings.ToLower(dns.Fqdn(rr.Header().Name))
	if !dns.IsSubDomain(zone, owner) {
		return nil, fmt.Errorf("owner outside RPZ zone: %s", owner)
	}
	if owner == zone {
		return nil, nil
	}
	switch rr.Header().Rrtype {
	case dns.TypeCNAME:
		if strings.EqualFold(rr.(*dns.CNAME).Target, "rpz-passthru.") {
			// ponytail: passthru is an allow rule; it is skipped, not applied as an
			// allowlist entry, so it cannot override a wildcard block in the same zone.
			return nil, nil
		}
	case dns.TypeA, dns.TypeAAAA:
	default:
		return nil, nil
	}
	domain := strings.TrimSuffix(strings.TrimSuffix(owner, zone), ".")
	labels := strings.Split(domain, ".")
	switch labels[len(labels)-1] {
	case "rpz-ip", "rpz-nsdname", "rpz-nsip", "rpz-client-ip":
		return nil, nil // response/NS/client triggers, not a QNAME to block
	}
	if name, ok := normalizeDomain(domain); ok {
		return []string{name}, nil
	}
	return nil, nil
}

func (s *Service) rpzSOA(ctx context.Context, up rpzUpstream, master, zone string) (uint32, error) {
	m := new(dns.Msg)
	m.SetQuestion(zone, dns.TypeSOA)
	up.sign(m)
	c := &dns.Client{Timeout: 5 * time.Second, TsigSecret: up.tsigSecret()}
	r, _, err := c.ExchangeContext(ctx, m, master)
	if err != nil {
		return 0, fmt.Errorf("SOA query: %w", err)
	}
	if r.Truncated || r.Rcode != dns.RcodeSuccess {
		return 0, fmt.Errorf("SOA unusable: truncated=%t rcode=%s", r.Truncated, dns.RcodeToString[r.Rcode])
	}
	for _, a := range r.Answer {
		if soa, ok := a.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) {
			return soa.Serial, nil
		}
	}
	return 0, errors.New("no zone SOA in response")
}
