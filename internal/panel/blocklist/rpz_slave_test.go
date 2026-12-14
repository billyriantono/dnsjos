package blocklist

// Tests for the RPZ slave (SPEC §7.7). A fake RPZ master runs on a random localhost TCP
// port with miekg/dns; the panel pulls SOA then AXFR/IXFR and writes the transferred
// domains into the paired source's file, which the normal build then turns into a CDB.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/billyriantono/dnsjos/internal/shared/api"
)

const (
	rpzZone  = "rpz.example."
	tsigName = "sync.key."
	tsigB64  = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=" // 32 bytes, base64
)

// fakeRPZ is a minimal RPZ master: it answers the zone SOA and serves AXFR. An IXFR from
// a serial it still remembers gets a real RFC 1995 delta chain; any other IXFR gets a full
// AXFR, which RFC 1995 permits. TSIG is enforced when tsigKey is set.
type fakeRPZ struct {
	mu       sync.Mutex
	serial   uint32
	domains  []string // blocked owners, no trailing dot
	tsigKey  string
	axfrHit  int
	deltaHit int           // IXFRs answered with difference sequences
	history  []zoneVersion // every set() version, oldest first, for IXFR deltas
	ixfrSeen *uint32       // the client serial from the last IXFR request
	tcp      *dns.Server
	udp      *dns.Server
	addr     string
}

func newFakeRPZ(t *testing.T) *fakeRPZ {
	t.Helper()
	m := &fakeRPZ{}
	m.set(1, "a.com", "b.com")
	// Reserve a free port, then serve UDP (SOA) and TCP (transfer) on it.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	m.addr = fmt.Sprintf("127.0.0.1:%d", port)
	mux := dns.NewServeMux()
	mux.HandleFunc(rpzZone, m.handle)
	mux.HandleFunc(".", m.handle)
	m.udp = &dns.Server{PacketConn: pc, Net: "udp", Handler: mux, TsigSecret: m.tsigSecrets()}
	ln, err := net.Listen("tcp", m.addr)
	if err != nil {
		t.Fatal(err)
	}
	m.tcp = &dns.Server{Listener: ln, Net: "tcp", Handler: mux, TsigSecret: m.tsigSecrets()}
	go m.tcp.ActivateAndServe()
	go m.udp.ActivateAndServe()
	t.Cleanup(func() { _ = m.tcp.Shutdown(); _ = m.udp.Shutdown() })
	return m
}

func (m *fakeRPZ) set(serial uint32, domains ...string) {
	m.mu.Lock()
	m.serial, m.domains = serial, domains
	if n := len(m.history); n > 0 && m.history[n-1].serial == serial {
		m.history = m.history[:n-1]
	}
	m.history = append(m.history, zoneVersion{serial, domains})
	m.mu.Unlock()
}

type zoneVersion struct {
	serial  uint32
	domains []string
}

// tsigSecrets is the server's TSIG keyring; empty until a test enables TSIG (the servers
// read it per request, so setting m.tsigKey before the first sync is enough).
func (m *fakeRPZ) tsigSecrets() map[string]string {
	return map[string]string{dns.Fqdn(tsigName): tsigB64}
}

func (m *fakeRPZ) handle(w dns.ResponseWriter, req *dns.Msg) {
	if m.tsigKey != "" {
		if err := w.TsigStatus(); err != nil {
			mm := new(dns.Msg)
			mm.SetRcode(req, dns.RcodeNotAuth)
			_ = w.WriteMsg(mm)
			return
		}
	}
	if len(req.Question) == 0 {
		return
	}
	q := req.Question[0]
	switch q.Qtype {
	case dns.TypeSOA:
		out := new(dns.Msg)
		out.SetReply(req)
		out.Authoritative = true
		out.Answer = []dns.RR{m.soa()}
		_ = w.WriteMsg(out)
	case dns.TypeAXFR, dns.TypeIXFR:
		if q.Qtype == dns.TypeIXFR && len(req.Question) == 1 {
			// Record the client serial for assertions; serve a full transfer anyway.
			if soa, ok := soaOf(req); ok {
				m.mu.Lock()
				m.ixfrSeen = &soa
				m.mu.Unlock()
				if m.serveDelta(w, req, soa) {
					return
				}
			}
		}
		m.serveTransfer(w, req)
	default:
		out := new(dns.Msg)
		out.SetReply(req)
		_ = w.WriteMsg(out)
	}
}

func soaOf(req *dns.Msg) (uint32, bool) {
	// The IXFR request's authority section carries the client's SOA.
	for _, rr := range req.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa.Serial, true
		}
	}
	return 0, false
}

func (m *fakeRPZ) soa() *dns.SOA {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.soaLocked()
}

// soaLocked builds the SOA; the caller holds m.mu.
func (m *fakeRPZ) soaLocked() *dns.SOA {
	return &dns.SOA{Hdr: dns.RR_Header{Name: rpzZone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns: "ns1." + rpzZone, Mbox: "hostmaster." + rpzZone, Serial: m.serial,
		Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60}
}

func (m *fakeRPZ) records() []dns.RR {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recordsLocked()
}

// recordsLocked builds the zone RRs; the caller holds m.mu.
func (m *fakeRPZ) recordsLocked() []dns.RR {
	rrs := []dns.RR{m.soaLocked()}
	for _, d := range m.domains {
		rrs = append(rrs, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: d + "." + rpzZone, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: "block.example.",
		})
	}
	rrs = append(rrs, m.soaLocked())
	return rrs
}

// serveTransfer streams a full zone (SOA ... SOA) over the transfer channel.
func (m *fakeRPZ) serveTransfer(w dns.ResponseWriter, req *dns.Msg) {
	m.mu.Lock()
	m.axfrHit++
	recs := m.recordsLocked()
	m.mu.Unlock()
	ch := make(chan *dns.Envelope)
	go func() {
		ch <- &dns.Envelope{RR: recs}
		close(ch)
	}()
	t := &dns.Transfer{}
	if err := t.Out(w, req, ch); err != nil {
		// Out cannot report over the wire; nothing else to do in a fake.
		_ = err
	}
}

// serveDelta answers an IXFR from client serial `from` with RFC 1995 difference
// sequences, one per remembered version step:
// SOA(new), [SOA(v_i), deletions..., SOA(v_i+1), additions...]..., SOA(new).
// It reports false when `from` is unknown or current, so the caller sends a full zone.
func (m *fakeRPZ) serveDelta(w dns.ResponseWriter, req *dns.Msg, from uint32) bool {
	m.mu.Lock()
	start := -1
	for i, v := range m.history {
		if v.serial == from {
			start = i
		}
	}
	if start < 0 || start == len(m.history)-1 {
		m.mu.Unlock()
		return false
	}
	m.deltaHit++
	soaAt := func(serial uint32) dns.RR {
		soa := m.soaLocked()
		soa.Serial = serial
		return soa
	}
	rrs := []dns.RR{m.soaLocked()}
	for i := start; i < len(m.history)-1; i++ {
		prev, next := m.history[i], m.history[i+1]
		rrs = append(rrs, soaAt(prev.serial))
		rrs = append(rrs, cnames(without(prev.domains, next.domains))...)
		rrs = append(rrs, soaAt(next.serial))
		rrs = append(rrs, cnames(without(next.domains, prev.domains))...)
	}
	rrs = append(rrs, m.soaLocked())
	m.mu.Unlock()
	ch := make(chan *dns.Envelope, 1)
	ch <- &dns.Envelope{RR: rrs}
	close(ch)
	_ = (&dns.Transfer{}).Out(w, req, ch)
	return true
}

// without returns the names in a that are not in b.
func without(a, b []string) []string {
	var out []string
	for _, n := range a {
		if !slices.Contains(b, n) {
			out = append(out, n)
		}
	}
	return out
}

func cnames(domains []string) []dns.RR {
	rrs := make([]dns.RR, 0, len(domains))
	for _, d := range domains {
		rrs = append(rrs, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: d + "." + rpzZone, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: ".",
		})
	}
	return rrs
}

// startFakeRPZ builds a fake master and returns it with the host:port clients dial.
func startFakeRPZ(t *testing.T) *fakeRPZ { return newFakeRPZ(t) }

// insertUpstream creates a source of kind rpz_domains plus the paired upstream row and
// returns their ids and the upstream struct the sync uses.
func insertUpstream(t *testing.T, s *Service, master *fakeRPZ, tsig bool) (srcID, upID string) {
	t.Helper()
	ctx := context.Background()
	srcID = addSource(t, s.d.Pool, "komdigi", api.SourceRPZDomains, "", "")
	key, secret := "", ""
	if tsig {
		key, secret = tsigName, tsigB64
	}
	if err := s.d.Pool.QueryRow(ctx, `INSERT INTO rpz_upstreams
		(name, upstream, zone, tsig_key, tsig_secret, interval_s, source_id)
		VALUES ('komdigi', $1, $2, $3, $4, 900, $5) RETURNING id::text`,
		master.addr, rpzZone, key, secret, srcID).Scan(&upID); err != nil {
		t.Fatal(err)
	}
	return srcID, upID
}

// loadUpstream reads the rpzUpstream the sync needs for one id.
func loadUpstream(t *testing.T, s *Service, id string) rpzUpstream {
	t.Helper()
	up, err := scanRPZUpstream(s.d.Pool.QueryRow(context.Background(),
		"SELECT "+rpzCols+" FROM rpz_upstreams u JOIN blocklist_sources s ON s.id = u.source_id WHERE u.id = $1", id))
	if err != nil {
		t.Fatal(err)
	}
	return up
}

// zoneFile is what the slave last wrote for a source ("" before any transfer).
func zoneFile(t *testing.T, s *Service, srcID string) string {
	t.Helper()
	b, err := os.ReadFile(s.sourcePath(srcID))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// sortedLines sorts a zone file's names: transfers write them in stream order.
func sortedLines(content string) string {
	names := strings.Fields(content)
	slices.Sort(names)
	return strings.Join(names, "\n") + "\n"
}

// seedZoneFile stands in for an earlier successful transfer.
func seedZoneFile(t *testing.T, s *Service, srcID, content string) {
	t.Helper()
	path := s.sourcePath(srcID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A first sync (serial 0) does a full AXFR and writes the transferred domains into the
// source file; a build then blocks exactly those domains.
func TestRPZSlaveFullTransferFillsSource(t *testing.T) {
	s, pool := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(7, "ads.example", "track.example")

	srcID, upID := insertUpstream(t, s, master, false)
	up := loadUpstream(t, s, upID)
	if up.Serial != 0 {
		t.Fatalf("fresh upstream serial = %d, want 0", up.Serial)
	}
	if err := s.rpzSyncUpstream(context.Background(), up, true); err != nil {
		t.Fatal(err)
	}

	var serial uint32
	var total int
	if err := pool.QueryRow(context.Background(),
		"SELECT serial, total_domains FROM rpz_upstreams WHERE source_id = $1",
		srcID).Scan(&serial, &total); err != nil {
		t.Fatal(err)
	}
	if serial != 7 {
		t.Fatalf("serial = %d, want 7", serial)
	}
	if total != 2 {
		t.Fatalf("total_domains = %d, want 2", total)
	}
	content := zoneFile(t, s, srcID)
	for _, d := range []string{"ads.example", "track.example"} {
		if !strings.Contains(content, d) {
			t.Fatalf("content missing %q:\n%s", d, content)
		}
	}
	if master.axfrHit == 0 {
		t.Fatal("master saw no AXFR")
	}

	// The build treats the slave source like any manual one.
	b := buildScope(t, s, "")
	if cur, err := Current(context.Background(), pool, ""); err != nil || cur == nil || cur.ID != b.ID {
		t.Fatalf("current after RPZ sync/build = %+v, err=%v", cur, err)
	}
	if !blockedIn(t, s, b, "ads.example") || !blockedIn(t, s, b, "track.example") {
		t.Fatalf("build did not block the transferred domains")
	}
}

// When the upstream serial is unchanged, the sync only checks the SOA: no transfer runs and
// content stays, but last_sync_at advances so the interval gate holds until the next check.
func TestRPZSlaveSkipsUnchangedSerial(t *testing.T) {
	s, pool := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(5, "keep.example")
	srcID, upID := insertUpstream(t, s, master, false)

	up := loadUpstream(t, s, upID)
	if err := s.rpzSyncUpstream(context.Background(), up, true); err != nil {
		t.Fatal(err)
	}
	var lastSync1, lastSync2 *string
	if err := pool.QueryRow(context.Background(), "SELECT last_sync_at::text FROM rpz_upstreams WHERE id = $1", upID).Scan(&lastSync1); err != nil {
		t.Fatal(err)
	}

	// Second sync with the same upstream serial: SOA only, no AXFR/IXFR.
	hits := master.axfrHit
	up = loadUpstream(t, s, upID)
	if err := s.rpzSyncUpstream(context.Background(), up, true); err != nil {
		t.Fatal(err)
	}
	if master.axfrHit != hits || master.ixfrSeen != nil {
		t.Fatalf("unchanged serial transferred: axfr %d -> %d, ixfr %v", hits, master.axfrHit, master.ixfrSeen)
	}
	if err := pool.QueryRow(context.Background(), "SELECT last_sync_at::text FROM rpz_upstreams WHERE id = $1", upID).Scan(&lastSync2); err != nil {
		t.Fatal(err)
	}
	if lastSync1 == nil || lastSync2 == nil || *lastSync2 <= *lastSync1 {
		t.Fatalf("last_sync_at did not advance on an unchanged serial: %v -> %v", lastSync1, lastSync2)
	}
	if content := zoneFile(t, s, srcID); content != "keep.example\n" {
		t.Fatalf("content changed on an unchanged serial: %q", content)
	}
}

// A serial bump uses IXFR (client sends its serial) and replaces the content with the new
// domain set.
func TestRPZSlaveIncrementalUpdate(t *testing.T) {
	s, pool := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(1, "old.example")
	srcID, upID := insertUpstream(t, s, master, false)

	up := loadUpstream(t, s, upID)
	if err := s.rpzSyncUpstream(context.Background(), up, true); err != nil {
		t.Fatal(err)
	}

	master.set(2, "old.example", "new.example")
	up = loadUpstream(t, s, upID)
	if err := s.rpzSyncUpstream(context.Background(), up, true); err != nil {
		t.Fatal(err)
	}

	// The second transfer must have been an IXFR carrying the local serial 1.
	if master.ixfrSeen == nil || *master.ixfrSeen != 1 {
		t.Fatalf("IXFR client serial = %v, want 1", master.ixfrSeen)
	}
	var serial uint32
	if err := pool.QueryRow(context.Background(), "SELECT serial FROM rpz_upstreams WHERE id = $1", upID).Scan(&serial); err != nil {
		t.Fatal(err)
	}
	if serial != 2 {
		t.Fatalf("serial = %d, want 2", serial)
	}
	if content := zoneFile(t, s, srcID); !strings.Contains(content, "new.example") || !strings.Contains(content, "old.example") {
		t.Fatalf("content after update = %q", content)
	}
}

// A real RFC 1995 delta (SOA(new), SOA(old), deletions, SOA(new), additions, SOA(new)),
// here chained over two serial steps, is applied onto the stored set: removed domains go,
// added ones come, untouched ones stay, and no full AXFR is pulled.
func TestRPZSlaveAppliesIXFRDelta(t *testing.T) {
	s, pool := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(10, "keep.example", "gone.example", "flip.example")
	srcID, upID := insertUpstream(t, s, master, false)
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
		t.Fatal(err)
	}
	axfrs := master.axfrHit

	// Two versions behind: 10 -> 11 drops gone+flip and adds new; 11 -> 12 re-adds flip.
	master.set(11, "keep.example", "new.example")
	master.set(12, "keep.example", "new.example", "flip.example")
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
		t.Fatal(err)
	}
	if master.deltaHit != 1 || master.axfrHit != axfrs {
		t.Fatalf("want one delta IXFR and no AXFR: delta=%d axfr %d -> %d", master.deltaHit, axfrs, master.axfrHit)
	}
	var serial uint32
	var total int
	if err := pool.QueryRow(context.Background(), "SELECT serial, total_domains FROM rpz_upstreams WHERE id = $1",
		upID).Scan(&serial, &total); err != nil {
		t.Fatal(err)
	}
	content := sortedLines(zoneFile(t, s, srcID))
	if want := "flip.example\nkeep.example\nnew.example\n"; content != want || serial != 12 || total != 3 {
		t.Fatalf("after delta: serial=%d total=%d content=%q, want serial=12 total=3 content=%q", serial, total, content, want)
	}
}

// A dead first master fails over to the next one in the list.
func TestRPZSlaveFailsOverToNextMaster(t *testing.T) {
	s, pool := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(3, "ads.example")
	srcID, upID := insertUpstream(t, s, master, false)
	exec(t, pool, `UPDATE rpz_upstreams SET upstream = $2 WHERE id = $1`, upID, "127.0.0.1:1, "+master.addr)
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
		t.Fatal(err)
	}
	if up := loadUpstream(t, s, upID); up.Serial != 3 || up.LastError != "" || zoneFile(t, s, srcID) != "ads.example\n" {
		t.Fatalf("after failover: serial=%d err=%q file=%q", up.Serial, up.LastError, zoneFile(t, s, srcID))
	}
}

// With two masters of one zone the newest serial wins, list order breaks ties, and a
// master that falls behind is never transferred from while another is level.
func TestRPZSlaveMastersNewestWins(t *testing.T) {
	s, pool := newProfileSvc(t)
	m1, m2 := startFakeRPZ(t), startFakeRPZ(t)
	m1.set(5, "a.example")
	m2.set(5, "a.example")
	srcID, upID := insertUpstream(t, s, m1, false)
	exec(t, pool, `UPDATE rpz_upstreams SET upstream = $2 WHERE id = $1`, upID, m1.addr+", "+m2.addr)
	sync := func() {
		t.Helper()
		if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	if m1.axfrHit != 1 || m2.axfrHit != 0 {
		t.Fatalf("first sync: m1 %d / m2 %d AXFRs, want the first master", m1.axfrHit, m2.axfrHit)
	}

	m2.set(6, "a.example", "b.example") // m1 lags behind
	sync()
	if up := loadUpstream(t, s, upID); up.Serial != 6 || m2.deltaHit != 1 ||
		sortedLines(zoneFile(t, s, srcID)) != "a.example\nb.example\n" {
		t.Fatalf("newer master: serial=%d deltas=%d file=%q", up.Serial, m2.deltaHit, zoneFile(t, s, srcID))
	}

	a1, a2, d1, d2 := m1.axfrHit, m2.axfrHit, m1.deltaHit, m2.deltaHit
	sync() // m1 is behind, m2 level: nothing to do, and never back to m1's older zone
	if m1.axfrHit != a1 || m2.axfrHit != a2 || m1.deltaHit != d1 || m2.deltaHit != d2 || loadUpstream(t, s, upID).Serial != 6 {
		t.Fatalf("behind master transferred: serial=%d", loadUpstream(t, s, upID).Serial)
	}
}

// When every master is behind the local serial the zone was reset; the sync follows it.
func TestRPZSlaveFollowsZoneReset(t *testing.T) {
	s, _ := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(9, "old.example")
	srcID, upID := insertUpstream(t, s, master, false)
	for range 2 {
		if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
			t.Fatal(err)
		}
		master.set(2, "fresh.example")
	}
	if up := loadUpstream(t, s, upID); up.Serial != 2 || zoneFile(t, s, srcID) != "fresh.example\n" {
		t.Fatalf("after reset: serial=%d file=%q", up.Serial, zoneFile(t, s, srcID))
	}
}

func TestValidMasters(t *testing.T) {
	for in, ok := range map[string]bool{
		"10.0.0.1": true, "10.0.0.1:5353, rpz.example.net": true, "a b,c": true,
		"[2001:db8::1]:53,2001:db8::2": true,
		"":                             false, " , ": false, "h:abc": false, "h:0": false, "1.2.3.4:53:1": false,
		"a,b,c,d,e,f,g,h,i": false,
	} {
		if got := validMasters(in) == ""; got != ok {
			t.Errorf("validMasters(%q) ok = %t, want %t (%s)", in, got, ok, validMasters(in))
		}
	}
}

// A lost zone file (new data dir) re-transfers even when the master's serial is unchanged.
func TestRPZSlaveRetransfersLostFile(t *testing.T) {
	s, _ := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(5, "keep.example")
	srcID, upID := insertUpstream(t, s, master, false)
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
		t.Fatal(err)
	}
	os.Remove(s.sourcePath(srcID))
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
		t.Fatal(err)
	}
	if content := zoneFile(t, s, srcID); content != "keep.example\n" {
		t.Fatalf("lost file not re-transferred: %q", content)
	}
}

// A transfer failure is recorded on the upstream's last_error and returned to the caller.
func TestRPZSlaveErrorRecorded(t *testing.T) {
	s, pool := newProfileSvc(t)
	// An upstream pointing at a closed port fails to reach the master.
	srcID := addSource(t, pool, "komdigi", api.SourceRPZDomains, "", "")
	var upID string
	if err := pool.QueryRow(context.Background(), `INSERT INTO rpz_upstreams
		(name, upstream, zone, interval_s, source_id) VALUES ('komdigi', '127.0.0.1:1', $1, 900, $2) RETURNING id::text`,
		rpzZone, srcID).Scan(&upID); err != nil {
		t.Fatal(err)
	}
	up := loadUpstream(t, s, upID)
	if err := s.rpzSyncUpstream(context.Background(), up, true); err == nil {
		t.Fatal("sync against a dead master succeeded")
	}
	var lastErr string
	if err := pool.QueryRow(context.Background(), "SELECT last_error FROM rpz_upstreams WHERE id = $1", upID).Scan(&lastErr); err != nil {
		t.Fatal(err)
	}
	if lastErr == "" {
		t.Fatal("last_error was not recorded")
	}
	// The failed attempt counts for the interval gate: the scheduled job must not
	// re-dial the dead master on the next tick.
	if last, err := lastRPZSync(context.Background(), pool, upID); err != nil || last == nil {
		t.Fatalf("failed attempt did not stamp last_sync_at: %v, %v", last, err)
	}
}

// A transfer yielding zero domains must not replace a zone that last synced non-empty.
func TestRPZSlaveRefusesEmptyTransferOverKnownZone(t *testing.T) {
	s, pool := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(1, "keep.example")
	srcID, upID := insertUpstream(t, s, master, false)
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
		t.Fatal(err)
	}
	master.set(2)                                                            // the zone answers its SOA but carries no blocking records
	exec(t, pool, `UPDATE rpz_upstreams SET serial = 0 WHERE id = $1`, upID) // force the AXFR path
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err == nil {
		t.Fatal("empty transfer over a known zone succeeded")
	}
	if content := zoneFile(t, s, srcID); content != "keep.example\n" {
		t.Fatalf("empty transfer wiped content: %q", content)
	}
}

// A sync that read an older serial than the stored one (another sync committed while it
// was transferring) must not overwrite the newer content and serial.
func TestRPZSlaveStaleSyncDoesNotOverwrite(t *testing.T) {
	s, pool := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.set(1, "one.example")
	srcID, upID := insertUpstream(t, s, master, false)
	stale := loadUpstream(t, s, upID) // serial 0, as a concurrent sync would have read it
	master.set(2, "two.example")
	if err := s.rpzSyncUpstream(context.Background(), loadUpstream(t, s, upID), true); err != nil {
		t.Fatal(err)
	}
	master.set(3, "three.example")
	if err := s.rpzSyncUpstream(context.Background(), stale, true); err != nil {
		t.Fatal(err)
	}
	var serial uint32
	if err := pool.QueryRow(context.Background(), "SELECT serial FROM rpz_upstreams WHERE source_id = $1", srcID).Scan(&serial); err != nil {
		t.Fatal(err)
	}
	if content := zoneFile(t, s, srcID); serial != 2 || content != "two.example\n" {
		t.Fatalf("stale sync overwrote: serial=%d content=%q, want 2 / two.example", serial, content)
	}
}

func TestWithDefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1":           "10.0.0.1:53",
		"10.0.0.1:5353":      "10.0.0.1:5353",
		"rpz.example.net":    "rpz.example.net:53",
		"2001:db8::1":        "[2001:db8::1]:53",
		"[2001:db8::1]":      "[2001:db8::1]:53",
		"[2001:db8::1]:5353": "[2001:db8::1]:5353",
	} {
		if got := withDefaultPort(in); got != want {
			t.Errorf("withDefaultPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// RPZ policy: passthru CNAMEs are allow rules and rpz-ip/nsdname/nsip/client-ip owners
// are triggers; neither is a domain to block. Other actions (NXDOMAIN, drop) are.
func TestOwnerNamesRPZPolicy(t *testing.T) {
	cname := func(owner, target string) dns.RR {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: owner + "." + rpzZone, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: target}
	}
	for _, c := range []struct {
		rr   dns.RR
		want string
	}{
		{cname("bad.example", "."), "bad.example"},
		{cname("drop.example", "rpz-drop."), "drop.example"},
		{cname("ok.example", "rpz-passthru."), ""},
		{cname("32.1.0.0.10.rpz-ip", "."), ""},
		{cname("ns.bad.example.rpz-nsdname", "."), ""},
		{cname("32.1.2.0.192.rpz-nsip", "."), ""},
		{cname("32.5.0.0.10.rpz-client-ip", "rpz-passthru."), ""},
	} {
		names, err := ownerNames(c.rr, rpzZone)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(names, ","); got != c.want {
			t.Errorf("%s -> %q, want %q", c.rr.Header().Name, got, c.want)
		}
	}
}

// A failed transfer must never wipe the known-good content: the source keeps its
// old domains, the serial does not advance, and the error is recorded.
func TestRPZSlaveFailedTransferPreservesContent(t *testing.T) {
	s, pool := newProfileSvc(t)
	// Point the upstream at a dead port so the transfer fails.
	srcID := addSource(t, pool, "preserve", api.SourceRPZDomains, "", "")
	seedZoneFile(t, s, srcID, "keep.example\n")
	var upID string
	if err := pool.QueryRow(context.Background(), `INSERT INTO rpz_upstreams
		(name, upstream, zone, interval_s, source_id) VALUES ('preserve', '127.0.0.1:1', $1, 900, $2) RETURNING id::text`,
		rpzZone, srcID).Scan(&upID); err != nil {
		t.Fatal(err)
	}
	up := loadUpstream(t, s, upID)
	if err := s.rpzSyncUpstream(context.Background(), up, true); err == nil {
		t.Fatal("sync against a dead master succeeded")
	}
	var serial uint32
	if err := pool.QueryRow(context.Background(), "SELECT serial FROM rpz_upstreams WHERE source_id = $1", srcID).Scan(&serial); err != nil {
		t.Fatal(err)
	}
	if content := zoneFile(t, s, srcID); !strings.Contains(content, "keep.example") {
		t.Fatalf("failed sync wiped content = %q", content)
	}
	if serial != 0 {
		t.Fatalf("failed sync advanced serial to %d", serial)
	}
}

// With TSIG configured, a correctly signed transfer succeeds and a wrong secret fails.
func TestRPZSlaveTSIG(t *testing.T) {
	s, _ := newProfileSvc(t)
	master := startFakeRPZ(t)
	master.tsigKey = tsigName
	master.set(3, "signed.example")

	// Correct secret: the sync succeeds.
	srcID, upID := insertUpstream(t, s, master, true)
	up := loadUpstream(t, s, upID)
	if err := s.rpzSyncUpstream(context.Background(), up, true); err != nil {
		t.Fatalf("TSIG sync failed: %v", err)
	}
	if !strings.Contains(zoneFile(t, s, srcID), "signed.example") {
		t.Fatal("signed sync did not land")
	}

	// Wrong secret: the transfer must fail.
	bad := rpzUpstream{ID: up.ID, Upstream: master.addr, Zone: rpzZone,
		TSIGKey: tsigName, TSIGSecret: base64.StdEncoding.EncodeToString([]byte("wrongsecretwrongsecretwrongsecret1"))}
	if err := s.rpzSyncUpstream(context.Background(), bad, true); err == nil {
		t.Fatal("sync with a wrong TSIG secret succeeded")
	}
}

// The CRUD HTTP handlers: create pairs a source + upstream, list reads them back, patch
// renames and clears the serial, and delete cascades to the source.
func TestRPZUpstreamCRUDHTTP(t *testing.T) {
	_, pool, call := newHandlerSvc(t)

	var created api.RPZUpstream
	call("POST", "/api/v1/rpz/upstreams",
		`{"name":"komdigi","upstream":"192.0.2.1:53","zone":"rpz.example","interval_s":600,"tsig_key":"sync.key.","tsig_secret":"`+tsigB64+`"}`,
		201, &created)
	if created.ID == "" || !created.HasTSIG || created.Zone != rpzZone || created.IntervalS != 600 {
		t.Fatalf("created upstream = %+v", created)
	}
	if created.SourceID == "" {
		t.Fatal("create did not pair a source")
	}

	var list api.List[api.RPZUpstream]
	call("GET", "/api/v1/rpz/upstreams", "", 200, &list)
	if list.Total != 1 || list.Items[0].Name != "komdigi" {
		t.Fatalf("list = %+v", list)
	}

	// Patch renames and clears TSIG (key "" with no secret).
	var patched api.RPZUpstream
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"name":"komdigi-2","tsig_key":""}`, 200, &patched)
	if patched.Name != "komdigi-2" || patched.HasTSIG {
		t.Fatalf("patched = %+v", patched)
	}

	// The paired source is renamed in step.
	var srcName string
	if err := pool.QueryRow(context.Background(), "SELECT name FROM blocklist_sources WHERE id = $1", created.SourceID).Scan(&srcName); err != nil {
		t.Fatal(err)
	}
	if srcName != "komdigi-2" {
		t.Fatalf("paired source name = %q, want komdigi-2", srcName)
	}

	// Delete cascades to the source.
	call("DELETE", "/api/v1/rpz/upstreams/"+created.ID, "", 204, nil)
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM blocklist_sources WHERE id = $1", created.SourceID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("delete did not cascade to the source")
	}
	call("GET", "/api/v1/rpz/upstreams", "", 200, &list)
	if list.Total != 0 {
		t.Fatalf("upstream survived delete: %+v", list)
	}
}

// Validation: a TSIG secret without a key, and a bad interval, are rejected up front.
func TestRPZUpstreamCreateValidation(t *testing.T) {
	_, _, call := newHandlerSvc(t)
	call("POST", "/api/v1/rpz/upstreams", `{"name":"x","upstream":"h:53","zone":"z.","tsig_secret":"abc"}`, 400, nil)
	call("POST", "/api/v1/rpz/upstreams", `{"name":"x","upstream":"h:53","zone":"z.","interval_s":5}`, 400, nil)
	call("POST", "/api/v1/rpz/upstreams", `{"name":"","upstream":"h:53","zone":"z."}`, 400, nil)
	call("POST", "/api/v1/rpz/upstreams", `{"name":"x","upstream":"h:abc","zone":"z."}`, 400, nil)
	var two api.RPZUpstream
	call("POST", "/api/v1/rpz/upstreams", `{"name":"two","upstream":"192.0.2.1, 192.0.2.2:5353","zone":"z."}`, 201, &two)
	call("PATCH", "/api/v1/rpz/upstreams/"+two.ID, `{"upstream":" , "}`, 400, nil)
}

// PATCH treats TSIG as a pair: setting key+secret works, clearing with tsig_key:"" works,
// but a lone key or lone secret is a 400 (it would leave the upstream signing with no
// secret and fail every transfer).
func TestRPZUpstreamPatchTSIGPair(t *testing.T) {
	_, pool, call := newHandlerSvc(t)
	var created api.RPZUpstream
	call("POST", "/api/v1/rpz/upstreams", `{"name":"k","upstream":"h:53","zone":"z."}`, 201, &created)

	// Lone key without secret: 400.
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"tsig_key":"k."}`, 400, nil)
	// Non-empty secret without key: 400.
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"tsig_secret":"abc"}`, 400, nil)
	// Key with an empty secret: 400 (must send tsig_key:"" to clear).
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"tsig_key":"k.","tsig_secret":""}`, 400, nil)
	// Empty key with a non-empty secret: 400. It must not silently clear TSIG (a typo'd
	// key would otherwise disable signing and the browser dialog would report success).
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"tsig_key":"","tsig_secret":"abc"}`, 400, nil)

	// Setting the pair works and shows has_tsig.
	var setTSIG api.RPZUpstream
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"tsig_key":"k.","tsig_secret":"`+tsigB64+`"}`, 200, &setTSIG)
	if !setTSIG.HasTSIG {
		t.Fatalf("has_tsig = false after setting key+secret: %+v", setTSIG)
	}
	// The secret is write-only: it never reaches the audit log.
	var leaked int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE details::text LIKE '%' || $1 || '%'",
		tsigB64).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("TSIG secret in %d audit rows", leaked)
	}

	// Clearing with tsig_key:"" drops it.
	var cleared api.RPZUpstream
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"tsig_key":""}`, 200, &cleared)
	if cleared.HasTSIG {
		t.Fatalf("has_tsig = true after clearing: %+v", cleared)
	}
}

// Saving the dialog resends unchanged upstream/zone: that must not reset the serial (a full
// zone transfer); an actual upstream change must.
func TestRPZUpstreamPatchSerialReset(t *testing.T) {
	_, pool, call := newHandlerSvc(t)
	var created api.RPZUpstream
	call("POST", "/api/v1/rpz/upstreams", `{"name":"k","upstream":"h:53","zone":"z."}`, 201, &created)
	exec(t, pool, `UPDATE rpz_upstreams SET serial = 9 WHERE id = $1`, created.ID)
	var p api.RPZUpstream
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"upstream":"h:53","zone":"z","interval_s":120}`, 200, &p)
	if p.Serial != 9 {
		t.Fatalf("unchanged upstream reset serial to %d", p.Serial)
	}
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"upstream":"h2:53"}`, 200, &p)
	if p.Serial != 0 {
		t.Fatalf("new upstream kept serial %d", p.Serial)
	}
}

// An RPZ master can feed several profiles at once: create with profile_ids writes the join
// rows on the paired source, the listing reports the whole set, and a patch replaces it.
func TestRPZUpstreamProfileSetHTTP(t *testing.T) {
	_, pool, call := newHandlerSvc(t)
	a, b, c := newProfile(t, pool, "A"), newProfile(t, pool, "B"), newProfile(t, pool, "C")

	var created api.RPZUpstream
	call("POST", "/api/v1/rpz/upstreams",
		`{"name":"shared","upstream":"192.0.2.1:53","zone":"rpz.example","profile_ids":["`+a+`","`+b+`"]}`,
		201, &created)
	if len(created.ProfileIDs) != 2 || !contains(created.ProfileIDs, a) || !contains(created.ProfileIDs, b) {
		t.Fatalf("created profile_ids = %v, want {%s,%s}", created.ProfileIDs, a, b)
	}
	if len(created.ProfileNames) != 2 || created.ProfileID != created.ProfileIDs[0] {
		t.Fatalf("names/first mirror = %v / %q", created.ProfileNames, created.ProfileID)
	}
	if rows := joinCount(t, pool, created.SourceID); rows != 2 {
		t.Fatalf("paired source join rows = %d, want 2", rows)
	}

	// A patch moves the set to {B,C}.
	var patched api.RPZUpstream
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"profile_ids":["`+b+`","`+c+`"]}`, 200, &patched)
	if len(patched.ProfileIDs) != 2 || !contains(patched.ProfileIDs, b) || !contains(patched.ProfileIDs, c) || contains(patched.ProfileIDs, a) {
		t.Fatalf("patched profile_ids = %v", patched.ProfileIDs)
	}
	var legacy string
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce(profile_id::text, '') FROM blocklist_sources WHERE id = $1`, created.SourceID).
		Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	if legacy != b {
		t.Fatalf("legacy profile_id = %q, want the first profile %q", legacy, b)
	}

	// Empty set returns it to global on the paired source.
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID, `{"profile_ids":[]}`, 200, &patched)
	if len(patched.ProfileIDs) != 0 || patched.ProfileID != "" {
		t.Fatalf("global master = %+v", patched)
	}
	if rows := joinCount(t, pool, created.SourceID); rows != 0 {
		t.Fatalf("join rows after global = %d, want 0", rows)
	}

	// An unknown profile id is a 400 and leaves the (now empty) set untouched.
	call("PATCH", "/api/v1/rpz/upstreams/"+created.ID,
		`{"profile_ids":["00000000-0000-0000-0000-000000000000"]}`, 400, nil)
	if rows := joinCount(t, pool, created.SourceID); rows != 0 {
		t.Fatalf("failed patch changed the set: %d join rows", rows)
	}
}
