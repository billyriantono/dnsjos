package dnstap

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	dt "github.com/dnstap/golang-dnstap"
	"github.com/miekg/dns"

	"github.com/billyriantono/dnsjos/internal/agent/client"
	"github.com/billyriantono/dnsjos/internal/shared/api"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func frame(t *testing.T, typ dt.Message_Type, name string, qtype uint16, at time.Time) *dt.Dnstap {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	sec, nsec := uint64(at.Unix()), uint32(0)
	msg := &dt.Message{Type: &typ}
	if typ == dt.Message_CLIENT_QUERY {
		msg.QueryMessage, msg.QueryTimeSec, msg.QueryTimeNsec = wire, &sec, &nsec
	} else {
		msg.ResponseMessage, msg.ResponseTimeSec, msg.ResponseTimeNsec = wire, &sec, &nsec
	}
	kind := dt.Dnstap_MESSAGE
	return &dt.Dnstap{Type: &kind, Identity: []byte("node1"), Message: msg}
}

func TestServeAggregates(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	agg := &Agg{Cap: 3, Loc: time.UTC}
	done := make(chan error)
	go func() { done <- Serve(ctx, l, agg.Observe, discard) }()

	day1 := time.Date(2026, 9, 26, 23, 59, 0, 0, time.UTC)
	day2 := day1.Add(2 * time.Minute)
	frames := []*dt.Dnstap{
		frame(t, dt.Message_CLIENT_QUERY, "Blocked.Example.", dns.TypeA, day1),
		frame(t, dt.Message_CLIENT_QUERY, "blocked.example.", dns.TypeA, day1),
		frame(t, dt.Message_CLIENT_QUERY, "blocked.example.", dns.TypeHTTPS, day1),
		frame(t, dt.Message_CLIENT_RESPONSE, "ip.example.", dns.TypeA, day2),
		frame(t, dt.Message_CLIENT_QUERY, "overflow1.example.", dns.TypeA, day2), // over the cap
		frame(t, dt.Message_CLIENT_QUERY, "overflow2.example.", dns.TypeA, day2),
		frame(t, dt.Message_RESOLVER_QUERY, "ignored.example.", dns.TypeA, day2),
	}
	// Two connections, like dnsdist's reconnecting logger.
	for _, part := range [][]*dt.Dnstap{frames[:3], frames[3:]} {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		w, err := dt.NewWriter(c, &dt.WriterOptions{Bidirectional: true, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.WriteFrame([]byte{0xff, 0x01, 0x02}); err != nil { // garbage must be skipped
			t.Fatal(err)
		}
		enc := dt.NewEncoder(w)
		for _, f := range part {
			if err := enc.Encode(f); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil { // STOP → FINISH handshake: all frames were read
			t.Fatal(err)
		}
		c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	var items []api.BlockedItem
	for len(items) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		agg.mu.Lock()
		n := len(agg.m)
		agg.mu.Unlock()
		if n == 4 {
			items = agg.Take()
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Day+items[i].QName+items[i].QType < items[j].Day+items[j].QName+items[j].QType
	})
	want := []api.BlockedItem{
		{Day: "2026-09-26", QName: "blocked.example", QType: "A", Count: 2},
		{Day: "2026-09-26", QName: "blocked.example", QType: "HTTPS", Count: 1},
		{Day: "2026-09-27", QName: "_other_", QType: "_other_", Count: 2},
		{Day: "2026-09-27", QName: "ip.example", QType: "A", Count: 1},
	}
	if len(items) != len(want) {
		t.Fatalf("items: %+v", items)
	}
	for i := range want {
		if items[i] != want[i] {
			t.Fatalf("item %d: got %+v want %+v", i, items[i], want[i])
		}
	}
	if len(agg.Take()) != 0 {
		t.Fatal("Take must start a new window")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestSpool(t *testing.T) {
	dir := t.TempDir()
	var got []api.BlockedBatch
	fail := errors.New("panel down")
	s := &Spool[api.BlockedBatch]{Dir: dir, MaxFiles: 2, Log: discard, Post: func(_ context.Context, _ string, b api.BlockedBatch) error {
		if fail != nil {
			return fail
		}
		got = append(got, b)
		return nil
	}}
	item := func(n int64) []api.BlockedBatch {
		return BlockedBatches([]api.BlockedItem{{Day: "2026-09-27", QName: "x", QType: "A", Count: n}})
	}
	s.Flush(context.Background(), item(1))
	s.Flush(context.Background(), item(2))
	s.Flush(context.Background(), item(3)) // over MaxFiles: the oldest is dropped
	if f := s.files(); len(f) != 2 {
		t.Fatalf("spool files: %v", f)
	}
	fail = nil
	s.Flush(context.Background(), item(4))
	if len(got) != 3 || got[0].Items[0].Count != 2 || got[1].Items[0].Count != 3 || got[2].Items[0].Count != 4 {
		t.Fatalf("delivered: %+v", got)
	}
	if f := s.files(); len(f) != 0 {
		t.Fatalf("spool not drained: %v", f)
	}
	// a permanent rejection drops the batch instead of retrying forever
	fail = &client.StatusError{Code: 400}
	s.Flush(context.Background(), item(5))
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("rejected batch was spooled: %v", ents)
	}

	// MaxBytes keeps only the newest batches that fit
	fail = errors.New("panel down")
	s.MaxFiles, s.MaxBytes = 10, 150
	for n := range int64(4) {
		s.Flush(context.Background(), item(10+n))
	}
	if f := s.files(); len(f) != 2 || !strings.Contains(read(f[1]), `"count":13`) {
		t.Fatalf("spool by size: %v", f)
	}
}

func read(p string) string { b, _ := os.ReadFile(p); return string(b) }

// TestBlockedBatchesByteBound: long qnames must not push a batch over the panel's
// 10 MiB body limit (a 400 there drops the batch for good).
func TestBlockedBatchesByteBound(t *testing.T) {
	long := strings.Repeat("a", 230) + ".blocked.example"
	items := make([]api.BlockedItem, 120000)
	for i := range items {
		items[i] = api.BlockedItem{Day: "2026-01-02", QName: long, QType: "A", Count: 1}
		if i%2 == 0 {
			items[i].QName = "x.example"
		}
	}
	n := 0
	for _, b := range BlockedBatches(items) {
		raw, _ := json.Marshal(b)
		if len(raw) > 10<<20 || len(b.Items) > chunk {
			t.Fatalf("batch of %d items is %d bytes", len(b.Items), len(raw))
		}
		n += len(b.Items)
	}
	if n != len(items) {
		t.Fatalf("items %d, want %d", n, len(items))
	}
	if got := len(BlockedBatches(items[:0])); got != 0 {
		t.Fatalf("empty window: %d batches", got)
	}
}

// TestSpoolKeepsKey: a batch keeps its idempotency key across a failed post and the
// replay from the spool, so the panel can drop a batch it already committed.
func TestSpoolKeepsKey(t *testing.T) {
	var keys []string
	fail := errors.New("answer lost")
	s := &Spool[api.BlockedBatch]{Dir: t.TempDir(), Log: discard, Post: func(_ context.Context, key string, b api.BlockedBatch) error {
		keys = append(keys, key)
		return fail
	}}
	batches := BlockedBatches([]api.BlockedItem{{Day: "2026-09-27", QName: "x", QType: "A", Count: 1}})
	s.Flush(context.Background(), batches)
	fail = nil
	s.Flush(context.Background(), nil)
	if len(keys) != 2 || keys[0] == "" || keys[0] != keys[1] {
		t.Fatalf("keys: %q", keys)
	}
	s.Flush(context.Background(), batches) // a new batch gets a new key
	if len(keys) != 3 || keys[2] == keys[0] {
		t.Fatalf("keys: %q", keys)
	}
}

// The client address reaches the observer; IPv4-mapped IPv6 is unmapped.
func TestServeClientAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 4)
	go func() {
		_ = Serve(ctx, l, func(_ time.Time, c netip.Addr, _ *dns.Msg) { got <- c.String() }, discard)
	}()
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	var frames []*dt.Dnstap
	for _, a := range [][]byte{
		net.ParseIP("100.65.255.230").To4(),
		net.ParseIP("100.65.255.231"), // 16-byte IPv4-mapped form
		net.ParseIP("2001:db8::10"),
		nil,
	} {
		f := frame(t, dt.Message_CLIENT_RESPONSE, "x.example.", dns.TypeA, at)
		f.Message.QueryAddress = a
		frames = append(frames, f)
	}
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	w, err := dt.NewWriter(c, &dt.WriterOptions{Bidirectional: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	enc := dt.NewEncoder(w)
	for _, f := range frames {
		if err := enc.Encode(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	var out []string
	for range frames {
		select {
		case s := <-got:
			out = append(out, s)
		case <-time.After(3 * time.Second):
			t.Fatalf("got %v", out)
		}
	}
	if strings.Join(out, " ") != "100.65.255.230 100.65.255.231 2001:db8::10 invalid IP" {
		t.Fatalf("clients %v", out)
	}
}
