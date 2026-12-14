package collect

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestProbe(t *testing.T) {
	serve := func(rcode int) string {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			w.WriteMsg(m.SetRcode(q, rcode))
		})}
		go srv.ActivateAndServe()
		t.Cleanup(func() { srv.Shutdown() })
		return pc.LocalAddr().String()
	}
	ctx := context.Background()
	if got := Probe(ctx, serve(dns.RcodeSuccess)); got != "" {
		t.Fatal(got)
	}
	if got := Probe(ctx, serve(dns.RcodeServerFailure)); !strings.Contains(got, "SERVFAIL") {
		t.Fatal(got)
	}
}
