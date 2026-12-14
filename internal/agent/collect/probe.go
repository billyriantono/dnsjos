package collect

import (
	"context"
	"time"

	"github.com/miekg/dns"
)

// Probe sends one real query (". NS", answerable by any recursor) to the local dnsdist at
// addr and returns "" when it got a proper reply (NOERROR or NXDOMAIN), else what went
// wrong. It is the health gate's proof that the node resolves after an apply or upgrade:
// node traffic is no proof, clients may have moved to another node meanwhile.
func Probe(ctx context.Context, addr string) string {
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeNS)
	r, _, err := (&dns.Client{Timeout: 3 * time.Second}).ExchangeContext(ctx, m, addr)
	switch {
	case err != nil:
		return "no reply from " + addr + ": " + err.Error()
	case r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError:
		return addr + " answered " + dns.RcodeToString[r.Rcode]
	}
	return ""
}
