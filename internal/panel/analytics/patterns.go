package analytics

import (
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/billyriantono/dnsjos/internal/shared/api"
)

// groupOf is the AnalyticsGroup key of a stored (normalised) name.
func groupOf(group, name string) string {
	if group == api.AnalyticsGroupPattern {
		return pattern(name)
	}
	return registered(name)
}

// registered is a name's registered domain (eTLD+1), or the name when it has none.
func registered(name string) string {
	if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return d
	}
	return name
}

// pattern sorts an NXDOMAIN name into one of api.AnalyticsPatterns.
func pattern(name string) string {
	switch {
	case strings.HasSuffix(name, ".in-addr.arpa") || strings.HasSuffix(name, ".ip6.arpa"):
		return "reverse"
	case strings.HasPrefix(name, "_") || strings.Contains(name, "._"):
		return "service"
	case localName(name):
		return "local"
	}
	label, _, _ := strings.Cut(registered(name), ".")
	if randomLabel(label) {
		return "random"
	}
	return "other"
}

// localName: a single label, home.arpa, or a TLD the public suffix list does not know
// (.lan, .local, router names, or an IP address appended as a search suffix).
func localName(name string) bool {
	i := strings.LastIndexByte(name, '.')
	if i < 0 || name == "home.arpa" || strings.HasSuffix(name, ".home.arpa") {
		return true
	}
	_, icann := publicsuffix.PublicSuffix(name[i+1:])
	return !icann
}

// randomLabel reports whether a registered label looks machine-made, as domain
// generation algorithms (DGA) make them: long, letters and digits interleaved, or
// hardly any vowels.
// ponytail: a shape heuristic, no n-gram model. On production NXDOMAIN names it caught
// 98% of one DGA's 2,056 names and flagged no other NXDOMAIN name; it also fits some
// real names (msftconnecttest), so it only ever runs on names that did not resolve.
func randomLabel(l string) bool {
	if len(l) < 10 {
		return false
	}
	digits, vowels, flips := 0, 0, 0
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z':
			if strings.IndexByte("aeiouy", c) >= 0 {
				vowels++
			}
		default:
			return false
		}
		if i > 0 && isDigit(l[i-1]) != isDigit(c) {
			flips++
		}
	}
	letters := len(l) - digits
	switch {
	case letters == 0:
		return false
	case flips >= 3: // 7xq2mz9kw4trb
		return true
	case len(l) < 12:
		return false
	case flips == 2 && !isDigit(l[0]): // digits inside letters: qmvtrdkwzbhl7ec
		return true
	}
	return float64(vowels)/float64(letters) < 0.25 // zkqvrtwmbplxnhg
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
