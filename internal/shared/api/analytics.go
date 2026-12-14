package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Analytics is the ConfigSpec section for fleet query analytics (SPEC §19).
type Analytics struct {
	Enabled    bool   `json:"enabled"`
	SampleRate int    `json:"sample_rate"` // log 1 in N responses; counts are multiplied back by N
	TopK       int    `json:"top_k"`       // Space-Saving sketch size per kind and day
	StreamAddr string `json:"stream_addr"` // dnstap framestream listener of the agent
}

func DefaultAnalytics() Analytics {
	return Analytics{Enabled: true, SampleRate: 1, TopK: 5000, StreamAddr: "127.0.0.1:6001"}
}

// UnmarshalJSON fills sections missing from specs stored before they existed with their
// defaults (a missing "analytics" would otherwise decode to an invalid zero value).
// "cname" and "speed_check" joined later (§6.11), so they start from the default section
// too: an empty AnswerMode renders as fastest-ip and an empty CNames is disabled.
func (s *ConfigSpec) UnmarshalJSON(b []byte) error {
	type plain ConfigSpec
	p := plain{Analytics: DefaultAnalytics(), SpeedCheck: DefaultConfigSpec().SpeedCheck}
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*s = ConfigSpec(p)
	return nil
}

// Top-list kinds of AnalyticsBatch.Tops and GET /api/v1/analytics?kind=.
const (
	AnalyticsQueried        = "queried"         // raw qname
	AnalyticsQueriedGrouped = "queried_grouped" // registered domain (eTLD+1), raw name when none
	AnalyticsNXDomain       = "nxdomain"        // qname of NXDOMAIN answers
	AnalyticsServfail       = "servfail"        // qname of SERVFAIL answers
	// AnalyticsNXDomainClients counts NXDOMAIN answers per client: an IPv4 address or an
	// IPv6 /64 ("2001:db8:1:2::/64"). Only while Settings.AnalyticsClientTracking is on.
	AnalyticsNXDomainClients = "nxdomain_clients"
)

var AnalyticsKinds = []string{AnalyticsQueried, AnalyticsQueriedGrouped, AnalyticsNXDomain, AnalyticsServfail, AnalyticsNXDomainClients}

// AnalyticsClientTopK caps the agent's per-day client sketch: only the heaviest clients
// are kept, and few addresses leave the node.
const AnalyticsClientTopK = 100

// AnalyticsMaxBody caps the POST /agent/v1/analytics request body.
const AnalyticsMaxBody = 10 << 20

// AnalyticsTopItem is one Space-Saving counter; Error is its over-estimate bound
// (the true count lies in [Count-Error, Count]).
type AnalyticsTopItem struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
	Error int64  `json:"error"`
}

// AnalyticsBatch is POST /agent/v1/analytics: one node's delta since the previous batch
// for one local day. Counts are already multiplied by SampleRate.
type AnalyticsBatch struct {
	Day        string                        `json:"day"` // YYYY-MM-DD
	Total      int64                         `json:"total"`
	ByQType    map[string]int64              `json:"by_qtype"` // "A", "AAAA", … (TYPE123 when unknown)
	ByRcode    map[string]int64              `json:"by_rcode"` // "NOERROR", "NXDOMAIN", "SERVFAIL", …
	SampleRate int                           `json:"sample_rate"`
	Tops       map[string][]AnalyticsTopItem `json:"tops"` // kind → items
	// Tops protocol v2: in TopsMode "cumulative" every item carries its count/error
	// within Epoch (random per agent sketch lifetime); Evicted lists names that left
	// the sketch. "" or "delta" = legacy additive items.
	Epoch    string              `json:"epoch,omitempty"`
	TopsMode string              `json:"tops_mode,omitempty"`
	Evicted  map[string][]string `json:"evicted,omitempty"` // kind → names
}

// AnalyticsBatch.TopsMode values.
const (
	AnalyticsTopsDelta      = "delta"
	AnalyticsTopsCumulative = "cumulative"
)

// IdempotencyHeader carries an agent batch's key (POST /agent/v1/blocked and
// /analytics); the same on every retry, so the panel stores each batch at most once.
const IdempotencyHeader = "Idempotency-Key"

// Validate checks an agent batch before the panel stores it.
func (b AnalyticsBatch) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if _, err := time.Parse(time.DateOnly, b.Day); err != nil {
		bad("day: %q is not YYYY-MM-DD", b.Day)
	}
	if b.Total < 0 {
		bad("total: must be >= 0")
	}
	if b.SampleRate < 1 || b.SampleRate > 1000 {
		bad("sample_rate: must be 1..1000, got %d", b.SampleRate)
	}
	for field, m := range map[string]map[string]int64{"by_qtype": b.ByQType, "by_rcode": b.ByRcode} {
		for k, v := range m {
			if k == "" || len(k) > 32 || v < 0 {
				bad("%s: bad entry %q=%d", field, k, v)
			}
		}
	}
	switch b.TopsMode {
	case "", AnalyticsTopsDelta:
		if len(b.Evicted) > 0 {
			bad("evicted: only with tops_mode %q", AnalyticsTopsCumulative)
		}
	case AnalyticsTopsCumulative:
		if b.Epoch == "" || len(b.Epoch) > 64 {
			bad("epoch: required with tops_mode %q, at most 64 bytes", AnalyticsTopsCumulative)
		}
	default:
		bad("tops_mode: want %q or %q, got %q", AnalyticsTopsDelta, AnalyticsTopsCumulative, b.TopsMode)
	}
	for kind, names := range b.Evicted {
		if !slices.Contains(AnalyticsKinds, kind) {
			bad("evicted: unknown kind %q", kind)
			continue
		}
		for i, n := range names {
			if n == "" || len(n) > 255 {
				bad("evicted.%s[%d]: bad name %q", kind, i, n)
			}
		}
	}
	for kind, items := range b.Tops {
		if !slices.Contains(AnalyticsKinds, kind) {
			bad("tops: unknown kind %q", kind)
			continue
		}
		for i, it := range items {
			if it.Name == "" || len(it.Name) > 255 || it.Count < 0 || it.Error < 0 || it.Error > it.Count {
				bad("tops.%s[%d]: bad item %q count=%d error=%d", kind, i, it.Name, it.Count, it.Error)
			}
		}
	}
	return errors.Join(errs...)
}

// AnalyticsQuery documents GET /api/v1/analytics and /analytics.csv parameters:
// from/to are dates YYYY-MM-DD (default: the last 7 days), node_id optional (all nodes),
// kind ∈ AnalyticsKinds (default queried), limit 1..1000 (default 100).
// group (nxdomain and servfail only) folds the names into AnalyticsReport.Groups:
// "domain" by registered domain, "pattern" (nxdomain only) by AnalyticsPatterns.
// group_key (with group) narrows Top to the names of that one group.
const (
	AnalyticsDefaultDays  = 7
	AnalyticsDefaultLimit = 100
	AnalyticsMaxLimit     = 1000 // ended days are trimmed to the top 1000 per kind

	AnalyticsGroupDomain  = "domain"
	AnalyticsGroupPattern = "pattern"
)

// AnalyticsPatterns are the group keys of group=pattern, in the order the panel checks them.
var AnalyticsPatterns = []string{
	"reverse", // in-addr.arpa / ip6.arpa
	"service", // a label starting with "_" (SRV, SVCB, DNS-SD lookups)
	"local",   // single label, a TLD the public suffix list does not know, or home.arpa
	"random",  // the registered label looks machine-made (DGA-like)
	"other",
}

// AnalyticsReport is GET /api/v1/analytics.
type AnalyticsReport struct {
	From    string           `json:"from"` // YYYY-MM-DD
	To      string           `json:"to"`
	Total   int64            `json:"total"`
	ByQType map[string]int64 `json:"by_qtype"`
	ByRcode map[string]int64 `json:"by_rcode"`
	ByDay   []AnalyticsDay   `json:"by_day"`  // every day of the range, zeros included
	ByNode  []AnalyticsNode  `json:"by_node"` // nodes with data in the range, largest first
	// Blocked counts the blocked answers of the range (per-name logs, as on Reports).
	Blocked int64 `json:"blocked"`
	// CacheHits/CacheMisses come from the node counters, which are kept for
	// metrics_retention_days only: both 0 for older ranges.
	CacheHits   int64               `json:"cache_hits"`
	CacheMisses int64               `json:"cache_misses"`
	Events      []AnalyticsEvent    `json:"events"` // changes that can move the numbers, oldest first
	Top         []AnalyticsTopEntry `json:"top"`
	// With group: the groups, largest first (at most limit), how many there are, and the
	// sum of every stored name of the kind ("itemised"; the rest of the rcode total is
	// names past each node's daily top list).
	Groups      []AnalyticsGroup `json:"groups,omitempty"`
	GroupsTotal int              `json:"groups_total,omitempty"`
	Itemised    int64            `json:"itemised,omitempty"`
}

type AnalyticsDay struct {
	Day     string           `json:"day"`
	Total   int64            `json:"total"`
	ByRcode map[string]int64 `json:"by_rcode"`
	Blocked int64            `json:"blocked"`
}

// AnalyticsNode is one node's share of the range; ByDay lines up with AnalyticsReport.ByDay
// and Days counts the days the node reported anything.
type AnalyticsNode struct {
	NodeID  string           `json:"node_id"`
	Name    string           `json:"name"`
	Total   int64            `json:"total"`
	ByRcode map[string]int64 `json:"by_rcode"`
	ByDay   []int64          `json:"by_day"`
	Days    int              `json:"days"`
}

// AnalyticsEvent is an audited change shown on the analytics charts.
type AnalyticsEvent struct {
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Label  string    `json:"label"`
	NodeID string    `json:"node_id,omitempty"` // set when the change concerns one node
}

// AnalyticsGroup is one registered domain or pattern: Names distinct names, their summed
// Count, Share of the rcode total, and up to three of its most frequent names.
type AnalyticsGroup struct {
	Key         string   `json:"key"`
	Names       int      `json:"names"`
	Count       int64    `json:"count"`
	Share       float64  `json:"share"`
	Examples    []string `json:"examples"`
	Approximate bool     `json:"approximate"`
}

// AnalyticsNameReport is GET /api/v1/analytics/name?name=&kind=&from=&to=&node_id=:
// one name's daily counts and its split over the nodes.
type AnalyticsNameReport struct {
	Name        string              `json:"name"`
	Kind        string              `json:"kind"`
	From        string              `json:"from"`
	To          string              `json:"to"`
	Total       int64               `json:"total"`
	ByDay       []AnalyticsNameDay  `json:"by_day"` // every day of the range
	ByNode      []AnalyticsNameNode `json:"by_node"`
	Approximate bool                `json:"approximate"`
}

type AnalyticsNameDay struct {
	Day   string `json:"day"`
	Count int64  `json:"count"`
}

type AnalyticsNameNode struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	Count  int64  `json:"count"`
}

// AnalyticsTopEntry: Share = Count / Total for queried kinds, / by_rcode[NXDOMAIN|SERVFAIL]
// for nxdomain/servfail (0..1). Approximate when any contributing row was sampled or has
// a non-zero Space-Saving error.
type AnalyticsTopEntry struct {
	Rank        int     `json:"rank"` // 1-based
	Name        string  `json:"name"`
	Count       int64   `json:"count"`
	Share       float64 `json:"share"`
	Approximate bool    `json:"approximate"`
}
