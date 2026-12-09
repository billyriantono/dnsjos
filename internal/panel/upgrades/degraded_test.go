package upgrades

import (
	"testing"

	"github.com/billyriantono/dnsjos/internal/shared/api"
)

func TestDegradedBy(t *testing.T) {
	up, down := api.BackendStat{Name: "a", State: "up"}, api.BackendStat{Name: "dead", State: "down"}
	for want, hb := range map[string]*api.Heartbeat{
		"":                          {DnsdistRunning: true, Backends: []api.BackendStat{up, down}}, // one dead upstream: tolerated
		"all backends down (dead)":  {DnsdistRunning: true, Backends: []api.BackendStat{down}},
		"dnsdist is not running":    {Backends: []api.BackendStat{up}},
		"apply error: config v3: x": {DnsdistRunning: true, ApplyError: "config v3: x"},
		"no heartbeat":              nil,
	} {
		if got := degradedBy(hb); got != want {
			t.Errorf("%+v: got %q, want %q", hb, got, want)
		}
	}
}
