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

// dns1 sees one upstream down: it still serves, so it must not block a run on the others.
func TestPartlyDegradedNodeDoesNotBlockRun(t *testing.T) {
	e := setup(t)
	a := e.node("ns-a", "2.0.0-1", 100)
	b := e.node("ns-b", "2.0.0-1", 100)
	agentRun := api.UpgradeRunCreate{Kind: api.UpgradeAgent, TargetVersion: "1.1", NodeIDs: []string{b}}
	e.run(`UPDATE nodes SET status = 'degraded', last_heartbeat = '{"dnsdist_running": true,
		"backends": [{"name": "up1", "state": "up"}, {"name": "dead", "state": "down"}]}' WHERE id = $1`, a)
	var u api.UpgradeRun
	e.call(201, "POST", "/api/v1/upgrades", agentRun, &u)
	e.call(200, "POST", "/api/v1/upgrades/"+itoa(u.ID)+"/abort", nil, nil)

	e.run(`UPDATE nodes SET last_heartbeat = '{"dnsdist_running": true, "backends": [{"name": "dead", "state": "down"}]}' WHERE id = $1`, a)
	if eb := e.call(409, "POST", "/api/v1/upgrades", agentRun, nil); eb.Error.Message != "nodes not ready: ns-a (degraded: all backends down (dead))" {
		t.Fatal(eb.Error.Message)
	}
}
