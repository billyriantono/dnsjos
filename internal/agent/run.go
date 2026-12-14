package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/billyriantono/dnsjos/internal/agent/analytics"
	"github.com/billyriantono/dnsjos/internal/agent/apply"
	"github.com/billyriantono/dnsjos/internal/agent/blocklist"
	"github.com/billyriantono/dnsjos/internal/agent/cgk"
	"github.com/billyriantono/dnsjos/internal/agent/client"
	"github.com/billyriantono/dnsjos/internal/agent/collect"
	"github.com/billyriantono/dnsjos/internal/agent/dnsdist"
	"github.com/billyriantono/dnsjos/internal/agent/dnstap"
	"github.com/billyriantono/dnsjos/internal/agent/dualstack"
	"github.com/billyriantono/dnsjos/internal/agent/speedcheck"
	"github.com/billyriantono/dnsjos/internal/agent/tproxy"
	"github.com/billyriantono/dnsjos/internal/shared/api"
	"github.com/billyriantono/dnsjos/internal/shared/dnsconf"
)

const (
	blocklistEvery = 60 * time.Second
	flushEvery     = 60 * time.Second
	dnstapCap      = 200000
	// analyticsSpoolBytes bounds the analytics spool (a window holds up to 4 × top_k names).
	analyticsSpoolBytes = 256 << 20
)

type agent struct {
	o     Options
	cl    *client.Client
	sec   Secrets
	app   *apply.Applier
	bl    *blocklist.Syncer
	agg   *dnstap.Agg
	spool *dnstap.Spool[api.BlockedBatch]
	an    *analytics.Agg
	anSp  *dnstap.Spool[api.AnalyticsBatch]
	host  string
	os    string
	opMu  sync.Mutex     // serialises apply, restarts and dnsdist upgrades
	aptMu sync.Mutex     // one apt/dpkg operation at a time
	ops   sync.WaitGroup // command goroutines (restart, upgrades); Run waits for them
	run   Runner
	stop  context.CancelCauseFunc
	start time.Time

	mu         sync.Mutex
	cfg        *api.AgentConfig // newest config received
	seen       int              // its version (sent as ETag)
	tpSpec     *api.ConfigSpec  // spec whose TProxy rules were last applied successfully
	applied    int
	applyErr   string
	fetchErr   bool // applyErr came from a 409 on GET /config, not from applying
	blErr      string
	tpPending  bool // the redirect rules failed to install; retry even without a new config
	wantSHA    string
	cgkStatus  api.CGKStatus
	cgkForce   bool
	acks       []int64
	dnsdistVer string
	inv        inventory
	lastUp     *api.UpgradeResult
	upgrading  bool
	marker     *agentMarker // agent upgrade awaiting its first successful heartbeat
	allowWant  string       // allowlist version announced by the panel
	allowHave  string       // allowlist version enforced by dnsdist
	allowOld   bool         // the panel has no allowlist endpoint

	pollNow, forceNow, blNow, cgkNow, hbNow, invNow, anNow, alNow chan struct{}
}

// Run runs the agent until ctx is cancelled.
func Run(ctx context.Context, o Options) error {
	if err := upgradeGuard(o); err != nil {
		return err
	}
	a, err := newAgent(ctx, o)
	if err != nil {
		return err
	}
	a.cgkStatus = a.cgkFiles()
	a.loadLastUpgrade()
	ctx, a.stop = context.WithCancelCause(ctx)
	o.Log.Info("agent starting", "version", o.Version, "panel", a.cl.BaseURL, "root", o.Root, "no_systemd", o.NoSystemd)

	var wg sync.WaitGroup
	for _, f := range []func(context.Context){a.configLoop, a.blocklistLoop, a.heartbeatLoop, a.dnstapLoop, a.analyticsLoop, a.cgkLoop, a.cgkLearnLoop, a.dualStackLoop, a.fastestIPLoop, a.inventoryLoop, a.allowlistLoop} {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	wg.Wait()
	a.ops.Wait() // never exit mid-dpkg or mid-restart
	if err := context.Cause(ctx); errors.Is(err, ErrRestart) {
		return err
	}
	o.Log.Info("agent stopped")
	return nil
}

func newAgent(ctx context.Context, o Options) (*agent, error) {
	c, err := loadConfig(o.path(ConfigPath))
	if err != nil {
		return nil, err
	}
	// dnsdist (user _dnsdist) must traverse the data dir to read the CDB; the
	// secrets inside stay 0600.
	if err := os.MkdirAll(o.path(DataDir), 0o711); err != nil {
		return nil, err
	}
	os.Chmod(o.path(DataDir), 0o711)
	sec, err := LoadSecrets(o.path(SecretsPath))
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	cl := client.New(c.PanelURL, c.NodeToken, o.Version)
	a := &agent{
		o: o, cl: cl, sec: sec, start: time.Now(),
		app: &apply.Applier{Dir: o.path(DnsdistDir), BackupDir: o.path(BackupDir), PreAdoptDir: o.path(DataDir),
			NoSystemd: o.NoSystemd, Log: o.Log},
		bl:  &blocklist.Syncer{Client: cl, Path: o.path(CDBPath)},
		agg: &dnstap.Agg{Cap: dnstapCap}, an: &analytics.Agg{},
		os: osName(), run: execRunner, inv: inventory{Available: []string{}},
		pollNow: make(chan struct{}, 1), forceNow: make(chan struct{}, 1), blNow: make(chan struct{}, 1),
		cgkNow: make(chan struct{}, 1), hbNow: make(chan struct{}, 1), invNow: make(chan struct{}, 1), anNow: make(chan struct{}, 1),
		alNow: make(chan struct{}, 1),
	}
	a.dnsdistVer = dnsdistVersion(ctx, a.run)
	a.host, _ = os.Hostname()
	a.spool = &dnstap.Spool[api.BlockedBatch]{Name: "blocked", Dir: o.path(SpoolDir), Post: cl.PostBlocked, Log: o.Log}
	a.anSp = &dnstap.Spool[api.AnalyticsBatch]{Name: "analytics", Dir: o.path(AnalyticsSpoolDir), MaxBytes: analyticsSpoolBytes,
		Post: cl.PostAnalytics, Log: o.Log}
	return a, nil
}

// restartRelayAfterUpgrade makes the transparent relay run the new agent binary after an
// agent upgrade. Remove it once the relay no longer embeds the agent.
func (a *agent) restartRelayAfterUpgrade(ctx context.Context) {
	tproxy.RestartRelay(ctx, a.o.Log)
}

func (a *agent) config() *api.AgentConfig {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg
}

func (a *agent) runtime() api.NodeRuntime {
	return api.NodeRuntime{
		ConsoleKey: a.sec.ConsoleKey, WebPassword: a.sec.WebPassword, WebAPIKey: a.sec.WebAPIKey,
		CDBPath: a.o.path(CDBPath), DnstapAddr: dnsconf.DefaultDnstapAddr, Hostname: a.host,
	}
}

// ── config ──────────────────────────────────────────────────────────────────

func (a *agent) configLoop(ctx context.Context) {
	interval := func() time.Duration {
		if c := a.config(); c != nil && c.PollIntervalS > 0 {
			return time.Duration(c.PollIntervalS) * time.Second
		}
		return api.DefaultPollS * time.Second
	}
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.pollNow:
		case <-a.forceNow:
			force = true
		}
		a.pollConfig(ctx, force)
		t.Reset(interval())
	}
}

func (a *agent) pollConfig(ctx context.Context, force bool) {
	a.mu.Lock()
	ver := a.seen
	a.mu.Unlock()
	if force {
		ver = 0
	}
	cfg, err := a.cl.Config(ctx, ver)
	if errorCode(err) == "no_blocklist" && a.seedCDB() { // adopted node, no panel build: seed, report, retry once
		a.heartbeat(ctx)
		cfg, err = a.cl.Config(ctx, ver)
	}
	if err != nil {
		if ctx.Err() == nil {
			a.o.Log.Warn("fetching config failed", "err", err)
		}
		var se *client.StatusError
		if errors.As(err, &se) && se.Code == 409 { // effective config invalid, or no blocklist yet
			a.mu.Lock()
			a.applyErr, a.fetchErr = se.Body, true
			a.mu.Unlock()
		}
		return
	}
	if cfg == nil { // 304: the panel serves the version we run again (e.g. a staged rollout pinned us back)
		a.mu.Lock()
		needTP, cur := a.tpPending, a.tpSpec
		if a.fetchErr {
			a.applyErr, a.fetchErr = "", false
		}
		a.mu.Unlock()
		// Apply is idempotent. Run it on every unchanged-config poll while TProxy is
		// enabled so a relay or nft unit that died (or never started after an agent
		// upgrade or boot) is brought back without waiting for a profile change. It
		// costs a couple of systemctl checks per poll.
		if cur != nil && (needTP || cur.Listen.TProxy.Enabled) {
			if err := tproxy.Apply(ctx, a.o.Root, *cur, a.o.NoSystemd, a.o.Log); err != nil {
				a.o.Log.Warn("applying the DNS redirect rules failed", "err", err)
				a.mu.Lock()
				a.tpPending = true
				if a.applyErr == "" || strings.HasPrefix(a.applyErr, "tproxy: ") {
					a.applyErr = "tproxy: " + err.Error()
				}
				a.mu.Unlock()
			} else {
				a.mu.Lock()
				a.tpPending = false
				// Only clear an error this retry owns: a failed dnsdist apply must stay
				// visible even though the redirect rules are fine.
				if strings.HasPrefix(a.applyErr, "tproxy: ") {
					a.applyErr = ""
				}
				a.mu.Unlock()
				if needTP {
					poke(a.hbNow)
				}
			}
		}
		return
	}
	a.mu.Lock()
	a.cfg, a.seen = cfg, cfg.Version
	if cfg.Blocklist.SHA256 != "" {
		a.wantSHA = cfg.Blocklist.SHA256
	}
	a.allowWant = cmp.Or(cfg.AllowlistVersion, a.allowWant)
	a.mu.Unlock()
	poke(a.blNow)

	a.ensureCDB(ctx, cfg)
	a.opMu.Lock()
	changed, err := a.app.Apply(ctx, cfg.Spec, a.runtime(), force)
	a.opMu.Unlock()
	poke(a.alNow) // after the apply: dnsdist now runs the blocking.lua that can reload
	var tpErr error
	if err == nil {
		// The dnsdist config is live even if the redirect cannot be installed; report both
		// so the panel shows the node as running the version with a visible tproxy error.
		tpErr = tproxy.Apply(ctx, a.o.Root, cfg.Spec, a.o.NoSystemd, a.o.Log)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.applyErr, a.fetchErr = fmt.Sprintf("config v%d: %v", cfg.Version, err), false
		a.tpPending = false // the redirect must not follow a config dnsdist refused
		a.o.Log.Error("config apply failed", "version", cfg.Version, "err", err)
		return
	}
	spec := cfg.Spec
	// dnsdist now runs this config. Track it even when the redirect fails: the 304 retry
	// must retry *this* spec, otherwise a first-time enable would never retry and a
	// disabled old spec would silently undo the node's new interception.
	a.tpSpec = &spec
	if tpErr != nil {
		a.applied, a.applyErr, a.fetchErr = cfg.Version, "tproxy: "+tpErr.Error(), false
		a.tpPending = true
		a.o.Log.Error("DNS redirect apply failed", "version", cfg.Version, "err", tpErr)
		return
	}
	a.applied, a.applyErr, a.fetchErr, a.tpPending = cfg.Version, "", false, false
	if changed {
		a.dnsdistVer = dnsdistVersion(ctx, a.run)
		a.o.Log.Info("config applied", "version", cfg.Version, "profile", cfg.Profile)
		poke(a.hbNow) // let the panel see the new version right away
	}
	poke(a.cgkNow) // CGK loop re-reads the spec (enable/disable, interval)
	poke(a.anNow)  // analytics listener follows the spec
}

// errorCode is the panel's error code of a failed call ("" when none).
func errorCode(err error) string {
	var se *client.StatusError
	var body api.ErrorBody
	if errors.As(err, &se) && json.Unmarshal([]byte(se.Body), &body) == nil {
		return body.Error.Code
	}
	return ""
}

// ── blocklist ───────────────────────────────────────────────────────────────

// ensureCDB makes sure a blocklist is installed before a config that blocks is
// applied: the panel's build first, else the adopted server's old CDB (SPEC §17).
func (a *agent) ensureCDB(ctx context.Context, cfg *api.AgentConfig) {
	if !cfg.Spec.Blocking.Enabled || a.bl.Local() != "" {
		return
	}
	if cfg.Blocklist.SHA256 != "" {
		if _, err := a.syncCDB(ctx, cfg.Blocklist.SHA256); err != nil {
			a.o.Log.Warn("blocklist download before apply failed", "err", err)
		}
	}
	a.seedCDB()
}

// seedCDB copies the old /etc/dnsdist/db/blacklist.db when no CDB is installed; true
// when a CDB is installed afterwards.
func (a *agent) seedCDB() bool {
	start := time.Now()
	ok, err := a.bl.Seed(a.o.path(OOTBCDB))
	switch {
	case ok:
		a.o.Log.Info("blocklist installed", "from", "adopted server", "src", a.o.path(OOTBCDB), "sha256", a.bl.Local(),
			"duration_ms", time.Since(start).Milliseconds())
	case err != nil && !os.IsNotExist(err):
		a.o.Log.Warn("seeding the blocklist failed", "err", err)
	}
	return a.bl.Local() != ""
}

func (a *agent) blocklistLoop(ctx context.Context) {
	every(ctx, func() time.Duration { return blocklistEvery }, a.blNow, func() {
		a.mu.Lock()
		want := a.wantSHA
		a.mu.Unlock()
		_, err := a.syncCDB(ctx, want)
		a.mu.Lock()
		defer a.mu.Unlock()
		if err != nil {
			if ctx.Err() == nil {
				a.blErr = err.Error()
				a.o.Log.Warn("blocklist sync failed", "err", err)
			}
			return
		}
		a.blErr = ""
	})
}

// syncCDB installs the panel's CDB want unless it is installed; every install is
// logged (the panel may serve a newer build than want, so the sha is the installed one).
func (a *agent) syncCDB(ctx context.Context, want string) (bool, error) {
	start := time.Now()
	changed, err := a.bl.Sync(ctx, want)
	if changed {
		a.o.Log.Info("blocklist installed", "sha256", a.bl.Local(), "duration_ms", time.Since(start).Milliseconds())
	}
	return changed, err
}

// ── heartbeat + commands ────────────────────────────────────────────────────

func (a *agent) heartbeatLoop(ctx context.Context) {
	interval := func() time.Duration {
		if c := a.config(); c != nil && c.HeartbeatIntervalS > 0 {
			return time.Duration(c.HeartbeatIntervalS) * time.Second
		}
		return api.DefaultHeartbS * time.Second
	}
	every(ctx, interval, a.hbNow, func() { a.heartbeat(ctx) })
}

// webURL is the local dnsdist webserver; a wildcard listen address is reached over loopback.
func (a *agent) webURL() string {
	if a.o.DnsdistWeb != "" {
		return a.o.DnsdistWeb
	}
	listen := api.DefaultConfigSpec().Webserver.Listen
	if c := a.config(); c != nil && c.Spec.Webserver.Listen != "" {
		listen = c.Spec.Webserver.Listen
	}
	return "http://" + loopback(listen)
}

// probeAddr is the first Do53 listener, reached over loopback ("" when Do53 is off).
// The client ACL must admit loopback (the default ACL does).
func (a *agent) probeAddr() string {
	l := api.DefaultConfigSpec().Listen.Do53
	if c := a.config(); c != nil {
		l = c.Spec.Listen.Do53
	}
	if !l.Enabled || len(l.Addresses) == 0 {
		return ""
	}
	return loopback(l.Addresses[0])
}

// loopback maps a wildcard listen address to the loopback address of its family.
func loopback(listen string) string {
	if ap, err := netip.ParseAddrPort(listen); err == nil && ap.Addr().IsUnspecified() {
		lo := netip.IPv6Loopback()
		if ap.Addr().Is4() {
			lo = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		return netip.AddrPortFrom(lo, ap.Port()).String()
	}
	return listen
}

func (a *agent) collectHeartbeat(ctx context.Context) *api.Heartbeat {
	hb := &api.Heartbeat{Time: time.Now().UTC(), AgentVersion: a.o.Version, OS: a.os,
		BlocklistSHA256: a.bl.Local(), System: collect.System(a.o.path(DataDir))}
	if ip := speedcheck.OutboundIPv6(); ip.IsGlobalUnicast() && !ip.IsPrivate() {
		hb.PublicIPv6 = ip.String()
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	collect.Dnsdist(cctx, dnsdist.Web{URL: a.webURL(), APIKey: a.sec.WebAPIKey}, hb)
	if addr := a.probeAddr(); hb.DnsdistRunning && addr != "" {
		hb.DNSProbe = collect.Probe(cctx, addr)
	}
	cancel()
	a.mu.Lock()
	hb.DnsdistVersion, hb.AppliedConfigVersion, hb.ApplyError, hb.BlocklistError = a.dnsdistVer, a.applied, a.applyErr, a.blErr
	hb.CGK = a.cgkStatus
	hb.AckedCommands = slices.Clone(a.acks)
	hb.DnsdistCandidate, hb.DnsdistAvailable, hb.DnsdistRepoSeries = a.inv.Candidate, slices.Clone(a.inv.Available), a.inv.Series
	hb.InventoryAt, hb.LastUpgrade, hb.UpgradeInProgress = a.inv.At, a.lastUp, a.upgrading
	hb.AllowlistVersion = a.allowHave
	spec := a.tpSpec
	a.mu.Unlock()
	if spec != nil {
		hb.TProxy = tproxy.Status(ctx, a.o.Root, *spec, a.o.NoSystemd)
	}
	return hb
}

func (a *agent) heartbeat(ctx context.Context) {
	hb := a.collectHeartbeat(ctx)
	a.mu.Lock()
	seen := a.seen
	a.mu.Unlock()

	ack, err := a.cl.Heartbeat(ctx, hb)
	if err != nil {
		if ctx.Err() == nil {
			a.o.Log.Warn("heartbeat failed", "err", err)
		}
		return
	}
	a.confirmUpgrade()
	a.mu.Lock()
	a.acks = slices.DeleteFunc(a.acks, func(id int64) bool { return slices.Contains(hb.AckedCommands, id) })
	if ack.BlocklistSHA256 != "" {
		a.wantSHA = ack.BlocklistSHA256
	}
	a.mu.Unlock()
	if ack.ConfigVersion != 0 && ack.ConfigVersion != seen {
		poke(a.pollNow)
	}
	if ack.BlocklistSHA256 != "" && ack.BlocklistSHA256 != hb.BlocklistSHA256 {
		poke(a.blNow)
	}
	a.wantAllowlist(ack.AllowlistVersion)
	for _, c := range ack.Commands {
		a.command(ctx, c)
	}
}

// command dispatches a panel command; it is acked with the next heartbeat.
func (a *agent) command(ctx context.Context, c api.Command) {
	a.o.Log.Info("command received", "id", c.ID, "type", c.Type, "version", c.Version, "series", c.Series)
	switch c.Type {
	case api.CmdCGKRefresh:
		a.mu.Lock()
		a.cgkForce = true
		a.mu.Unlock()
		poke(a.cgkNow)
	case api.CmdReapply:
		poke(a.forceNow)
	case api.CmdRestartDnsdist:
		a.ops.Go(func() {
			a.opMu.Lock()
			defer a.opMu.Unlock()
			if err := a.app.Restart(ctx); err != nil {
				a.o.Log.Error("restart dnsdist failed", "err", err)
			}
		})
	case api.CmdCheckUpdates:
		poke(a.invNow)
	case api.CmdUpgradeDnsdist:
		a.ops.Go(func() { a.upgrade(func() *api.UpgradeResult { return a.upgradeDnsdist(ctx, c.Version) }) })
	case api.CmdUpgradeAgent:
		a.ops.Go(func() { a.upgrade(func() *api.UpgradeResult { return a.upgradeAgent(ctx) }) })
	case api.CmdSetDnsdistSeries:
		a.ops.Go(func() {
			a.upgrade(func() *api.UpgradeResult {
				from, err := a.setSeries(ctx, c.Series)
				res := &api.UpgradeResult{Kind: api.UpgradeSeries, From: from, To: c.Series, OK: err == nil, At: time.Now().UTC()}
				if err != nil {
					res.Error = err.Error()
				}
				return res
			})
		})
	default:
		a.o.Log.Warn("unknown command", "type", c.Type)
	}
	a.mu.Lock()
	a.acks = append(a.acks, c.ID)
	a.mu.Unlock()
}

// ── dnstap ──────────────────────────────────────────────────────────────────

func (a *agent) flushEvery() time.Duration { return cmp.Or(a.o.FlushInterval, flushEvery) }

// listen serves a dnstap stream on addr until ctx is done, retrying every 30 s.
func (a *agent) listen(ctx context.Context, addr string, obs dnstap.Observer) {
	for ctx.Err() == nil {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			err = dnstap.Serve(ctx, l, obs, a.o.Log)
		}
		if err != nil {
			a.o.Log.Error("dnstap listener failed, retrying in 30s", "addr", addr, "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Second):
			}
		}
	}
}

func (a *agent) dnstapLoop(ctx context.Context) {
	go a.listen(ctx, dnsconf.DefaultDnstapAddr, a.agg.Observe)
	t := time.NewTicker(a.flushEvery())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// Final flush; whatever the panel does not take in time is spooled.
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			a.spool.Flush(fctx, dnstap.BlockedBatches(a.agg.Take()))
			cancel()
			return
		case <-t.C:
			a.spool.Flush(ctx, dnstap.BlockedBatches(a.agg.Take()))
		}
	}
}

// analyticsLoop runs the analytics listener on spec.analytics.stream_addr while
// analytics is enabled and posts the aggregated window every flush interval.
func (a *agent) analyticsLoop(ctx context.Context) {
	var addr string
	stop := func() {}
	defer func() { stop() }()
	follow := func() {
		an, clients := api.Analytics{}, false
		if c := a.config(); c != nil {
			an, clients = c.Spec.Analytics, c.ClientTracking
		}
		if !an.Enabled {
			an = api.Analytics{}
		}
		a.an.Configure(an.SampleRate, an.TopK, clients)
		if an.StreamAddr == addr {
			return
		}
		stop()
		addr, stop = an.StreamAddr, func() {}
		if addr != "" {
			lctx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() { defer close(done); a.listen(lctx, addr, a.an.Observe) }()
			stop = func() { cancel(); <-done }
			a.o.Log.Info("analytics stream listening", "addr", addr, "sample_rate", an.SampleRate, "top_k", an.TopK)
		}
	}
	t := time.NewTicker(a.flushEvery())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			a.anSp.Flush(fctx, a.an.Take())
			cancel()
			return
		case <-a.anNow:
			follow()
		case <-t.C:
			follow()
			a.anSp.Flush(ctx, a.an.Take())
		}
	}
}

// ── CGK ─────────────────────────────────────────────────────────────────────

func (a *agent) cgkPaths() (aliases, rewrite string) {
	d := a.o.path(DnsdistDir)
	return filepath.Join(d, dnsconf.FileCGKAliases), filepath.Join(d, dnsconf.FileCGKRewrite)
}

func (a *agent) cgkAliases6Path() string {
	return filepath.Join(a.o.path(DnsdistDir), dnsconf.FileCGKAliases6)
}

// cgkFiles reads the status of the lists on disk (used at start-up).
func (a *agent) cgkFiles() api.CGKStatus {
	al, rw := a.cgkPaths()
	s := api.CGKStatus{Aliases: len(cgk.ReadList(al)), Aliases6: len(cgk.ReadList(a.cgkAliases6Path())), RewriteRanges: len(cgk.ReadList(rw))}
	if fi, err := os.Stat(al); err == nil {
		t := fi.ModTime().UTC()
		s.LastRefresh = &t
	}
	return s
}

// cgkLoop refreshes every spec.cgk.refresh_interval_h (measured from the last
// refresh, which survives agent restarts via the file mtime) and on command.
func (a *agent) cgkLoop(ctx context.Context) {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.cgkNow:
		}
		wait := a.cgkDue()
		if wait == 0 {
			a.refreshCGK(ctx)
			wait = a.cgkDue()
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(max(wait, time.Minute))
	}
}

// cgkDue returns how long until the next refresh (0 = now); 1 h when CGK is off or
// no config is known yet.
func (a *agent) cgkDue() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil || !a.cfg.Spec.CGK.Enabled || a.applied == 0 {
		return time.Hour
	}
	iv := time.Duration(max(a.cfg.Spec.CGK.RefreshIntervalH, 1)) * time.Hour
	if a.cgkForce || a.cgkStatus.LastRefresh == nil {
		return 0
	}
	return max(time.Until(a.cgkStatus.LastRefresh.Add(iv)), 0)
}

func (a *agent) refreshCGK(ctx context.Context) {
	cfg := a.config()
	spec := cfg.Spec.CGK
	aliasFile, rewriteFile := a.cgkPaths()
	now := time.Now().UTC()
	a.o.Log.Info("cgk refresh started")
	alias6File := a.cgkAliases6Path()
	res, err := cgk.Measure(ctx, spec, cgk.NetProber{}, cgk.ReadList(rewriteFile), cgk.ReadList(aliasFile), cgk.ReadList(alias6File),
		rand.New(rand.NewPCG(uint64(now.UnixNano()), 0)))
	if ctx.Err() != nil {
		return
	}
	rep := api.CGKReport{MeasuredAt: now, OK: err == nil, Aliases: []string{}, Aliases6: []string{}, RewriteRanges: []string{}, Pools: []api.CGKPool{}}
	if res != nil {
		rep.Pools = res.Pools
	}
	if err == nil {
		rep.Aliases, rep.RewriteRanges, rep.IPv6 = res.Aliases, res.Rewrite, res.IPv6
		if res.Aliases6 != nil {
			rep.Aliases6 = res.Aliases6
		}
		err = errors.Join(
			apply.WriteFile(aliasFile, cgk.Format("Cloudflare IPs served from CGK, verified against real sites", now, res.Aliases), 0o644),
			apply.WriteFile(alias6File, cgk.Format("Cloudflare IPv6 addresses served from CGK ("+res.IPv6+")", now, res.Aliases6), 0o644),
			apply.WriteFile(rewriteFile, cgk.Format("Cloudflare pools served outside CGK from this server", now, res.Rewrite), 0o644),
		)
		if err == nil {
			out, cerr := dnsdist.Console(ctx, a.app.Conf(), "cgkReload()")
			switch {
			case errors.Is(cerr, dnsdist.ErrNoBinary) && a.o.NoSystemd:
				rep.Message = "lists written; dnsdist not installed (test mode)"
			case cerr != nil:
				err = fmt.Errorf("cgkReload(): %w", cerr)
			default:
				rep.Message = out
			}
		}
		rep.OK = err == nil
	}
	if err != nil {
		rep.Message = err.Error()
		a.o.Log.Warn("cgk refresh failed", "err", err)
	} else {
		a.o.Log.Info("cgk refresh done", "aliases", len(res.Aliases), "aliases6", len(res.Aliases6), "ipv6", res.IPv6, "rewrite", res.Rewrite)
	}

	a.mu.Lock()
	st := a.cgkFiles()
	st.LastRefresh = &now // also after a failure: retry at the next interval, not in a loop
	if err != nil {
		st.LastError = err.Error()
	}
	a.cgkStatus, a.cgkForce = st, false
	a.mu.Unlock()
	if perr := a.cl.PostCGK(ctx, rep); perr != nil && ctx.Err() == nil {
		a.o.Log.Warn("posting cgk report failed", "err", perr)
	}
}

// ── CGK exclusion learning (SPEC §6.6) ──────────────────────────────────────

const cgkLearnEvery = 10 * time.Minute

// cgkLearnLoop drains the names cgk.lua rewrote, checks the busiest through their
// alias, and keeps dnsjos/cgk-learned-exclude.txt (read by cgkReload()) up to date.
func (a *agent) cgkLearnLoop(ctx context.Context) {
	st := cgk.LearnState{}
	if b, err := os.ReadFile(a.o.path(CGKLearnState)); err == nil {
		if err := json.Unmarshal(b, &st); err != nil || st == nil {
			st = cgk.LearnState{}
		}
	}
	t := time.NewTicker(cgkLearnEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.cgkLearn(ctx, st)
	}
}

func (a *agent) cgkLearn(ctx context.Context, st cgk.LearnState) {
	a.mu.Lock()
	on := a.cfg != nil && a.cfg.Spec.CGK.Enabled && a.applied != 0
	a.mu.Unlock()
	if !on {
		return
	}
	out, err := dnsdist.Console(ctx, a.app.Conf(), "cgkSeen()")
	if err != nil {
		if ctx.Err() == nil && !(errors.Is(err, dnsdist.ErrNoBinary) && a.o.NoSystemd) {
			a.o.Log.Debug("cgk learning: cgkSeen() failed", "err", err)
		}
		return
	}
	now := time.Now().UTC()
	changed := cgk.Learn(ctx, cgk.NetProber{}, st, cgk.ParseSeen(out), now)
	if ctx.Err() != nil {
		return
	}
	if b, err := json.Marshal(st); err == nil {
		if err := apply.WriteFile(a.o.path(CGKLearnState), b, 0o600); err != nil {
			a.o.Log.Warn("cgk learning: saving state failed", "err", err)
		}
	}
	file := filepath.Join(a.o.path(DnsdistDir), dnsconf.FileCGKLearned)
	excluded := st.Excluded()
	if _, err := os.Stat(file); changed || os.IsNotExist(err) {
		names := make([]string, len(excluded))
		for i, e := range excluded {
			names[i] = e.Name
		}
		err := apply.WriteFile(file, cgk.Format("names broken through a CGK alias, never rewritten", now, names), 0o644)
		if err == nil {
			_, err = dnsdist.Console(ctx, a.app.Conf(), "cgkReload()")
		}
		if err != nil {
			a.o.Log.Warn("cgk learning: applying exclusions failed", "err", err)
		} else if changed {
			a.o.Log.Info("cgk learned exclusions updated", "excluded", len(names))
		}
	}
	rep := api.CGKLearnedReport{Excluded: excluded, Checked: st.Checked(), At: now}
	if err := a.cl.PostCGKLearned(ctx, rep); err != nil && ctx.Err() == nil {
		a.o.Log.Warn("posting cgk learned exclusions failed", "err", err)
	}
}

// ── Speed check: dual-stack selection (SPEC §6.8) and fastest-IP answers (§6.9) ──

const speedCheckEvery = 10 * time.Minute

// speedCheckLoop runs a speed-check feature every 10 minutes with its state, persisted
// in statePath between runs.
func speedCheckLoop[S ~map[string]*E, E any](a *agent, ctx context.Context, statePath string, run func(context.Context, S)) {
	st := S{}
	if b, err := os.ReadFile(a.o.path(statePath)); err == nil {
		if err := json.Unmarshal(b, &st); err != nil || st == nil {
			st = S{}
		}
	}
	t := time.NewTicker(speedCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		run(ctx, st)
		if ctx.Err() != nil {
			return
		}
		if b, err := json.Marshal(st); err == nil {
			if err := apply.WriteFile(a.o.path(statePath), b, 0o600); err != nil {
				a.o.Log.Warn("speed check: saving state failed", "file", statePath, "err", err)
			}
		}
	}
}

func (a *agent) dualStackLoop(ctx context.Context) {
	speedCheckLoop(a, ctx, DualStackState, a.dualStack)
}

func (a *agent) fastestIPLoop(ctx context.Context) {
	speedCheckLoop(a, ctx, FastestIPState, a.fastestIP)
}

// speedCheckSpec returns the applied spec when on(spec), and drains the module's seen
// names with the console function seenFn ("dsSeen()", "fipSeen()").
func (a *agent) speedCheckSpec(ctx context.Context, on func(api.ConfigSpec) bool, seenFn string) (api.ConfigSpec, map[string]int64, bool) {
	a.mu.Lock()
	var spec api.ConfigSpec
	ok := a.cfg != nil && a.applied != 0 && on(a.cfg.Spec)
	if ok {
		spec = a.cfg.Spec
	}
	a.mu.Unlock()
	if !ok {
		return spec, nil, false
	}
	out, err := dnsdist.Console(ctx, a.app.Conf(), seenFn)
	if err != nil {
		if ctx.Err() == nil && !(errors.Is(err, dnsdist.ErrNoBinary) && a.o.NoSystemd) {
			a.o.Log.Debug("speed check: console failed", "cmd", seenFn, "err", err)
		}
		return spec, nil, false
	}
	return spec, speedcheck.ParseSeen(out), true
}

type listFile struct {
	rel, why string
	lines    []string
}

// writeLists writes the files whose content changed and then calls reloadFn over the
// console; it returns the reload's output ("" when nothing changed).
func (a *agent) writeLists(ctx context.Context, now time.Time, reloadFn string, files ...listFile) (string, error) {
	changed := false
	for _, f := range files {
		path := filepath.Join(a.o.path(DnsdistDir), f.rel)
		if _, err := os.Stat(path); err == nil && slices.Equal(cgk.ReadList(path), f.lines) {
			continue
		}
		if err := apply.WriteFile(path, cgk.Format(f.why, now, f.lines), 0o644); err != nil {
			return "", err
		}
		changed = true
	}
	if !changed {
		return "", nil
	}
	return dnsdist.Console(ctx, a.app.Conf(), reloadFn)
}

func (a *agent) dualStack(ctx context.Context, st dualstack.State) {
	spec, seen, ok := a.speedCheckSpec(ctx, func(s api.ConfigSpec) bool { return s.DualStack.Enabled }, "dsSeen()")
	if !ok {
		return
	}
	now := time.Now().UTC()
	pr := dualstack.ParamsOf(spec)
	v4, v6 := []dualstack.Item{}, []dualstack.Item{}
	ready := speedcheck.IPv6Ready()
	if ready { // no IPv6 route here: every name would look IPv4-only (smartdns turns the feature off too)
		// Resolve through the node's own upstreams, first one first: the answers its clients get.
		p := speedcheck.NetProber{Resolvers: resolverAddrs(spec)}
		dualstack.Update(ctx, p, st, seen, pr, now)
		if ctx.Err() != nil {
			return
		}
		v4, v6 = st.Lists(pr)
	}
	defer a.postDualStack(ctx, st, pr, ready, v4, v6, now)
	out, err := a.writeLists(ctx, now, "dsReload()",
		listFile{dnsconf.FileDualStackPreferV4, "names faster over IPv4 from this node: AAAA answered NODATA (name ttl)", dualstack.Lines(v4)},
		listFile{dnsconf.FileDualStackPreferV6, "names faster over IPv6 from this node: A answered NODATA (name ttl)", dualstack.Lines(v6)})
	switch {
	case err != nil:
		a.o.Log.Warn("dualstack: applying the lists failed", "err", err)
	case out != "":
		a.o.Log.Info("dualstack lists updated", "prefer_ipv4", len(v4), "prefer_ipv6", len(v6), "dnsdist", out)
	}
}

func (a *agent) fastestIP(ctx context.Context, st speedcheck.State) {
	spec, seen, ok := a.speedCheckSpec(ctx, func(s api.ConfigSpec) bool { return s.SpeedCheck.FastestIP }, "fipSeen()")
	if !ok {
		return
	}
	now := time.Now().UTC()
	methods, _ := api.ParseSpeedCheckMode(spec.SpeedCheck.Mode)
	p := speedcheck.NetProber{Resolvers: resolverAddrs(spec)}
	speedcheck.Update(ctx, p, st, seen, methods, speedcheck.Names(spec.SpeedCheck.Exclude), speedcheck.IPv6Ready(), now)
	if ctx.Err() != nil {
		return
	}
	lines := st.Lines()
	out, err := a.writeLists(ctx, now, "fipReload()",
		listFile{dnsconf.FileFastestIPList, "address speeds measured from this node (name ip time-0.1ms ...)", lines})
	switch {
	case err != nil:
		a.o.Log.Warn("fastest-ip: applying the list failed", "err", err)
	case out != "":
		a.o.Log.Info("fastest-ip list updated", "names", len(lines), "measured", st.Checked(), "dnsdist", out)
	}
	a.postSpeedCheck(ctx, st, now)
}

// postSpeedCheck reports the measured names to the panel (node page, SPEC §6.9).
func (a *agent) postSpeedCheck(ctx context.Context, st speedcheck.State, now time.Time) {
	ms := func(d time.Duration) float64 {
		if d < 0 {
			return -1
		}
		return float64(d.Microseconds()) / 1000
	}
	rep := api.SpeedCheckReport{Names: []api.SpeedCheckName{}, Checked: st.Checked(), At: now}
	for n, e := range st {
		if e.CheckedAt.IsZero() {
			continue
		}
		top, ms_top := "", -1.0
		if f := speedcheck.Fastest(e.Times); f >= 0 {
			for ip, d := range e.Times {
				if d == f {
					top, ms_top = ip, ms(f)
					break
				}
			}
		}
		rep.Names = append(rep.Names, api.SpeedCheckName{Name: n, Hits: e.Hits, TopIP: top, TopMs: ms_top,
			Addresses: len(e.Times), CheckedAt: e.CheckedAt})
	}
	sort.Slice(rep.Names, func(i, j int) bool {
		if rep.Names[i].Hits != rep.Names[j].Hits {
			return rep.Names[i].Hits > rep.Names[j].Hits
		}
		return rep.Names[i].Name < rep.Names[j].Name
	})
	if len(rep.Names) > 512 { // the node page shows the busiest; keep the payload bounded
		rep.Names = rep.Names[:512]
	}
	if err := a.cl.PostSpeedCheck(ctx, rep); err != nil && ctx.Err() == nil {
		a.o.Log.Debug("speed check: reporting to the panel failed", "err", err)
	}
}

// resolverAddrs lists the spec's upstream addresses in preference order (first = the one
// the node's clients get their answers from).
func resolverAddrs(spec api.ConfigSpec) []string {
	out := make([]string, 0, len(spec.Upstreams.Servers))
	for _, s := range spec.Upstreams.Servers {
		if ap, err := netip.ParseAddrPort(s.Address); err == nil {
			out = append(out, ap.String())
		}
	}
	return out
}

// postDualStack reports the listed names to the panel (node page, SPEC §6.8).
func (a *agent) postDualStack(ctx context.Context, st dualstack.State, pr dualstack.Params, ready bool, v4, v6 []dualstack.Item, now time.Time) {
	ms := func(d time.Duration) float64 {
		if d < 0 {
			return -1
		}
		return float64(d.Microseconds()) / 1000
	}
	rep := api.DualStackReport{Names: []api.DualStackName{}, Checked: st.Checked(), IPv6: ready, At: now}
	for _, l := range []struct {
		prefer string
		items  []dualstack.Item
	}{{"ipv4", v4}, {"ipv6", v6}} {
		for _, it := range l.items {
			e := st[it.Name]
			rep.Names = append(rep.Names, api.DualStackName{Name: it.Name, Prefer: l.prefer, V4Ms: ms(e.V4), V6Ms: ms(e.V6),
				TTL: it.TTL, Hits: e.Hits, CheckedAt: e.CheckedAt})
		}
	}
	if err := a.cl.PostDualStack(ctx, rep); err != nil && ctx.Err() == nil {
		a.o.Log.Warn("posting dualstack report failed", "err", err)
	}
}
