# DnsJos — Specification (v1)

DnsJos is a control panel for a fleet of **dnsdist** resolvers run by an ISP that
must enforce the Indonesian TrustPositif blocklist. One panel manages N dnsdist
nodes. Every node runs a small agent that pulls its desired state from the panel.

This document is the contract every part of the code base follows. When code and
spec disagree, fix one of them in the same change.

---

## 1. Goals

1. **Monitor** every dnsdist node: up/down, qps, cache hit ratio, latency, backend
   health, blocked queries, abusive clients, CGK redirection state.
2. **Control** every node from one place: listeners (Do53/DoH/DoT), client ACL,
   upstreams + weights + policy, blockpage, abuse thresholds, CGK redirection.
   Changes are versioned, previewable, validated on the node and rolled back on failure.
3. **Build the blocklist once** in the panel (TrustPositif + custom lists), publish
   a CDB file, and have every node download the final CDB (checksum-verified).
4. **Add nodes easily**: `curl -fsSL https://PANEL/install.sh | sudo sh -s -- --token T`.
5. **Ministry reporting**: blocked-query totals and top blocked domains per
   period/node, exportable as CSV.
6. **Fast and small**: one static Go binary for the panel (idle RSS target < 40 MB),
   one static Go binary for the agent (idle RSS target < 25 MB).

Non-goals for v1: multi-tenant, IPv6-only fleets, Windows, non-Debian/Ubuntu nodes,
editing arbitrary raw dnsdist Lua (an "extra Lua" text field is allowed, see §6.4).

---

## 2. Architecture

```
            ┌───────────────────── Panel (dnsjos) ─────────────────────┐
 Browser ──►│ HTTP :8080  /api/v1/*  (session cookie)                   │
            │             /agent/v1/* (node bearer token)               │
            │             /install.sh, /dl/agent/{os}/{arch}            │
            │             /*  → embedded React SPA (web/dist)           │
            │ jobs: blocklist builder, retention, node-offline detector │
            │ PostgreSQL (pgx)                                          │
            └───────────────▲──────────────────────────────────────────┘
                            │ HTTPS, pull every 10-30 s (outbound only)
        ┌───────────────────┴───────────────────┐
        │ dnsjos-agent (root, systemd)           │   per node
        │  - GET desired config (ETag/version)   │
        │  - render /etc/dnsdist/dnsdist.conf    │
        │  - dnsdist --check-config, apply, roll │
        │  - GET blocklist CDB (ETag + sha256)   │
        │  - POST heartbeat (metrics, backends,  │
        │    dynblocks, versions, errors)        │
        │  - dnstap listener 127.0.0.1:6000 →    │
        │    aggregate blocked qnames → POST     │
        │  - CGK refresh every 6 h (local probe) │
        └───────────────┬───────────────────────┘
                        │ console 127.0.0.1:5199 / webserver 127.0.0.1:8083
                    dnsdist 2.x
```

* Panel never connects to nodes. Nodes only need outbound HTTPS to the panel.
* Panel is stateless apart from Postgres + the blocklist artifact directory.

---

## 3. Repository layout

```
DnsJos/
  go.mod                       module github.com/billyriantono/dnsjos  (Go 1.25)
  Makefile                     build, test, web, agent, release
  cmd/dnsjos/main.go           panel
  cmd/dnsjos-agent/main.go     agent
  internal/
    panel/
      config/        env config
      db/            pgx pool, migration runner (embeds ../../../migrations)
      httpx/         JSON helpers, errors, middleware (logging, recover, auth, CSRF)
      auth/          users, sessions, login, password hashing (bcrypt)
      nodes/         node CRUD, enrollment, agent API, heartbeat ingest, status
      configs/       desired-state CRUD, versioning, preview, publish
      blocklist/     sources, builder (fetch→normalize→CDB), artifacts, serving
      reports/       metrics timeseries, blocked-domain report, offenders, CSV
      audit/         audit log
      install/       install.sh template, agent binary download (embedded)
      jobs/          tiny scheduler (ticker goroutines, no external queue)
      server/        wiring, routes, SPA serving
    agent/
      client/        panel HTTP client (auth, ETag, retries)
      apply/         render → validate → swap → reload/restart → rollback
      dnsdist/       console client (dnsdist -c) + local webserver API client
      collect/       stats/backends/dynblocks collection → heartbeat
      dnstap/        framestream listener + blocked-qname aggregation
      cgk/           Cloudflare CGK prober (port of cgk-refresh)
      blocklist/     CDB download + atomic install
    shared/
      api/           JSON types shared by panel and agent (single source of truth)
      dnsconf/       renderer: DesiredConfig → dnsdist.conf (Lua) + Lua modules
      cdb/           CDB key encoding helpers (domain + IPv4 wire format)
  migrations/        NNNN_name.up.sql (forward-only, embedded)
  web/               React 19 + Vite + TS + Tailwind v4 + shadcn/ui + react-icons
  deploy/            systemd units, Caddyfile example, env example
  docs/              SPEC.md, INSTALL.md, OPERATIONS.md
```

---

## 4. Tech choices

| Area | Choice |
|---|---|
| Panel/agent language | Go 1.25, `CGO_ENABLED=0` static binaries |
| HTTP | stdlib `net/http` ServeMux (Go 1.22 method+path patterns). No web framework. |
| DB | PostgreSQL ≥ 14, `github.com/jackc/pgx/v5/pgxpool`, hand-written SQL. No ORM. |
| Migrations | embedded `migrations/*.up.sql`, applied in order at startup, tracked in `schema_migrations(version text pk, applied_at)`, each in a transaction. Forward-only. |
| Logging | `log/slog` JSON handler |
| Passwords | bcrypt (cost 12) |
| CDB | `github.com/colinmarc/cdb` (standard djb cdb, read by dnsdist's tinycdb) |
| dnstap | `github.com/dnstap/golang-dnstap`, `github.com/farsightsec/golang-framestream`, `github.com/miekg/dns` |
| Frontend | React 19, Vite, TypeScript strict, Tailwind v4, shadcn/ui (Radix), react-icons, TanStack Query v5, React Router v7, Recharts (shadcn charts) |
| Package manager | pnpm |

Keep dependencies minimal. Anything not listed needs a reason in the PR.

---

## 5. Database schema

The full initial schema is `migrations/0001_init.up.sql`. Summary:

* `users(id uuid, email citext unique, name, password_hash, role 'admin'|'viewer', disabled, created_at, last_login_at)`
* `sessions(id_hash bytea pk, user_id, created_at, expires_at, ip, user_agent)` — cookie holds
  a random 32-byte token; DB stores sha256(token).
* `nodes(id uuid, name unique, hostname, public_ip inet, labels jsonb, status
  'pending'|'online'|'degraded'|'offline', token_hash bytea, enrolled_at, last_seen_at,
  agent_version, dnsdist_version, os, applied_config_version int, applied_blocklist_sha256,
  last_error text, created_at, deleted_at, adopted bool, seeded_blocklist_sha256,
  config_pin int)` — `adopted`/`seeded_blocklist_sha256` are added by `0002_adopt` (§17),
  `config_pin` by `0008_config_rollout` (§6.5)
* `enrollment_tokens(id, token_hash, node_name, labels, created_by, expires_at, used_at, used_by_node)`
* `config_profiles(id uuid, name unique, description, created_at)` — a profile is a
  reusable desired state; each node references exactly one profile.
* `config_versions(id bigserial, profile_id, version int, spec jsonb, comment, created_by,
  created_at, published bool)` unique(profile_id, version). `spec` is `api.ConfigSpec`.
* `nodes.profile_id → config_profiles` and optional `nodes.overrides jsonb` (per-node
  values merged over the profile: listen IPs, weights, etc. — see §6.3).
* `blocklist_sources(id, name, kind 'trustpositif_domains'|'trustpositif_ips'|'url_domains'|'url_ips'|'manual_domains'|'manual_ips'|'whitelist', url, content text, enabled, profile_id uuid NULL → config_profiles, etag, last_modified, last_fetch_at, last_status, entries int)`
* `blocklist_builds(id bigserial, started_at, finished_at, status 'running'|'ok'|'failed'|'skipped', profile_id uuid NULL → config_profiles, domains int, ips int, whitelisted int, size_bytes bigint, sha256 text, error text, trigger 'schedule'|'manual')`
  — `profile_id IS NULL` is the global scope; the newest `ok` build **of a scope** is its "current" build. Artifact file: `$DATA_DIR/blocklist/<sha256>.cdb` (shared by any scope that produces identical content).
* `metrics_minutely(node_id, ts timestamptz (minute), queries, responses, cache_hits,
  cache_misses, blocked, dyn_blocked, rule_drops, servfail, nxdomain, noerror,
  latency_avg_ms real, cgk_rewrites, pk(node_id, ts))` — retention 35 days.
* `backend_status(node_id, address, pool, state, weight, order, qps, latency_ms,
  queries bigint, drops bigint, updated_at, pk(node_id,address))`
* `blocked_daily(day date, node_id, qname text, qtype text, count bigint, pk(day,node_id,qname,qtype))` — retention 800 days.
* `offender_events(id bigserial, node_id, client inet/cidr text, stage 'warning'|'blocked', reason, first_seen, last_seen, blocks bigint)` — unique open event per (node, client, reason) until 10 min unseen.
* `audit_log(id bigserial, at, user_id, action, target_type, target_id, details jsonb, ip)`
* `settings(key text pk, value jsonb)` — panel-wide settings (builder schedule, retention, public URL,
  `blocklist_download_segments`).
* `ingested_batches(node_id, batch_key, at, pk(node_id,batch_key))` — `0005`: committed
  agent batch keys (§8 Idempotency-Key), pruned after 7 days by the hourly retention job.
* `allowlist(id uuid, kind 'domain'|'ip', value text, reason text, created_by → users (set null),
  created_at, expires_at null, unique(kind, value))` — `0006`: the emergency allowlist (§7.5).
  `value` is normalized (domain: lowercase, no trailing dot; ip: address or masked CIDR).
  Rows with `expires_at ≤ now()` are ignored everywhere and deleted by an hourly job.
* `api_tokens(id uuid, name, token_hash bytea unique (sha256), prefix (first 8 chars),
  created_by → users (set null), created_at, last_used_at, expires_at null, revoked_at null)`
  — `0007`: read-only API tokens (§10).
* `alerts(id bigserial, rule, subject, severity 'warning'|'critical', summary, started_at,
  last_seen_at, resolved_at null, notified_at null, resolved_notified_at null)` — `0019`: one
  row per alert episode; unique open row per `(rule, subject)`; resolved rows kept 90 days
  (§21). Alert channels live in `settings` key `alert_channels`, outside `Settings` (§21).
* `backups(id bigserial, started_at, finished_at null, status 'running'|'ok'|'failed', trigger
  'schedule'|'manual', object_key, size_bytes, sha256, error)` — `0020`: one row per backup
  attempt (§22); a partial unique index allows one `running` row; rows kept 400 days. The
  backup settings live in `settings` key `backup`, outside `Settings`.

---

## 6. Desired config (ConfigSpec)

`internal/shared/api/config.go` defines `ConfigSpec` (JSON). All fields have safe
defaults (`api.DefaultConfigSpec()`). Validation (`spec.Validate() error`) runs in the
panel on save and in the agent before rendering.

```jsonc
{
  "listen": {
    "do53": {"enabled": true, "addresses": ["0.0.0.0:53", "[::]:53"], "reuse_port_listeners": 1},
    "doh":  {"enabled": false, "addresses": ["0.0.0.0:443", "[::]:443"], "path": "/dns-query"},
    "dot":  {"enabled": false, "addresses": ["0.0.0.0:853", "[::]:853"]},
    "tls":  {"cert_file": "/etc/dnsdist/tls/cert.pem", "key_file": "/etc/dnsdist/tls/key.pem"},
    "tproxy": {"enabled": false, "mode": "redirect", "port": 5300, "sources": [],  // §6.14
               "exclude_dst": [], "interfaces": [], "disable_rp_filter": false}
  },
  "acl": ["10.0.0.0/8", "100.64.0.0/10", "…"],            // client allowlist
  "upstreams": {
    "policy": "whashedLatency",     // whashed | whashedLatency | wrandom | leastOutstanding | roundrobin | firstAvailable
    "servers": [ {"address": "192.0.2.53:53", "weight": 40, "order": 1, "sockets": 4, "name": "resolver1",
                  "ecs": false} ],  // §6.11: send EDNS Client Subnet to this upstream
    "health_check_interval_s": 1,
    "latency_floor_ms": 0,          // whashedLatency: faster than this = equally fast (0 = 20 ms), 0..10000
    "ecs_prefix_v4": 0, "ecs_prefix_v6": 0  // §6.11: 0 = 24 / 56
  },
  "cache": {"enabled": true, "max_entries": 500000, "min_ttl": 0, "max_ttl": 86400, "stale_ttl": 3600},
  "blocking": {
    "enabled": true,
    "blockpage_ipv4": "192.0.2.10",
    "blockpage_ipv6": "2001:db8::10",
    "txt": "BLOCKED. UU No 19, pasal 40 (2a dan 2b). Permen Kominfo No 5 2020",
    "soa": "blocked.invalid. nobody.blocked.invalid. 1 3600 1200 604800 10800",
    "ns": "ns.blocked.invalid",
    "block_response_ips": false,    // opt-in: rewrite A answers whose IP is in the IP list (§6.4)
    "log_blocked": true             // dnstap → agent → blocked_daily
  },
  "abuse": {
    "enabled": true,
    "per_client_qps": 50, "per_client_burst": 250,
    "dyn_query_rate": 40, "dyn_nxdomain_rate": 15, "dyn_servfail_rate": 15,
    "dyn_window_s": 10, "dyn_block_s": 300, "dyn_action": "truncate",   // truncate | drop | refused
    "trusted": ["127.0.0.0/8", "::1/128"]
  },
  "cgk": {
    "enabled": true,
    "rewrite_pools": ["104.20.0.0/16", "…"],       // candidates; the agent measures which are non-CGK
    "alias_pools": ["104.16.0.0/16", "…"],
    "test_sites": ["kincir.com", "suara.com", "jagoanhosting.com", "dewaweb.com"],
    "exclude": ["argotunnel.com", "gitlab.com", "…"],
    "aliases_wanted": 8, "min_ok": 3, "refresh_interval_h": 6
  },
  "speed_check": {                  // §6.9: smartdns speed test
    "mode": "ping,tcp:80,tcp:443",                   // speed-check-mode ("" = this, "none"); also §6.8
    "fastest_ip": false,                             // opt-in: answers keep only the fastest addresses
    "answer_mode": "fastest-ip",                     // §6.11: "fastest-response" = overwrite with top N
    "max_reply_ip_num": 8,                           // 0 = 8, 0..64
    "max_response": 0,                               // top N of fastest-response, 0 = 2, 0..64
    "exclude": []                                    // names + subdomains never reordered
  },
  "cname": {                        // §6.11, opt-in: smartdns cname /domain/target
    "enabled": false,
    "rules": [{"name": "mirror.example.com", "target": "fast.example.net"}]
  },
  "dualstack": {                    // §6.8, opt-in: smartdns dualstack-ip-selection
    "enabled": false, "threshold_ms": 10,            // 0 = 10 ms, 0..1000
    "allow_force_aaaa": false,                       // also drop A when IPv6 is faster
    "exclude": []                                    // names + subdomains never touched
  },
  "ip_alias": {                     // §6.12, opt-in: smartdns ip-rules ip-set aliasing
    "enabled": false,
    "rules": [                                        // one hook per rule in ip-alias.lua
      {"name": "cf",                                // identifies the rule (metrics, logs)
       "match_pools": ["104.16.0.0/13"],              // answers inside these CIDRs are rewritten
       "targets": ["172.64.52.159"],                  // replacement addresses, round-robin, one family
       "exclude": ["cftunnel.com"]}                   // names + subdomains never rewritten
    ]
  },
  "dnssec": {                       // §6.10: zero value = validate everything
    "disable_validation": false,                     // CD bit on every query
    "exclude": []                                    // names + subdomains sent with CD (NTAs)
  },
  "tuning": {"udp_buffer_bytes": 16777216, "tcp_workers": 0, "extra_lua": ""},
  "webserver": {"listen": "127.0.0.1:8083", "prometheus_acl": ["127.0.0.1/32"]},
  "analytics": {"enabled": true, "sample_rate": 1, "top_k": 5000, "stream_addr": "127.0.0.1:6001"}  // §19
}
```

Specs stored before a section existed decode with that section's defaults
(`ConfigSpec.UnmarshalJSON`; today only `analytics`). When `analytics.enabled`,
`sample_rate` must be 1..1000, `top_k` 100..50000 and `stream_addr` an ip:port.

### 6.1 Defaults

`api.DefaultConfigSpec()` returns exactly the production values currently in use
(see `docs/SPEC.md` §6 example and §12). The client ACL default is:
`10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16`.

### 6.2 Versioning

Saving a profile creates a new `config_versions` row (draft). **Publish** marks it
published; nodes on that profile get the newest *published* version. The panel shows a
diff between any two versions (JSON diff rendered in UI) and a rendered-Lua preview.

**Staged publish** (`?staged=true`, the UI default for a profile with more than one
node): see §6.5.

### 6.3 Per-node overrides

`nodes.overrides` is a JSON merge-patch (RFC 7396) applied over the profile spec.
Typical: a node-specific listen address, extra ACL entries, different weights.
The effective spec is computed by `api.MergeSpec(profile, overrides)`.

### 6.4 Renderer (`internal/shared/dnsconf`)

`Render(spec api.ConfigSpec, node api.NodeRuntime) (files map[string][]byte, err error)`
returns every file the agent writes under `/etc/dnsdist/` (paths relative to that dir):

* `dnsdist.conf` — generated, header comment `-- generated by dnsjos, do not edit`.
* `dnsjos/blocking.lua`, `dnsjos/abuse.lua`, `dnsjos/cgk.lua`, `dnsjos/dualstack.lua`,
  `dnsjos/fastest-ip.lua`, `dnsjos/ip-alias.lua` — modules `dofile`d by dnsdist.conf
  (only when the feature is enabled).
* CGK data files `dnsjos/cgk-aliases.txt`, `dnsjos/cgk-rewrite.txt` are **not** rendered;
  the agent's CGK prober owns them (fallback lists are embedded in cgk.lua).

`NodeRuntime` carries node-specific secrets and paths the panel must not store in the
spec: `console_key` (base64 32 bytes), `web_password`, `web_api_key` (generated by the
agent on first run and persisted in `/var/lib/dnsjos/secrets.json`, mode 0600),
`cdb_path` (`/var/lib/dnsjos/blocklist/current.cdb`), `dnstap_addr` (`127.0.0.1:6000`),
`hostname`.

Rendering rules (must be byte-for-byte deterministic for the same input):

1. `setUDPSocketBufferSizes(n, n)` first (before listeners).
2. `setACL({...})` with spec.acl, plus `listen.tproxy.sources` when TProxy is enabled
   (deduplicated, `spec.acl` order first).
3. Do53: for each address, `addLocal(addr, {reusePort=true})` repeated
   `reuse_port_listeners` times (first one via `setLocal`).
   TProxy: `addLocal("0.0.0.0:<port>")` and `addLocal("[::]:<port>")` (`port` 0 = 5300);
   the kernel redirect itself is managed by the agent (§6.14).
4. DoH: `addDOHLocal(addr, cert, key, path)`; DoT: `addTLSLocal(addr, cert, key)`.
5. `controlSocket("127.0.0.1:5199")`, `setKey(console_key)`, `setConsoleACL("127.0.0.1/32")`.
6. `webserver(webserver.listen)`, `setWebserverConfig({password=…, apiKey=…, acl=…, statsRequireAuthentication=true})`.
   Password and API key are written **pre-hashed** in dnsdist's scrypt format
   (`$scrypt$ln=10,p=1,r=8$<salt>$<hash>`, dnsdist's `hashPassword()` defaults); the
   plaintext stays in the agent's `secrets.json`, which is what the agent, Prometheus and
   Grafana send. The salt is derived from the secret (sha256 with a fixed prefix) so the
   render stays deterministic — a random salt would change `dnsdist.conf`, and restart
   dnsdist, on every apply. A value that is already `$scrypt$…` is written as is.
7. Packet cache on pool `""`: `newPacketCache(max_entries, {minTTL=…, maxTTL=…})`; with
   `stale_ttl` > 0 also `staleTTL=min(stale_ttl, 60), keepStaleData=true` and
   `setStaleCacheEntriesTTL(stale_ttl)`. dnsdist's cache cleaner deletes every expired entry
   each 60 s; `keepStaleData` suspends that while all backends of the pool are down, which
   is what lets expired answers be served for up to `stale_ttl` s (with a TTL ≤ 60 s, so
   clients come back soon after the upstreams recover). Without it only entries expired in
   the last cleaner interval survive an outage.
8. Upstreams: `newServer({address=, name=, weight=, order=, sockets=, pool="", checkInterval=})`,
   then `setServerPolicy(<policy>)`, except `whashedLatency`: a per-thread Lua FFI policy
   (`setServerPolicyLuaFFIPerThread`, lock-free; needs dnsdist built with LuaJIT, as the
   repo.powerdns.com packages are). It is `whashed` — the qname hash picks the server, so a
   name keeps going to the same upstream — over *effective* weights recomputed once a
   second per thread: `max(1, round(weight × fastest / latency))` for every up server, where
   latency is dnsdist's per-server average (µs, last 128 UDP queries) raised to the floor
   (`latency_floor_ms`, 0 = 20 ms). So a resolver 5× slower than the fastest gets a fifth of
   its configured share and wins it back as it speeds up; jitter below the floor changes
   nothing. Weight ≥ 1 keeps a slow server measured. No up server → the policy returns "none"
   (dnsdist ≥ 1.9.2), which is what lets stale cache entries be served.
9. Blocking (blocking.lua):
   * `newCDBKVStore(cdb_path, 60)` (re-open when the file changes).
   * Query rule: `KeyValueStoreLookupRule(kvs, KeyValueLookupKeySuffix(0, true))` →
     `SetTagAction('dnsjos','blocked')`.
   * If `log_blocked`: `DnstapLogAction(hostname, newFrameStreamTcpLogger(dnstap_addr))`
     on the tag, **before** the answer actions.
   * Answers on the tag: A → `SpoofAction(blockpage_ipv4)`, AAAA → `SpoofAction(blockpage_ipv6)`
     (both fields accept a comma-separated list; every entry is answered so clients
     get a fallback when one blockpage server is down — the first entry stays the
     primary for the response-IP rewrite and the agent self-check),
     TXT → `SpoofRawAction` (txt), SOA/NS → raw SOA/NS, **every other qtype → NODATA**
     (`RCodeAction(DNSRCode.NOERROR)`), matching the production behaviour that blocks
     HTTPS/SVCB lookups.
   * If `block_response_ips`: response Lua rules that, when **any** A record's IP key
     (see §7.3) is in the KVS, rewrite **every** A record of the answer to
     `blockpage_ipv4` with TTL 60 (same-length in-place rewrite, so the client never gets
     a mix of blockpage and real addresses), count it once in
     `dnsjos-response-ip-blocked`, log it, and mark it `SetSkipCacheResponseAction()` so
     every blocked answer is counted/logged and CDB updates apply immediately. Only A
     answers are checked (the IP list is IPv4-only). This is a behaviour change from the
     legacy production rules, whose IP match never altered answers, so it is **off by
     default** (`DefaultConfigSpec`, the web profile defaults) and adoption sends
     `blocking.block_response_ips: false` explicitly in its node overrides. Profiles
     stored with `true` keep it.
   * Allowlist (§7.5): the agent-owned files `dnsjos/allowlist-domains.txt` and
     `dnsjos/allowlist-ips.txt` (one entry per line; missing file = empty list) are loaded
     at startup and by the global console function `dnsjosAllowReload()`, which rebuilds a
     `SuffixMatchNode` + `NetmaskGroup`, swaps them in, expunges the packet cache for every
     added/removed name (the whole cache when an IP entry is removed) and returns
     `allowlist: <n> domains, <n> ips, <n> invalid`. A query tagged blocked whose qname is
     equal to or below an allowed name is re-tagged `allowed` (rule `dnsjos-allowlist`)
     **before** any blocked-answer rule, so it resolves normally; answers whose A record is
     in the allowed IP set are never rewritten by the response-IP rule. No restart.
   * Every rule gets its own selector object (dnsdist counts hits on the selector, so a
     shared `TagRule` inflates every rule that uses it).
10. Abuse (abuse.lua): `MaxQPSIPRule(per_client_qps, 32, 64, burst)` → `DropAction()`
    excluding `trusted` (**MaxQPSIPRule matches clients OVER the rate — never wrap it in
    NotRule**), moved to top with `mvRuleToTop()`; `dynBlockRulesGroup()` with
    setQueryRate / setRCodeRate(NXDOMAIN) / setRCodeRate(SERVFAIL), warning at half rate,
    `excludeRange(trusted)`, applied in `maintenance()`.
11. CGK (cgk.lua): port of the production cgk.lua — response Lua that rewrites A records in
    the measured rewrite ranges to aliases, stable per qname, exclude SuffixMatchNode,
    metrics `cgk-rewrites`, `cgk-aliases`, `cgk-rewrite-ranges`, global `cgkReload()`.
12. `extra_lua` appended verbatim at the end, fenced by comments.
13. Custom metrics: `declareMetric` for dnsjos counters.
14. Rule names are unique (dnsdist exports `dnsdist_rule_hits{id=<name>}`; duplicates
    break the Prometheus exposition) and stable for dashboards: the legacy names
    `per-client-qps-cap` (abuse cap) and `cloudflare-cgk` (CGK rewrite) are kept; the
    analytics stream uses `dnsjos-analytics-response` / `-cachehit` / `-self`. Upstream
    `name=` is emitted only when set; it becomes the Prometheus `server` label (unnamed
    servers are labelled `ip:port`, as before adoption).

The renderer has golden-file tests (`testdata/*.golden`) for: defaults, DoH+DoT, abuse
off, cgk off, multiple upstreams with weights, extra_lua.

---

### 6.5 Staged publish (one node at a time)

`POST /profiles/{id}/versions/{v}/publish?staged=true` publishes `v` through the upgrade
orchestrator (§18) instead of to every node at once:

* Refused (422 `invalid_rollout`) when the profile has nothing published yet or `v` is not
  newer than its newest published version; 409 `upgrade_running` while any upgrade run is
  running or paused; 409 `nodes_not_ready` unless every live node is `online`.
* In the publish transaction every live node following the profile (`profile_id`, or none
  = "default") is pinned: `nodes.config_pin` = the previous newest published version (a
  node still pinned lower by an aborted rollout keeps its lower pin). Everywhere the panel
  picks "the newest published version" for a node it takes the newest `<= config_pin`
  (agent config + ETag, heartbeat ack, node list, rendered preview). Then `v` is marked
  published and an `upgrade_runs` row `kind='config'`, `target_version='<v>'`,
  `profile_id` is created with one step per node, least busy first, `from_version` = the
  node's pin. The response is the `ConfigVersion`, `Location: /api/v1/upgrades/<run id>`.
  No node on the profile → a plain publish.
* A step clears the node's pin; its next heartbeat ack announces the new version (≤ one
  heartbeat interval). Health gate: the node reports `applied_config_version` = the
  version it is now served, is `online` (or degraded only by some — not all — backends
  down: a dead upstream is not the config's doing), has a heartbeat newer than the step
  start, and that heartbeat's `dns_probe` is empty: the agent's test query (`. NS` to its
  first Do53 listener over loopback, so the ACL must admit loopback) got NOERROR/NXDOMAIN.
  Node qps is not used: clients may have moved to another node meanwhile. An
  `apply_error` naming this version fails the step at once (the agent already rolled
  back); one naming an older version is left over from before the step and waited out.
* A failed step (error or 10 min gate timeout) pins the node back to `from_version` and
  pauses the run. Resume retries that node; abort leaves every node the run has not
  reached on its pin.
* A plain publish of the profile clears all its pins (so after an abort, publishing the
  same version plainly sends it to every node). It is refused (409 `upgrade_running`)
  while a config run of that profile is running or paused.
* Changing a node's profile clears its pin.

### 6.6 CGK exclusion learning

Rewriting a name to a CGK alias only works for plain HTTP(S) zones on Cloudflare's shared
edge. Spectrum apps (TCP/UDP on other ports), IP-bound configurations and WAF rules on
specific addresses break. The static `cgk.exclude` list is kept by hand; the agent adds
names it finds broken by itself:

* `cgk.lua` records every rewritten name in a bounded table (2 000 names): lower-case name,
  the first real A address inside a rewrite range, the alias it got, and a count. A name on
  the learned list is not rewritten but still counted, with IPs `-`. The console function
  `cgkSeen()` returns `name real-ip alias-ip count` lines and empties the table.
* Every 10 min, when CGK is enabled, the agent drains `cgkSeen()`, merges it into its state
  (`/var/lib/dnsjos/cgk-learned.json`) and checks up to 40 due names, busiest first. A name
  is due when never checked, 24 h after an ok verdict, or 7 days after an exclusion. A check
  is `GET https://name/` pinned to the real IP and to the alias (like the CGK prober: SNI
  = name, certificate verified, no redirects followed). The name is **excluded** when the
  real IP gives no HTTP answer (`000`: nothing serves HTTPS for it — Spectrum or another
  non-web app) or the two status codes differ. A bad result is repeated once after 3 s, and
  only a repeated one counts.
* Names unseen for 7 days (ok) or 30 days (excluded) are forgotten.
* When the excluded set changes (or the file is missing) the agent writes
  `/etc/dnsdist/dnsjos/cgk-learned-exclude.txt` and calls `cgkReload()` — no restart.
* After every run it posts `api.CGKLearnedReport{excluded[], checked, at}` to
  `POST /agent/v1/cgk/learned`. The panel keeps the latest per node (`nodes.cgk_learned`,
  `cgk_learned_checked`, `cgk_learned_at`, migration `0009`) and serves it at
  `GET /api/v1/nodes/{id}/cgk/learned`, shown on the node's CGK tab.
* Limits: a Spectrum app whose hostname also serves HTTPS on Cloudflare cannot be told
  apart by an HTTP check (DNS never tells which port the client will use); keep such names
  in `cgk.exclude`.

### 6.7 CGK over IPv6

Cloudflare serves its shared IPv6 ranges from other colos than the matching IPv4 ones
(measured 2026-09 from an Indonesian network: most of `2606:4700:3030::/44`,
`2606:4700:10::/48` and `2606:4700:20::/48` from SIN), and clients prefer IPv6. So
`cgk.rewrite_pools` and `cgk.alias_pools` may hold IPv6 prefixes, and AAAA answers are
rewritten like A answers:

* The prober handles each family separately. IPv6 samples cannot be random host bits
  (mostly unbound): for prefixes up to /96 a sample is the prefix plus a random address of
  104.16.0.0/12 or 172.64.0.0/13 in the low 32 bits, which is how Cloudflare numbers its IPv6
  edge (`2606:4700:3033::6815:3764` ↔ 104.21.55.100); longer prefixes get random host bits.
  Test-site AAAA records inside a pool are evidence, as for IPv4. The default IPv6 alias pool
  `2606:4700::6810:0/110` is 104.16.0.0/14 in that numbering, served from CGK.
* The IPv6 half never fails a refresh. `CGKReport.ipv6` (and `cgk_reports.ipv6`, migration
  `0010`) is `ok`, `not_configured` (no IPv6 pools), `no_connectivity` (no IPv6 sample
  answered: the node has no IPv6) or `too_few_aliases` (< `min_ok`). Only with `ok` are the
  IPv6 aliases written (`dnsjos/cgk-aliases6.txt`) and the IPv6 pools added to the rewrite
  list; otherwise AAAA answers keep their real addresses.
* IPv6 prefixes are never part of the Lua fallback (`DEFAULT_REWRITE`): a node rewrites AAAA
  only after it measured IPv6 itself.
* `cgk.lua` rewrites AAAA records (16-byte rdata) inside the rewrite ranges to
  `alias6Bytes`, stable per name like IPv4; `cgkSeen()` reports IPv6 pairs too, so exclusion
  learning (§6.6) covers IPv6 on nodes that have it.

### 6.8 Dual-stack IP selection

smartdns' `dualstack-ip-selection` for dnsdist. When a name is faster over IPv4 than over
IPv6 from the node (e.g. `dns.google`: 8.8.8.8 local, 2001:4860:4860::8888 routed abroad),
dual-stack clients still pick IPv6. With `dualstack.enabled` the node behaves like smartdns:

| smartdns | DnsJos |
|---|---|
| `dualstack-ip-selection-threshold` (ms) | `threshold_ms` (0 = 10, smartdns' default) |
| `dualstack-ip-allow-force-AAAA` | `allow_force_aaaa` |
| `speed-check-mode ping,tcp:80,tcp:443` | `speed_check.mode` (§6.9), same syntax and default |
| `domain-rules /x/ -dualstack-ip-selection no` | `exclude` (name + subdomains) |
| IPv6 readiness probe; no IPv6 route = feature off | same: no IPv6 route = empty lists |

* Decision (`_dns_server_force_dualstack`): both families have addresses, the kept family
  answered its speed check, and the other one did not or was slower by ≥ threshold. AAAA is
  dropped when IPv4 wins; A only with `allow_force_aaaa` when IPv6 wins.
* Speed check: §6.9, the fastest answer of each family counts (the request's `ping_time`).
* Reply: what smartdns sends for a forced SOA — NOERROR, no answer, and in the authority
  section `<qname> <ttl> SOA a.gtld-servers.net. nstld.verisign-grs.com. 1800 1800 900
  604800 86400`, TTL = the dropped RRset's TTL. It is built before the cache, so a cached
  answer is dropped too; the other family is untouched.
* Difference (inherent to dnsdist): smartdns probes while the query waits. dnsdist cannot
  block, so the agent measures in the background: `dualstack.lua` counts names with a
  non-empty AAAA answer and dropped queries (`dsSeen()`, "name count" lines, max 2000 per
  drain); every 10 min the agent resolves the 100 busiest due names through the first
  upstream and speed-checks them. The first queries of a new name are never dropped.
  Listed names are re-measured after 1 h, others after 6 h; names unseen for 7 days are
  forgotten. State: `/var/lib/dnsjos/dualstack.json`.
* Lists: `dnsjos/dualstack-prefer-ipv4.txt` (AAAA dropped) and
  `dnsjos/dualstack-prefer-ipv6.txt` (A dropped), "name ttl" per line, rewritten and
  `dsReload()`ed only on change. Metrics: `dualstack-suppressed`, `dualstack-names`.
* Report: `POST /agent/v1/dualstack` (`api.DualStackReport`, every run) → `nodes.dualstack*`
  (migration `0011`) → `GET /api/v1/nodes/{id}/dualstack` → node page, Dual-stack tab.
* The node measures on its clients' behalf, so this is only right on nodes that share their
  clients' IPv6 path. Off by default; enable it per profile or per node (§6.3).

### 6.9 Speed check and fastest-IP answers

smartdns' speed test (`speed-check-mode`) and the answer it builds from it. Package
`internal/agent/speedcheck` measures for both this section and dual-stack (§6.8).

* Speed check (`_dns_server_second_ping_check`): every address (max 16 per family) with the
  first method; each later method starts 100 ms after the previous one (smartdns'
  `DNS_PING_CHECK_INTERVAL`; its docs say 200 ms) unless an address already answered. Every
  answer within 950 ms of the start (`DNS_PING_TIMEOUT`, ≥ 200 ms per probe) counts. An
  address answering twice keeps its later answer (`addr_map->ping_time`); the fastest answer
  overall is the request's `ping_time`. `ping` is an ICMP echo (unprivileged socket, else
  raw); `none` = no speed test, nothing is changed. IPv6 addresses are only probed when the
  node has an IPv6 route.
* Fastest-IP answers (`speed_check.fastest_ip`, off by default) are the answer smartdns
  caches after its speed test in every `response-mode` (`_dns_rrs_add_all_best_ip`): the
  fastest address first, then, in upstream order, each other address that answered and is
  < 5 ms slower, within 10 % + 0.5 ms of the fastest, or itself < 10 ms; at most
  `max_reply_ip_num` (`max-reply-ip-num`, 8). Addresses that did not answer or were not
  measured are left out; when none of an answer's addresses was measured it passes
  unchanged (e.g. CGK aliases, §6.5). A CNAME chain becomes one CNAME from the name to the
  owner of the addresses (TTL = the chain's lowest), address TTL = the RRset's lowest,
  authority dropped, EDNS OPT kept. Answers with other records (RRSIG, DNAME, …),
  truncated ones and single-address ones pass unchanged.
* `response-mode` only decides how long smartdns holds the *first* query (first-ping:
  until the first ping, fastest-ip: all pings, fastest-response: not at all). dnsdist
  cannot hold a query, so DnsJos always behaves like fastest-response for a new name: its
  first answers pass unchanged and are measured in the background.
* `fastest-ip.lua` rebuilds the answers of listed names in a response rule and counts
  names with ≥ 2 addresses (`fipSeen()`). Every 10 min the agent measures the 100 busiest
  due names (resolved through the first upstream, re-measured hourly, forgotten after 7 days
  unseen; state `/var/lib/dnsjos/fastest-ip.json`) and writes `dnsjos/fastest-ip.txt`
  ("name ip time …", 0.1 ms, -1 = no answer). `fipReload()` flushes the cached answers of
  every added, changed or removed name, since cache hits are not rebuilt. Metrics:
  `fastest-ip-rewrites`, `fastest-ip-names`.

### 6.10 DNSSEC validation switch

dnsdist does not validate DNSSEC; the upstreams do (Unbound from `install.sh
--with-unbound`, or a public resolver). The profile controls it through the CD
(checking disabled) bit, so nothing on the node besides dnsdist is managed:
* `disable_validation`: `addAction(AllRule(), SetDisableValidationAction())`, every
  query goes upstream with CD and bogus answers are returned instead of SERVFAIL.
* otherwise `exclude` (lowercased, deduplicated) becomes a SuffixMatchNode with the same
  action: negative trust anchors (RFC 7646) for zones with broken DNSSEC; `go.id` covers
  every `*.go.id`.
CD is set before the packet cache lookup and is part of the cache key, so validated and
unvalidated answers never mix. The profile editor lists the top SERVFAIL names of the last
7 days (§19) with one-click add and a DNSViz link: not every SERVFAIL is DNSSEC.

### 6.11 EDNS Client Subnet

Per upstream `ecs` renders `useClientSubnet = true`: dnsdist adds the client address,
truncated by `setECSSourcePrefixV4/V6` (`ecs_prefix_v4/v6`, 0 = 24 / 56), unless the query
already carries ECS. Only upstreams that act on it benefit (Google, a recursor with ECS
enabled towards authoritative servers; Cloudflare ignores ECS), so it is off by default.
With any ECS upstream the packet cache gets `parseECS = true`: answers are cached per
subnet, and scope-0 answers (not subnet specific) once for everyone (zero-scope), which
keeps the hit rate up. `setECSOverride(true)` replaces any ECS a client sent (no spoofed or
internal subnets passed on), and clients from private / CGNAT / loopback / link-local / ULA
space get an empty `/0` (`SetECSPrefixLengthAction(0, 0)`), so their addresses never leave
the node. Specs without these fields decode to ECS off.
A local resolver from `install.sh --with-unbound|--with-recursor --with-ecs` passes it on to
authoritative servers (§13): turn `ecs` on for its upstream `127.0.0.1:5335`.

### 6.12 IP-alias (pin CDN answers to a chosen edge IP)

smartdns' `ip-rules` ip-set aliasing for dnsdist: an A/AAAA answer whose address falls
inside a rule's `match_pools` (the CDN's published space) is rewritten to the rule's
`targets`, so clients always reach the chosen anycast edge (a PoP that peers better, a
scrubbing centre) regardless of the address the upstream returned. It is the mirror image
of CGK (§6.6): CGK measures to pick an edge, IP-alias forces one.

| smartdns | DnsJos |
|---|---|
| `ip-rules ip-set <file>` (CIDRs to match) | `match_pools` (CIDR list) |
| `ip-rules ip-alias <ip>` (rewrite targets) | `targets` (used round-robin) |
| `ip-rules exclude-domain-set <file>` | `exclude` (name + subdomains) |

* One rule = one `addResponseAction(RCodeRule(NOERROR) and QTypeRule(A|AAAA))` hook in
  `dnsjos/ip-alias.lua`, with a NetmaskGroup per rule for pool matching and a
  SuffixMatchNode for `exclude`. The address family is decided by `targets[0]`: an IPv4
  target covers A answers, IPv6 covers AAAA; targets must all be one family and the pools
  must be that same family (both enforced by validation — a mixed rule matches nothing).
  Validation also rejects the forms dnsdist would silently ignore: IPv4-mapped pools and
  targets (`::ffff:a.b.c.d`), zoned addresses and dotted-tail IPv6 *targets*
  (`64:ff9b::1.2.3.4` — write the hex form). Dotted-tail *pools* are accepted: dnsdist
  matches them against the hex wire form. Matching addresses are overwritten in place, so
  TTLs, other record types and the rest of the answer stay intact; a name with no matching
  address passes unchanged, as do truncated and multi-question responses.
* Round-robin: with several targets the hook cycles through them across responses
  (smartdns' multiple alias targets), one cursor per rule. Rewritten responses are tagged
  and skipped by the packet cache (`SetSkipCacheResponseAction`), so the rotation is not
  frozen by the first cached answer.
* `exclude` names and their subdomains are never rewritten (e.g. tunnel endpoints that
  must keep their real IP). The check is per matching record: it looks at the owner name of
  each in-pool answer record, so an excluded name reached through a CNAME chain
  (`www` → `tunnel.cftunnel.com`) keeps its real addresses too.
* Metrics: `ip-alias-rewrites`. Off by default; enable it per profile or per node (§6.3).

### 6.13 Answer modes, multi-upstream aggregation, CNAME mapping

The remaining smartdist features, on DnsJos' agent architecture (the node measures; dnsdist
only rewrites):

* Answer mode (`speed_check.answer_mode`, default `fastest-ip`). `fastest-ip` is smartdns'
  `_dns_rrs_add_all_best_ip` (§6.9). `fastest-response` is smartdist's
  `SPEEDCHECK_MODE fastest-response`: every address record of the answer is overwritten
  with the Top `max_response` (0 = 2) measured addresses round-robin — owners, CNAMEs,
  TTLs, authority and OPT stay; the answer is rebuilt in place by `fastest-ip.lua`. An
  answer whose measured set has fewer addresses than the top N passes unchanged (unmeasured
  addresses mean "unknown", not "slow": overwriting with 1 of 4 unknowns would be worse).
* Multi-upstream aggregation (smartdist's parallel upstreams): the agent resolves every
  due name against all of the spec's upstreams in parallel and merges the answers, first
  seen first. Many domains hand out different addresses per recursor, so one resolver
  alone never sees them all. The merged set is what gets measured and written to
  `fastest-ip.txt` (§6.9); dual-stack (§6.8) resolves through the same set.
* CNAME mapping (`cname.rules`, smartdns' `cname /domain/target`): every query for a
  mapped name (with subdomains) is resolved under its target. dnsdist does this natively:
  rendered `cname.lua` sets `dq.qname = newDNSName(target)` in a `LuaAction` on a
  SuffixMatchNode rule; dnsdist restores the original question in the response, and the
  answer records (owners are the question, by pointer) come back under the name the client
  asked. Validation forbids non-hostnames; enabled rules render one rule each
  (`dnsjos-cname-<i>`).
* The panel now sees what the agent measured: every fastest-IP run posts
  `POST /agent/v1/speedcheck` (`SpeedCheckReport`: busiest names with hits, fastest
  address, its time, address count, checked_at; capped at 512 names). The panel keeps the
  latest per node (`nodes.speedcheck`, `speedcheck_checked`, `speedcheck_at`, migration
  `0014`) and serves it at `GET /api/v1/nodes/{id}/speedcheck`, shown on the node's Speed
  check tab (the qname view the profile editor never had).

### 6.14 TProxy (transparent DNS redirect)

For a node that is also a gateway or core router: intercept DNS queries passing through
it and answer them with dnsdist, without changing client settings. `listen.tproxy`
(`api.TProxy`) has two modes, selected by `mode`.

Common fields:

* `enabled` — installs the rules. When disabled the units, scripts, nft table and policy
  routing are removed.
* `port` — interception port (0 = 5300). Validated against every other dnsdist listener,
  the dnsdist console, the dnstap listener, the analytics stream and the panel webserver.
* `sources` limits interception to client CIDRs (empty = every client; on a router use
  `0.0.0.0/0` plus `::/0` to cover both families). The list is appended to the emitted
  `setACL`: an intercepted client the ACL refuses would get no answer at all.
* `exclude_dst` are destination CIDRs never intercepted. Upstreams are not excluded: both
  chains only run in `prerouting`, so dnsdist's own upstream queries (locally generated,
  `output`/`postrouting`) never reach them. Excluding upstream addresses would let clients
  bypass interception by querying them directly.
* `interfaces` limits interception to traffic arriving on those interfaces (empty = all).
* `disable_rp_filter` (TProxy mode) sets `/proc/sys/net/ipv4/conf/*/rp_filter` (or only
  `all` plus the configured interfaces: the kernel uses the max of the two) to `0` and
  records each file's previous value the first time it is changed in
  `/var/lib/dnsjos/dnsjos-tproxy-rpfilter.state`, so removing the rules restores them,
  including interfaces added to the list later.
  FBF/VRF traffic commonly fails the reverse-path check. It is opt-in because it weakens
  uRPF on the node.

Both modes run in `prerouting`, i.e. for forwarded traffic only. Locally generated queries
(the node itself) are not intercepted; use the node's normal resolver for those. If the
node has an INPUT firewall that only allows port 53, also allow the interception port and,
in TProxy mode, the loopback dnsdist port `port+1`.

#### `mode = "redirect"` (default)

* The agent installs `table inet dnsjos_tproxy` with a `nat` `prerouting` chain that
  redirects UDP and TCP port 53 to `port`. dnsdist gets `addLocal("0.0.0.0:<port>")` and
  `addLocal("[::]:<port>")`.
* **REDIRECT, not IP_TRANSPARENT.** dnsdist has no `IP_TRANSPARENT`/TPROXY socket option
  and cannot accept packets addressed to a non-local destination, so the kernel performs
  the destination translation. The client source address is preserved (so ACL, abuse
  limits, blocklists and analytics behave exactly as for direct clients) and dnsdist
  answers from its own local address. No sidecar process sits in the query path, so a lost
  agent cannot blackhole DNS.
* Sufficient when clients reach the node directly (the node is their gateway) or when the
  upstream router only forwards queries to this node.
* Not sufficient when an upstream core router uses **FBF / policy routing** for the
  reply: the translated destination no longer matches the address the client used, so
  the core router's policy rule and reverse-path check drop or misroute the answer.

#### `mode = "tproxy"` (real IP_TRANSPARENT)

Used when the answer must appear to come from the address the client queried (core router
with FBF/VRF policy routing, or a node that is not in the return path). Components:

* The agent relay (`dnsjos-agent tproxy-relay --port <port> --dnsdist 127.0.0.1:<port+1>`,
  unit `dnsjos-tproxy-relay.service`) opens `IP_TRANSPARENT` UDP4/6 and TCP4/6 sockets on
  `<port>`, enables `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`, and so receives each
  packet together with the address the client originally used.
* nftables `table inet dnsjos_tproxy` uses a `filter prerouting priority mangle` chain:
  `iifname "lo" return`, `fib daddr type local return` (queries to the node's own
  addresses stay with the normal port-53 listener), the source/exclude/interface checks,
  then `tproxy ip to :<port> meta mark set 0x5315 accept` (and the IPv6 equivalent).
* The mark drives policy routing installed by the apply script: `ip rule add fwmark
  0x5315/0xffffffff lookup 5315 priority 100` and `ip route add local 0.0.0.0/0 dev lo
  table 5315` (plus the `ip -6` equivalents wherever IPv6 works on `lo`; there a failure
  fails the apply). Priority 100 keeps it ahead of a typical FBF profile while staying
  clear of the `local` table; table 5315 is private to DnsJos and flushed on removal and
  by a redirect-mode apply, so switching modes leaves nothing behind.
* The relay forwards each query to the loopback dnsdist listener with a **PROXY protocol
  v2** header carrying the client and original destination address. The DNS transaction ID
  is rewritten to a relay-unique value and restored on the answer, so concurrent clients
  reusing IDs cannot be confused. UDP pending state expires after 30s.
* dnsdist gets `setProxyProtocolACL({"127.0.0.1/32","::1/128"})`,
  `setProxyProtocolApplyACLToProxiedClients(true)` and
  `addLocal("127.0.0.1:<port+1>", {enableProxyProtocol = true, reusePort = true})`. It
  therefore applies the real client address to the ACL, blocklists, abuse limits, ECS and
  analytics. The loopback listener is not reachable from outside.
* Answers leave the relay from the original destination address and port (transparent
  client socket bound to that address), which is what the core router's FBF rule and
  client expect.
* The relay must be running: if it dies, intercepted queries are dropped until systemd
  restarts it (`Restart=always`). The nft unit `Requires=`/`After=` the relay unit.
* The agent reapplies this section on every poll while TProxy is enabled, even when the
  config version did not change. `Apply` is idempotent, so a relay unit that died (or a
  node whose units never started after a boot problem) is brought back without waiting
  for a profile change. An agent upgrade also restarts the relay immediately, because the
  unit runs the same `dnsjos-agent` binary that the upgrade replaces.
* Every heartbeat carries `tproxy` (`api.TProxyStatus`): mode, port, whether the nft
  table is loaded, whether the relay unit is active, whether the fwmark rule and table
  5315 route exist (IPv4, and IPv6 where it works on `lo`), the nft counter totals, and a combined error. The node page shows
  these as nft/relay/policy badges plus a hit counter, so an operator can see both unit
  health and whether real traffic is reaching the interception path without shell access.
  A direct query to the interception port does not traverse the port-53 TPROXY rule and
  therefore does not increase the counter; only traffic that arrives through the router
  does.

Files owned by the agent in both modes: `/var/lib/dnsjos/dnsjos-tproxy.nft`,
`/usr/local/lib/dnsjos/tproxy-apply.sh`, `/usr/local/lib/dnsjos/tproxy-cleanup.sh`,
`/etc/systemd/system/dnsjos-tproxy.service` and, in TProxy mode,
`/etc/systemd/system/dnsjos-tproxy-relay.service`. `install.sh` installs `nftables` and
`iproute2`; the kernel needs `CONFIG_NFT_TPROXY` (present in Debian/Ubuntu stock kernels).

## 7. Blocklist builder (`internal/panel/blocklist`)

### 7.1 Sources

Defaults seeded by migration: TrustPositif domains
`https://trustpositif.komdigi.go.id/assets/db/domains_isp`, TrustPositif IPs
`https://trustpositif.komdigi.go.id/assets/db/ipaddress_isp`. Admins can add URL lists,
manual lists (textarea) and a whitelist.

**Profiles.** Every source belongs to a scope: `profile_id IS NULL` is **global** and is
shared by every profile, a non-null `profile_id` scopes the source to that one config
profile. A profile therefore blocks the union of the global and its own sources; a source
can be moved between scopes with `PATCH /blocklist/sources/{id}`. The blocklist page
exposes a profile selector so an operator creates and manages per-profile blocklists.
Deleting a config profile **cascades**: its sources and its build history go with it, and
its nodes fall back to the global build until a global build exists (the UI warns before
the delete).

Fetch with a browser User-Agent, `If-None-Match` / `If-Modified-Since`, 120 s timeout,
streaming (never hold the 220 MB body in memory as a string).

**Parallel download.** When the conditional request says a download is needed (or on a
forced build) and the 200 carries `Accept-Ranges: bytes`, `Content-Length` ≥ 8 MiB and a
strong `ETag`, the body is fetched as `blocklist_download_segments` (setting, 1..16, default
8; 1 = always one stream) parallel byte ranges written with `WriteAt` into a preallocated
temp file. Every range request carries `If-Range: <that ETag>`; a range answer that is not
a `206` for exactly the requested range with the same ETag aborts the ranges, and so does a
segment that still fails after 3 retries (each resuming from the segment's progress): the
source is then fetched again as one clean single-stream GET. The total must equal
`Content-Length`; the file is fsynced and renamed into place. Small files, servers without
ranges and `segments = 1` keep the single stream. The source's `last_status` reads
`ok: 217.3 MB in 2.9 s (74.9 MB/s, 8 streams)` (`1 stream` for a single stream) and the
same fields (`bytes`, `seconds`, `mb_per_s`, `streams`) are logged.

### 7.2 Build

* Schedule: every 3 h (setting), plus "Build now" button. Each scope (global, and every
  profile that owns an enabled source or still has an `ok` build) builds on its own clock
  and into its own CDB. Keeping a profile with an `ok` build in the scope list is what lets
  a profile whose last source was deleted converge to the global set instead of pinning a
  stale artifact.
* A scope builds from its own sources **plus** the global ones; sources scoped to another
  profile are never included. The fingerprint is kept per scope, so an unchanged scope is
  skipped even when another scope rebuilt.
* If every URL source returns 304 and manual/whitelist unchanged → build `skipped`.
* A 304 on one source must **not** drop that source: keep the last successful raw
  download of every URL source on disk (`$DATA_DIR/blocklist/sources/<id>.txt`) and always
  build from all enabled sources.
* Normalize domains: lowercase, strip comments/whitespace/scheme/path/port, trailing dot,
  IDN → punycode, validate charset `[a-z0-9._-]`, labels ≤ 63, name ≤ 253.
* Whitelist entries are removed (exact name match; whitelist `example.com` also removes
  `*.example.com` entries). Active allowlist entries (§7.5) are removed the same way (IP
  entries by prefix) and counted in `whitelisted`; the allowlist version is part of the
  input fingerprint, so an allowlist change makes the next scheduled build rebuild.
* Sanity floor: refuse to publish if domains < 100 000 **when the TrustPositif domains
  source is enabled** (status `failed`, keep previous build).
* Write CDB to `<tmp>` in the same dir, fsync, rename to `<sha256>.cdb`. Keep the last 3.
* Memory: stream keys straight into the CDB writer; duplicates are allowed (dnsdist uses the
  first match), so no in-memory dedupe set. Report duplicates count only if cheap.

### 7.3 CDB key format (`internal/shared/cdb`)

Must match what dnsdist's `KeyValueLookupKeySuffix(0, true)` / `KeyValueLookupKeyQName(true)`
look up: **DNS wire format, lowercase**, e.g. `example.com` → `\x07example\x03com\x00`.
Value: empty. IPv4 entries: labels of the dotted quad in wire form, e.g. `1.2.3.4` →
`\x011\x012\x013\x014\x00` (this is the format used in production). IPv4 CIDR entries are
expanded only if ≤ /24 (≤ 256 keys), larger ones are skipped and counted.

### 7.4 Serving

`GET /agent/v1/blocklist` → 200 with the CDB the node's profile should run: the profile's
own newest `ok` build, or the global build when the profile has none of its own (`ETag:
"<sha256>"`, `X-Dnsjos-Sha256`, `Content-Length`), 304 on matching `If-None-Match`. Served
with `http.ServeContent` (supports Range, so agents can resume). A `?profile_id=` query
parameter overrides the node's own scope (empty = global; only its presence tells that apart from no override). On every blocklist endpoint a `profile_id` that is not a uuid is a 400.

---

### 7.5 Allowlist (emergency unblock)

The regulator's list sometimes contains shared infrastructure (a CDN hostname or address)
whose blocking takes down unrelated sites. The allowlist overrides the blocklist within
seconds, fleet-wide, without a build or a dnsdist restart:

* Admins add `domain` entries (the name **and every name below it**) or `ip` entries (an
  address or CIDR; IPv4 ≥ /8, IPv6 ≥ /16) with a reason and an optional expiry. TLDs and
  IPs given as domains are rejected (422 `invalid_entry`).
* The active set has a version (`api.Allowlist.version`: 16 hex chars of sha256 over the
  sorted entries; never empty). The panel announces it in `AgentConfig.allowlist_version`
  and in every `HeartbeatAck.allowlist_version`; an agent seeing a new version fetches
  `GET /agent/v1/allowlist`, writes the two files of §6.4 atomically (0644) and calls
  `dnsjosAllowReload()`. With the default 10 s heartbeat the change is live on every node
  within ~15 s. An empty/missing `allowlist_version` means a panel without allowlist
  support: the agent does nothing. The config ETag does not include the allowlist.
* Builds leave allowlisted entries out of the CDB (§7.2), so a permanent entry also holds
  on a node that restarts before its first allowlist sync. Deleting (or expiring) an entry
  re-blocks immediately on the nodes only for names still in the node's current CDB; names
  dropped from the CDB by an earlier build come back with the next build (run **Build now**
  to re-block at once).
* The blocklist lookup reports `allowed` and the matching entry, so the UI can show
  "blocked by the list but allowed".

### 7.7 RPZ slave (in-panel AXFR/IXFR pull)

The regulator's RPZ master publishes the blocklist as a DNS zone. Instead of running a
separate relay host, the panel itself is an RPZ secondary: it pulls the zone from the
master over AXFR/IXFR and writes the transferred domains into a normal blocklist source,
so the rest of the pipeline (§7.2 build → per-profile CDB → §7.4 serving) is unchanged.
Only the panel needs the master's allow-IP and TSIG key; nodes keep downloading the CDB
from the panel and never talk to the master.

* A **rpz upstream** (`rpz_upstreams`) is one zone pulled from one or more masters: `name`,
  `upstream` (`host[:port]`, default port 53; up to 8 masters of the same zone separated by
  commas, in preference order), `zone` (FQDN), optional `tsig_key`/`tsig_secret` (base64, HMAC-SHA256),
  and an `interval_s` (60–86400, default 900). An upstream always owns exactly one
  blocklist source of `kind = rpz_domains`: creating an upstream creates the paired source
  in the same transaction, and its `profile_id` scopes which build sees it. Deleting the
  upstream deletes the source.
* CRUD is `GET/POST /api/v1/rpz/upstreams`, `PATCH/DELETE /api/v1/rpz/upstreams/{id}`, and
  `POST /api/v1/rpz/upstreams/{id}/sync` forces one transfer now. The TSIG secret is
  write-only: `api.RPZUpstream` exposes only `has_tsig`. `tsig_key`/
  `tsig_secret` are set as a pair; sending `tsig_key: ""` clears TSIG.
* The **`rpz-sync` job** (every minute) visits each upstream whose source is still enabled
  and whose interval has elapsed. It queries every master's zone SOA. It transfers from the
  first master (list order) whose serial is newer than the local one (RFC 1982), falling
  over to the next newer master when a transfer fails; if none is newer and one is level,
  the zone is current and nothing is transferred; if every master that answers is behind,
  the zone was reset and the sync follows it. The transfer is a full **AXFR** (no local
  serial or file yet) or an **IXFR** from the stored serial, and atomically replaces
  the source's file `<data_dir>/blocklist/sources/<source_id>.txt`, the same place a URL
  source is downloaded to (`serial`, `total_domains`, `last_sync_at` updated; a failure is
  recorded in `last_error` without stopping the other upstreams, and stamps `last_sync_at`
  so a dead master is retried on its interval, not every minute). A missing file
  re-transfers even at an unchanged serial. A transfer is capped at 30 M domains. Memory does
  not grow with the zone: an AXFR streams names straight into the new file, and an IXFR keeps
  only the names its delta touches and streams the old file through. Only a
  changed `upstream`, `zone` or `tsig_key` resets the serial (full transfer next sync).
* Blocked domains are the owners of every **CNAME/A/AAAA** record inside the zone, minus the
  apex, normalized by the same rules as §7.2 (so `sub.blocked.example` in the zone becomes
  the domain `sub.blocked.example`). `rpz-passthru.` CNAMEs and `rpz-ip`/`rpz-nsdname`/
  `rpz-nsip`/`rpz-client-ip` triggers are skipped. Once written to the source's file, a
  build reads it like a downloaded URL source (size+mtime fingerprint).
* A manual `POST …/sync` returns the refreshed `api.RPZUpstream`, or 502 `upstream_error`
  with the transfer failure (also stored in `last_error`).

## 8. Agent protocol (`/agent/v1`, bearer = node token)

All agent requests carry `Authorization: Bearer <node_token>` and
`X-Dnsjos-Agent: <version>`. Node token = 32 random bytes, base64url; panel stores sha256.

| Method & path | Body → Response |
|---|---|
| `POST /agent/v1/enroll` (no bearer; enrollment token in body) | `api.EnrollRequest{token, hostname, os, arch, agent_version, dnsdist_version, public_ip, adopt, adopt_overrides}` → `api.EnrollResponse{node_id, name, node_token, poll_interval_s}`; 401 `invalid_token`; 422 `invalid_config` when `adopt_overrides` does not merge into a valid spec (the token is not consumed) |
| `GET /agent/v1/config` (`If-None-Match: "<version>"`) | 304 or `api.AgentConfig{version, spec (effective, merged), profile, blocklist{sha256,size,url}, poll_interval_s, heartbeat_interval_s, allowlist_version}`; 404 `no_config` (profile has nothing published); 409 `invalid_config` (overrides no longer valid); 409 `no_blocklist` (adopted node, see §17) |
| `GET /agent/v1/blocklist` | CDB stream (see §7.4) |
| `GET /agent/v1/allowlist` (`If-None-Match: "<version>"`) | 304 or `api.Allowlist{version, domains[], ips[]}` with `ETag: "<version>"` (§7.5; only unexpired entries) |
| `POST /agent/v1/heartbeat` | `api.Heartbeat` → `api.HeartbeatAck{config_version, blocklist_sha256, commands[], allowlist_version}` |
| `POST /agent/v1/blocked` | `api.BlockedBatch{items:[{day, qname, qtype, count}]}` → 204 (Idempotency-Key, below) |
| `POST /agent/v1/analytics` | `api.AnalyticsBatch` (§19; body ≤ `api.AnalyticsMaxBody` = 10 MiB, checked by `AnalyticsBatch.Validate` → 422 `invalid_batch`) → 204 (Idempotency-Key, below) |
| `POST /agent/v1/cgk` | `api.CGKReport{measured_at, aliases[], rewrite_ranges[], pools:[{net, colos[]}], ok bool, message}` → 204 |

**Idempotency.** Agents send `Idempotency-Key: <batch key>` (`api.IdempotencyHeader`, ≤ 255
bytes, else 400) on `/blocked` and `/analytics`; the key is the same on every retry and
spool replay of a batch. The panel inserts `(node_id, key)` into `ingested_batches` in the
same transaction as the batch's upserts (`ON CONFLICT DO NOTHING`); when the key already
exists the batch is skipped and still answered 204. Without the header the batch is stored
as before.

`api.Heartbeat`:
```jsonc
{
  "time": "RFC3339",
  "agent_version": "…", "dnsdist_version": "…", "os": "…", "public_ipv6": "", "uptime_s": 0,
  "dnsdist_running": true,
  "applied_config_version": 12, "apply_error": "",
  "blocklist_sha256": "…", "blocklist_error": "",
  "system": {"load1": 0.1, "mem_total_mb": 7940, "mem_avail_mb": 6000, "disk_free_mb": 1000},
  "counters": {"queries": 0, "responses": 0, "cache_hits": 0, "cache_misses": 0,
               "blocked": 0, "dyn_blocked": 0, "rule_drops": 0, "servfail": 0,
               "nxdomain": 0, "noerror": 0, "cgk_rewrites": 0},   // monotonically increasing, raw dnsdist values
  "latency_avg_ms": 0.0,
  "backends": [{"address": "", "name": "", "pool": "", "state": "up", "weight": 1, "order": 1,
                "qps": 0, "latency_ms": 0, "queries": 0, "drops": 0}],
  "dynblocks": [{"client": "1.2.3.4/32", "reason": "", "stage": "blocked", "seconds_left": 0, "blocks": 0}],
  "cgk": {"aliases": 8, "rewrite_ranges": 9, "last_refresh": "RFC3339", "last_error": ""},
  // upgrade inventory (§18): cached result of the last refresh, repeated every heartbeat
  "dnsdist_candidate": "", "dnsdist_available": [], "dnsdist_repo_series": "20",
  "inventory_at": null,                      // RFC3339, null until the first refresh
  "last_upgrade": null,                      // {kind: "dnsdist"|"agent", from, to, ok, error, at}
  "upgrade_in_progress": false
}
```

Panel ingest: store latest heartbeat in memory (map node_id→latest, for the live UI) and
in `nodes` columns; convert counter deltas (handle dnsdist restarts: a counter going down
means reset → delta = new value) into `metrics_minutely` upserts (add to the minute bucket);
upsert `backend_status`; open/refresh/close `offender_events`. A node is `offline` after
3 × heartbeat interval without heartbeat (job every 15 s), `degraded` when dnsdist is not
running, apply/blocklist error, or any backend down.

`commands[]` (optional): `api.Command{id, type, version?, series?}` — types (`api.CommandTypes`)
`cgk_refresh`, `restart_dnsdist`, `reapply`, and for §18 `check_updates`,
`upgrade_dnsdist` (+ `version`), `set_dnsdist_series` (+ `series`), `upgrade_agent` —
queued by the UI (params stored in `node_commands.params`), delivered once, acked by next
heartbeat (`acked_commands` field in Heartbeat). Upgrade commands are acked when started;
their outcome arrives later as `last_upgrade`. Panel ingest stores the inventory fields and
`last_upgrade` in the `nodes` columns of the same name.

---

## 9. Agent behaviour (`cmd/dnsjos-agent`)

* Config file `/etc/dnsjos/agent.json` (`{panel_url, node_id, node_token}`, mode 0600).
  `dnsjos-agent enroll --panel URL --token T` performs enrollment and writes it.
* Main loop (single process, goroutines):
  1. **Config**: poll `GET /config` every `poll_interval_s` (default 15 s) with ETag. On
     new version: `dnsconf.Render` → write to a staging dir → `dnsdist --check-config -C
     <staging>/dnsdist.conf` (staging dir contains the modules; paths inside the rendered
     conf are absolute to `/etc/dnsdist`, so check with a temporary copy placed under
     `/etc/dnsdist/.dnsjos-staging/` and `dofile` paths pointing there — simplest: render
     with a `base_dir` parameter) → back up current files to
     `/var/lib/dnsjos/backup/<timestamp>/` (keep 5) → swap → `systemctl restart dnsdist`
     (listeners/servers change) → wait until the console answers (`showVersion()`) within
     20 s → on failure restore backup + restart + report `apply_error`.
  2. **Blocklist**: every 60 s compare panel sha256 with local; download to
     `current.cdb.tmp`, verify sha256, rename atomically. No dnsdist restart needed
     (CDBKVStore refresh delay 60 s).
  2a. **Allowlist** (§7.5): when `allowlist_version` (config or heartbeat ack) differs from
     the applied one, `GET /allowlist` with ETag, write `<BaseDir>/dnsjos/allowlist-domains.txt`
     and `allowlist-ips.txt` (one entry per line, temp file + rename, 0644) and call
     `dnsjosAllowReload()` over the console; retry on failure. No restart.
  3. **Heartbeat** every 10 s: read `/jsonstat?command=stats` and
     `/api/v1/servers/localhost` from the local webserver (API key), dynblocks via
     `/jsonstat?command=dynblocklist`, system stats from `/proc`.
  4. **dnstap**: framestream TCP listener on `127.0.0.1:6000`; decode CLIENT_QUERY
     messages; aggregate `(day, qname, qtype) → count` in memory; flush every 60 s
     to `POST /blocked` (retry with backoff; keep unsent batches on disk
     `/var/lib/dnsjos/blocked-spool/` so a panel outage loses nothing).
  5. **CGK**: every `refresh_interval_h` (and on command): port of `cgk-refresh`
     (pools sampled with HTTPS to `www.cloudflare.com/cdn-cgi/trace` via the candidate IP,
     test sites compared by status code, fastest `aliases_wanted`), write the two txt files,
     call `cgkReload()` via console, POST report. Never rewrite dedicated/enterprise space:
     only `rewrite_pools` from the spec may appear in the output.
* Runs as root (needs to write /etc/dnsdist and restart dnsdist). Logs to journald (slog JSON).
* **Test mode** (used by CI and local end-to-end tests, works on macOS):
  `--root DIR` prefixes every filesystem path (`/etc/dnsdist` → `DIR/etc/dnsdist`, …),
  `--no-systemd` skips `systemctl` and skips `dnsdist --check-config` when the `dnsdist`
  binary is absent (logs a warning, treats the config as valid), and
  `--dnsdist-web URL` points the collector at a fake/local dnsdist webserver. When
  dnsdist is unreachable the heartbeat reports `dnsdist_running=false` with zero counters.
* Resource target: < 25 MB RSS idle; dnstap aggregation bounded (cap 200 000 distinct
  keys per flush window; overflow counted as `_other_`).

---

## 10. Panel HTTP API (`/api/v1`, session cookie `dnsjos_session`)

Auth: `POST /api/v1/auth/login` `api.LoginRequest{email,password}` → sets cookie (HttpOnly,
Secure when TLS, SameSite=Lax, 12 h sliding) and returns `api.Session{user, expires_at}`.
`POST /auth/logout` → 204. `GET /auth/me` → `api.Session`. `PATCH /auth/password`
`api.PasswordChange{current,new}` → 204 (any signed-in role; signs out the user's other sessions).
Passwords (change, user create, admin reset via `UserPatch.password`) must be 8..72 bytes,
else 422 `weak_password`.
Mutating requests must send header `X-Requested-With: dnsjos` (CSRF guard) — the SPA's
fetch wrapper always adds it. Login rate limit: 10/min per IP.
Roles: `viewer` = GET only; `admin` = everything.
Read-only API tokens: every `Viewer` route (GET-only by construction) also accepts
`Authorization: Bearer djt_…` (`djt_` + base64url of 32 random bytes). The token is valid
when sha256(token) is in `api_tokens`, not revoked, not expired and its creator is an
existing, enabled user (disabling or deleting the admin disables their tokens); the request runs as a
synthetic viewer principal with no user id (`GET /auth/me` returns it with an empty `id`).
Session, admin and agent routes and every non-GET method never accept an API token (no
cookie → 401). Invalid, expired or revoked token → 401 `unauthorized`. `last_used_at` is
written at most once per minute per token; tokens are never logged.

Response envelope: success → the resource JSON directly (no wrapper). Errors →
`api.ErrorBody` `{"error": {"code": "not_found", "message": "…"}}` with proper status.
Lists → `api.List[T]` `{"items": [...], "total": n}` (`items` is `[]`, never `null`).
Every body/response type below lives in `internal/shared/api` and is mirrored 1:1 in
`web/src/lib/api/types.ts`. Timeseries query params: `from`/`to` RFC 3339 (default: last 6 h),
`step` a Go duration ≥ `1m` (default chosen by the server, ≤ ~500 points).

| Route | Body → Response (`api.*`) |
|---|---|
| `GET /api/v1/overview` | `Overview` — nodes by status, total qps, cache hit ratio, blocked last 24 h, current build, active offenders |
| `GET /api/v1/overview/metrics?from&to&step` | `MetricSeries` — fleet timeseries: every `metrics_minutely` column summed over all nodes per step (`latency_avg_ms` = query-weighted mean) plus derived `qps` and `cache_hit_ratio` per point; empty buckets present with zeros |
| `GET /api/v1/nodes` · `GET /nodes/{id}` · `PATCH /nodes/{id}` · `DELETE /nodes/{id}` | `List[Node]` (incl. §18 inventory fields and `agent_outdated`) · `Node` · `NodePatch{name,labels,profile_id,overrides}` → `Node` · 204. `profile_id: ""` = follow `default`; `overrides: null` or `{}` clears them; other overrides are merged over the profile and validated → 422 `invalid_config` with the validation message |
| `GET /api/v1/nodes/{id}/live` | `NodeLive` — latest heartbeat (in-memory) |
| `GET /api/v1/nodes/{id}/metrics?from&to&step` | `MetricSeries` for one node (404 for an unknown node) |
| `POST /api/v1/nodes/{id}/commands` | admin: `CommandRequest{type,version,series}` → 202 `Command`; type ∈ `api.CommandTypes`; params validated by `CommandRequest.Validate(node.dnsdist_available, dnsconf.SupportedSeries)`: `version` required for (and only for) `upgrade_dnsdist` and must be one of the node's `dnsdist_available`, `series` required for (and only for) `set_dnsdist_series` and must be in `dnsconf.SupportedSeries` → 422 `invalid_command`; `upgrade_agent` → 422 unless the node's agent is outdated (or `?force=true`) and an agent is embedded; 409 `upgrade_running` for `upgrade_*`/`set_dnsdist_series` while an upgrade run is active or the node reports `upgrade_in_progress` |
| `GET /api/v1/nodes/{id}/versions` | `NodeVersions{installed,candidate,available,series,inventory_at,last_upgrade,upgrade_in_progress,agent_version,panel_agent_version,agent_outdated}` (404 unknown node) |
| `GET /api/v1/upgrades` · `GET /upgrades/{id}` | `List[UpgradeRun]` (newest first, each with ordered `steps`) · `UpgradeRun` (404) |
| `POST /api/v1/upgrades` | admin: `UpgradeRunCreate{kind,target_version,node_ids}` → 201 `UpgradeRun`; 422 `invalid_upgrade` (`UpgradeRunCreate.Validate`, unknown node, dnsdist `target_version` not in a node's `dnsdist_available`, agent `target_version` ≠ embedded agent version); 409 `upgrade_running` (a run is `running`/`paused`); 409 `nodes_not_ready` (any live node `offline`/`degraded`/`pending`, message lists them) |
| `POST /api/v1/upgrades/{id}/pause` · `/resume` · `/abort` | admin: → `UpgradeRun`; 409 `invalid_state` unless running→paused, paused→running (resume re-checks node health → 409 `nodes_not_ready`), running/paused→aborted |
| `GET /api/v1/meta` | `Meta{panel_version, agent_version, supported_series}` — `agent_version` = embedded agent binaries |
| `GET /api/v1/nodes/{id}/cgk` | `CGKReport` from the node's latest `POST /agent/v1/cgk`, or `null` |
| `GET /api/v1/nodes/{id}/config/rendered` | `RenderedConfig` — effective spec + rendered files (secrets masked) |
| `GET /api/v1/enrollment-tokens` · `POST` · `DELETE /{id}` | `List[EnrollmentToken]` · `EnrollmentTokenCreate{node_name,labels,profile_id,ttl_hours}` → 201 `EnrollmentTokenCreated{id,token,install_command,expires_at}` · 204 |
| `GET/POST /api/v1/profiles` · `GET/PATCH/DELETE /profiles/{id}` | `List[Profile]` · `ProfileRequest{name,description,copy_from}` → 201 `Profile` · `Profile` · 204 (409 while nodes use it; nodes without a profile count as users of `default`). Create also publishes version 1: `DefaultConfigSpec()`, or the newest published spec of profile `copy_from` (400 when it has none) |
| `GET /api/v1/profiles/{id}/versions` · `GET .../versions/{v}` | `List[ConfigVersion]` (newest first) · `ConfigVersion` |
| `POST /api/v1/profiles/{id}/versions` | `VersionCreate{spec,comment}` (validated, draft) → 201 `ConfigVersion` |
| `POST /api/v1/profiles/{id}/versions/{v}/publish` | → `ConfigVersion`; `?staged=true` = one node at a time (§6.5): 422 `invalid_rollout`, 409 `upgrade_running`/`nodes_not_ready`, `Location` of the run. A plain publish clears the profile's pins; 409 `upgrade_running` while a config run of that profile is active |
| `GET /api/v1/profiles/{id}/versions/{a}/diff/{b}` | `ConfigVersionDiff{a,b,changes}` — both versions plus `SpecChange{path,op,old,new}` entries turning a into b |
| `POST /api/v1/profiles/{id}/preview` | `PreviewRequest{spec}` (validated, not saved) → `RenderedConfig` |
| `GET/POST /api/v1/blocklist/sources` · `GET /api/v1/blocklist/sources/{id}` · `PATCH/DELETE /blocklist/sources/{id}` | The source list intentionally returns `content: ""` (manual content can be large); the detail GET returns the full `BlocklistSource` for the edit form. `BlocklistSourceCreate{...,profile_id?}` → 201 `BlocklistSource` · `BlocklistSourcePatch{...,profile_id?}` → `BlocklistSource` · 204. `?profile_id=` (empty = global) filters by scope; `profile_id` on a source/build is `""` for the global scope plus the owning `profile_name` |
| `GET /api/v1/blocklist/builds` · `POST /blocklist/builds` · `GET /blocklist/current` | `List[BlocklistBuild]` (newest first) · build now → 202 `BlocklistBuild` · current `BlocklistBuild` or `null`. `?profile_id=` (empty = global) scopes the list, the trigger and the lookup; omitted = every scope (POST builds the global scope) |
| `GET /api/v1/blocklist/profiles` | `List[BlocklistProfile{id,name,description,source_count,own_build,effective_build,uses_global}]` — every config profile with its blocklist scope; `uses_global` when it has no build of its own and is served the global one |
| `GET /api/v1/blocklist/lookup?name=` | `BlocklistLookup{name,blocked,match,allowed,allow_entry}` (checks current CDB incl. suffix walk; `allowed`/`allow_entry` = the most specific active allowlist entry covering the name or IP, else `false`/`null`) |
| `GET /api/v1/allowlist` · `POST` · `DELETE /allowlist/{id}` | `List[AllowEntry{id,kind,value,reason,created_by_email,created_at,expires_at}]` (active entries, newest first) · admin: `AllowEntryCreate{kind,value,reason,expires_at?}` → 201 `AllowEntry` (value normalized; 422 `invalid_entry` for a bad kind/value, a TLD, a too-broad prefix, reason > 1000 bytes or an expiry not in the future; 409 `conflict` when the entry is already active — an expired row is replaced) · admin: 204 (404 unknown). Audited as `allowlist.create` / `allowlist.delete` (§7.5) |
| `GET /api/v1/reports/blocked?from&to&node_id&limit` | `BlockedReport{total,by_node,by_month,top_domains}` (`from`/`to` are dates `YYYY-MM-DD`) |
| `GET /api/v1/reports/blocked.csv?...&kind=` | `text/csv` attachment; kind ∈ `api.CSVKinds` (summary / monthly / top) |
| `GET /api/v1/analytics?from&to&node_id&kind&limit` | `AnalyticsReport{from,to,total,by_qtype,by_rcode,by_day,top}` (§19). `from`/`to` dates `YYYY-MM-DD` (default: last 7 days), `kind` ∈ `api.AnalyticsKinds` (default `queried`), `limit` 1..1000 (default 100); 400 `bad_request` otherwise |
| `GET /api/v1/analytics.csv?...` | `text/csv` attachment `analytics-<kind>-<from>_<to>.csv`, columns `rank,name,count,share,approximate` |
| `GET /api/v1/offenders?active=true&node_id` | `List[Offender]` — abusive clients (open + history) |
| `GET /api/v1/users` · `POST` · `PATCH /users/{id}` · `DELETE /users/{id}` | admin only: `List[User]` · `UserCreate` → 201 `User` · `UserPatch` → `User` · 204 |
| `GET /api/v1/audit?limit&before` | admin only: `List[AuditEntry]`, newest first, `before` = audit id cursor |
| `GET /api/v1/api-tokens` · `POST` · `DELETE /api-tokens/{id}` | admin only: `List[APIToken{id,name,prefix,created_by_email,created_at,last_used_at,expires_at,revoked}]` (newest first, incl. revoked; never the secret) · `APITokenCreate{name,expires_in_days?}` (name 1..100 bytes, days 0..3650, 0/omitted = never; 400 otherwise) → 201 `APITokenCreated` (the entry plus `token`, returned only here) · revoke → 204 (404 unknown or already revoked). Audited as `api_token.create` / `api_token.revoke` |
| `GET /api/v1/alerts` | viewer: `List[Alert{id,rule,subject,severity,summary,state,link,started_at,last_seen_at,resolved_at}]` — open alerts (critical first, newest first) then those resolved in the last 24 h; at most 200 (§21) |
| `GET/PUT /api/v1/alerts/channels` · `POST /api/v1/alerts/test` | admin: `AlertChannels{enabled,telegram_chat_id,has_telegram_token,has_webhook,webhook_host,last_sent_at,last_error}` (secrets never returned) · `AlertChannelsUpdate{enabled?,telegram_bot_token?,telegram_chat_id?,webhook_url?}` (omitted = keep, `""` = remove; 400 for a malformed token/chat ID/URL, only one of token and chat ID, or `enabled` without a channel); audited as `alerts.channels.update` without secrets · test → `[]AlertTestResult{channel,ok,error?}` (400 when no channel is set) |
| `GET /api/v1/backups` · `POST /api/v1/backups` | admin: `List[Backup{id,started_at,finished_at,status,trigger,object_key,size_bytes,sha256,error}]` (latest 30) · start a backup now → 202 `Backup` (`running`; 400 when the passphrase or R2 is not set up, 409 when one is running); audited as `backup.run` (§22) |
| `GET/PUT /api/v1/backups/settings` | admin: `BackupSettings{enabled,time,timezone,r2_account_id,r2_bucket,r2_access_key_id,has_r2_secret,passphrase,next_run_at}` (`passphrase` = `ok`/`missing`/`short`; the secret is never returned) · `BackupSettingsUpdate{enabled?,time?,timezone?,r2_account_id?,r2_bucket?,r2_access_key_id?,r2_secret_access_key?}` (omitted = keep; 400 for a bad HH:MM, timezone, account ID, bucket or key, or `enabled` without a usable passphrase and full R2 settings); audited as `backup.settings.update` without the secret |
| `GET/PUT /api/v1/settings` | `Settings` · PUT decodes over current values (partial body ok) → `Settings`; `blocklist_download_segments` 1..16 (§7.1), other ranges as in the UI; 400 otherwise. `analytics_client_tracking` true → false also deletes stored client rows (§19) |
| `GET /healthz` · `GET /readyz` (DB ping) | health |
| `GET /api/v1/branding` | public: `Branding{name, tagline, assets}` — `assets` has every `api.BrandingAssets` key (`login_logo`, `navbar_light`, `navbar_dark`, `login_bg`, `login_bg_mobile`, `cloud`, `favicon_ico`, `icon_192`, `icon_512`, `apple_touch`), each `/branding/<file>?v=<mtime>` or `null` when the file is absent (§15) |
| `GET /branding/{file}` | public: a file from `DNSJOS_BRAND_DIR`, only the names in `api.BrandingFiles` (correct `Content-Type`, `Cache-Control: public, max-age=86400`); anything else 404 |
| `GET /favicon.ico` · `GET /manifest.webmanifest` | public: the brand `favicon.ico`, else a neutral built-in icon · web manifest with the brand name and `icon-192/512.png` (else `/favicon.ico`) |
| `GET /brand-theme.css` | public: the brand `theme.css` (design-token overrides: `--brand-ink`, `--brand-accent`, `--primary`, `--sans-font`, `--display-font`, …; see `web/src/index.css`), else an empty stylesheet; `Cache-Control: no-cache`. Linked render-blocking from `index.html` |

Every mutating admin action writes `audit_log`.

---

## 11. Frontend (web/)

Pages (sidebar layout, dark/light, responsive):

1. **Login**.
2. **Overview**: *Needs attention* (open alerts and those resolved in the last 24 h, §21;
   hidden when empty), KPI cards (nodes online/total, fleet qps, cache hit, blocked 24 h,
   offenders now, blocklist build age), qps chart (all nodes stacked, 6 h), node table.
3. **Nodes** list: status badge, qps, cache hit, p50 latency, versions, config/blocklist
   in-sync badges, last seen. **Add node** dialog → creates enrollment token, shows the
   one-line install command with copy button.
4. **Node detail** tabs: *Overview* (charts: qps, cache hit, blocked, latency; backends
   table with state/weight/qps/latency), *Abuse* (current dynblocks + history),
   *CGK* (aliases, rewrite ranges, last refresh, "Refresh now"), *Config* (profile
   select, overrides JSON editor, rendered preview), *Actions* (restart dnsdist, reapply).
5. **Profiles**: list; profile editor = structured form per section (Listeners, ACL,
   Upstreams with weight sliders + share %, Cache, Blocking, Abuse, CGK, Tuning) +
   "Preview Lua" + version history with diff + Publish.
6. **Blocklist**: current build card (size, entries, sha, age), build history, sources
   CRUD, "Build now", domain lookup box.
7. **Reports**: date range + node filter; totals, per-node, monthly chart, top domains
   table; CSV export buttons (for the yearly Ministry report).
8. **Offenders**: active + recent, filter by node.
9. **Users**, **Audit log**, **Settings** (admins also get *Alerts*, §21, *Database backups*,
   §22, and *API tokens*).

UX rules: TanStack Query with 10 s refetch on live views; optimistic toasts (sonner);
skeleton loaders; all tables sortable; react-icons (Lucide set `react-icons/lu`).
The built SPA is embedded in the panel binary (`web/dist` via `//go:embed`).
Dev: Vite proxy `/api`, `/agent`, `/install.sh` → `http://127.0.0.1:8080`.

---

## 12. Built-in defaults (seed profile "default")

The repository never contains deployment data (real client prefixes, node or blockpage
addresses, hostnames). `api.DefaultConfigSpec()` is a safe generic starting point; each
deployment imports its own profile (client ACL, upstreams, blockpage) through the panel
from a file kept outside git.

* ACL: private, CGNAT, loopback, link-local and ULA space only
  (`10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12,
  192.168.0.0/16, ::1/128, fc00::/7, fe80::/10`).
* Upstreams (policy whashedLatency): 1.1.1.1:53 w30, 1.0.0.1:53 w30, 8.8.8.8:53 w20,
  8.8.4.4:53 w20; sockets 4 each.
* Blockpage: documentation addresses 192.0.2.10 / 2001:db8::10 (RFC 5737 / RFC 3849) —
  every deployment must set its own.
* Abuse: 50 qps/250 burst cap; dyn 40 qps, 15 NXDOMAIN/s, 15 SERVFAIL/s over 10 s → truncate 300 s.
* CGK rewrite pools: 104.20.0.0/16, 104.21.0.0/16, 104.24.0.0/16, 104.25.0.0/16,
  104.26.0.0/16, 104.27.0.0/16, 172.66.0.0/16, 172.67.0.0/16, 188.114.96.0/20.
  Alias pools: 104.16.0.0/16, 104.17.0.0/16, 104.18.0.0/16, 104.19.0.0/16, 172.64.0.0/16.
  Exclude: argotunnel.com, cftunnel.com, api.cloudflare.com, cloudflareaccess.com,
  cloudflareresearch.com, acme-v02.api.letsencrypt.org, engage.cloudflareclient.com,
  time.cloudflare.com, imap.hostinger.com, smtp.hostinger.com, help.stockbit.com,
  chat.riotgames.com, gitlab.com.
* Blocking: `block_response_ips` off (opt-in, see §6.4).
* Tuning: UDP buffers 16 MB.

---

## 13. Installer (`GET /install.sh`)

POSIX sh, idempotent, Debian 12/13 and Ubuntu 22.04/24.04, amd64/arm64:
1. require root; detect OS/arch; `--token` required, `--panel` defaults to the URL it was
   served from (templated in).
2. add PowerDNS repo (`repo.powerdns.com`, dnsdist 2.0 series, pinned priority 600),
   install `dnsdist`; disable systemd-resolved stub listener if it holds :53.
3. download `/dl/agent/linux/<arch>` → `/usr/local/bin/dnsjos-agent` (verify sha256 from
   `/dl/agent/linux/<arch>.sha256`).
   With `--with-unbound` also install Unbound (distro package) as a loopback-only recursive,
   DNSSEC-validating resolver on `127.0.0.1:5335` (config written before the package so it
   never binds :53; `unbound-resolvconf` masked). Tuned from the host: a thread per core (max 8),
   rrset cache RAM/16 (64m–1g), prefetch, serve-expired (RFC 8767), aggressive NSEC, IPv6
   only when a ping over IPv6 reaches the internet (a route alone can be a dead uplink). Profiles use it as upstream `127.0.0.1:5335`.
   `--with-recursor` installs PowerDNS Recursor instead (`repo.powerdns.com`, `rec-54` pinned like
   dnsdist; config in `/etc/powerdns/recursor.d/dnsjos.yml` before the package): same port, a
   thread per core (max 8), record cache ~250 entries/MB RAM (200k–2M, packet cache half),
   `dnssec.validation: validate`, refresh at 10 % TTL left, serve-stale up to a day, outgoing
   IPv6 under the same ping check. The two are exclusive; the installer refuses while the other
   one runs. `--with-ecs` makes either pass the ECS dnsdist adds (§6.11) to every authoritative
   server, as public resolvers do (Unbound: `subnetcache` + `send-client-subnet: 0.0.0.0/0,
   ::0/0`; Recursor: `use_incoming_edns_subnet` + `edns_subnet_allow_list: 0.0.0.0/0, ::/0`),
   or with `--ecs-zones LIST` only to those zones' name servers (`client-subnet-zone` /
   allow-list domains). Queries without ECS send none; for dnsdist's empty `/0` Recursor
   sends the node's own IPv4 (`ecs.scope_zero_address`), not 127.0.0.1. Unbound also gets
   `extended-statistics` for `unbound-control stats` / unbound_exporter.
   Kernel/NIC tuning (`/etc/sysctl.d/91-dnsjos-tuning.conf`, never lowering a value already
   raised): backlog ≥ 16384, source ports 10000–65535 (unless a TCP service listens in
   10000–32767), swappiness 10, fq + bbr, THP madvise, `performance` governor on bare metal.
   `dnsjos-nic-tuning.service` hashes UDP on ports too (multi-queue NICs) or enables RPS/RFS
   over every CPU (single-queue NICs, common on VMs).
4. `dnsjos-agent enroll --panel P --token T`, install `dnsjos-agent.service`, enable+start.
5. print node name and panel URL.
Never touches an existing `/etc/dnsdist` without backing it up first.

---

## 14. Security

* Node tokens and session tokens stored as sha256; enrollment tokens single-use, TTL.
* Agent endpoints only accept bearer auth (node token); UI endpoints only session auth,
  except that GET-only viewer routes also accept a read-only API token (`djt_…`, §10).
  API tokens are stored as sha256 and looked up by that hash (no secret comparison),
  shown once at creation, never logged and never accepted on admin, session-mutating or
  agent routes. A leaked token exposes everything a viewer can read — give it an expiry
  and revoke it when unused.
* All SQL parameterized. JSON bodies limited to 1 MiB (heartbeat) / 10 MiB (blocked).
* Rendered config never contains panel secrets; node secrets stay on the node.
* The UI masks `web_password`, `web_api_key`, `console_key` in previews.
* First admin: `dnsjos admin create --email E --password P` (CLI subcommand), or
  env `DNSJOS_BOOTSTRAP_ADMIN_EMAIL`/`_PASSWORD` used only when `users` is empty.

---

## 15. Configuration (panel env)

| Var | Default |
|---|---|
| `DNSJOS_LISTEN` | `127.0.0.1:8080` |
| `DNSJOS_DATABASE_URL` | `postgres://dnsjos@127.0.0.1:5432/dnsjos?sslmode=disable` |
| `DNSJOS_DATA_DIR` | `/var/lib/dnsjos` |
| `DNSJOS_PUBLIC_URL` | `http://127.0.0.1:8080` (used in install commands) |
| `DNSJOS_SECURE_COOKIES` | `auto` (true when PUBLIC_URL is https) |
| `DNSJOS_LOG_LEVEL` | `info` |
| `DNSJOS_BRAND_NAME` | `DnsJos` (UI name; also the SPA `<title>`, set server-side) |
| `DNSJOS_BRAND_TAGLINE` | empty |
| `DNSJOS_BRAND_DIR` | `$DNSJOS_DATA_DIR/branding` — operator-provided images and optional `theme.css` (§10 `/branding/{file}`, `/brand-theme.css`); the repository ships none |
| `DNSJOS_BACKUP_PASSPHRASE` | empty — encrypts database backups (§22); at least 16 characters, or no backup runs |

---

## 16. Build, run, test

* `make web` → `pnpm -C web install && pnpm -C web build` (outputs `web/dist`).
* `make agent` → `GOOS=linux GOARCH={amd64,arm64} CGO_ENABLED=0 go build -trimpath
  -ldflags "-s -w -X …version=…" -o internal/panel/install/bin/dnsjos-agent-linux-<arch>` (+ .sha256),
  and writes the same version to `internal/panel/install/bin/dnsjos-agent.version`; the panel
  reads it (`install.AgentVersion()`) as the embedded agent version for `agent_outdated`,
  agent upgrades and `GET /meta` (empty = no agent embedded).
* `make panel` → builds `bin/dnsjos` (embeds web/dist and agent binaries). A build without
  the embedded assets must still compile (placeholder files are committed).
* `make release` = `make web agent panel` (a panel binary with the SPA and both agents embedded).
* `make smoke` → `test/smoke/smoke.sh`: runs the real panel against a fresh local Postgres
  database and hits every §8/§10 route with valid and invalid input (any 5xx fails).
  `PANEL_BIN=bin/dnsjos EXPECT_AGENT=1` also checks the embedded agent downloads.
* `make test` → `go test ./...` (needs `DNSJOS_TEST_DATABASE_URL` for DB tests; they skip
  when unset) + `pnpm -C web typecheck && pnpm -C web lint`.
* `make dev` → run panel against local Postgres + `pnpm -C web dev`.
* Conventional Commits.

---

## 17. Adopting an existing dnsdist server (rolling, zero customer downtime)

Live servers already run dnsdist (dnsdist_ootb YAML wrapper + hand-made Lua). Adoption
must not change behaviour or break integrations, and must be done one node at a time.

* `dnsjos-agent enroll --adopt …` imports the existing secrets into
  `/var/lib/dnsjos/secrets.json` instead of generating new ones, so Prometheus/Grafana
  scrapes and `dnsdist-offenders` keep working: web password + API key from
  `admin.web.password/apikey` and console key from `admin.console.key` in
  `/etc/dnsdist/dnsdist.yml` (dnsdist_ootb format), falling back to generating new ones
  only when absent. It also keeps the existing webserver listen address/port
  (`admin.web.ip4:port`, e.g. `0.0.0.0:8083`) and web ACL by emitting them as node
  overrides in the enroll request (`EnrollRequest.adopt_overrides`, a JSON merge patch
  the panel stores in `nodes.overrides`).
* `dnsjos-agent plan` (works before and after enrollment): fetch/compute the effective
  config, render into `/etc/dnsdist/.dnsjos-staging/`, run `dnsdist --check-config`,
  print a summary (listeners, ACL size, upstreams+weights, blocking, abuse, cgk) and a
  unified diff against the files currently in `/etc/dnsdist/`. Never swaps, never restarts.
* First apply after adoption: back up the whole `/etc/dnsdist` (incl. dnsdist_ootb and
  the old CDB) to `/var/lib/dnsjos/pre-adopt-<ts>.tar.gz`, then the normal apply flow
  (check → swap → restart → verify → rollback on failure). Rollback restores the
  pre-adopt tree exactly.
* The agent must seed the local CDB before the first apply: download the panel's
  current blocklist first; if the panel has no build yet, copy the existing
  `/etc/dnsdist/db/blacklist.db` to the agent CDB path so blocking never lapses.
* The panel refuses to hand out a config to an adopted node until at least one
  `ok` blocklist build exists OR the agent reports a seeded local CDB: `GET /agent/v1/config`
  answers 409 `{"error":{"code":"no_blocklist"}}`. Enrolling with `adopt: true` sets
  `nodes.adopted` and stores `adopt_overrides` (validated like `PATCH /nodes/{id}`) as the node
  overrides; any heartbeat with a non-empty `blocklist_sha256` records
  `nodes.seeded_blocklist_sha256`, which counts as seeded. Re-enrolling clears the seed.
* Operator runbook (docs/OPERATIONS.md): order least-busy node first; before each node
  confirm the other nodes are `online`; after each node verify resolution, blockpage,
  HTTPS-type NODATA, DoH/DoT, dnstap → blocked report, Grafana scrape; only then continue.

---

## 18. dnsdist (and agent) upgrades from the panel

Goal: upgrade dnsdist on a node, or across the fleet, from the UI without customer
impact. Nodes are upgraded **one at a time**; the next node starts only after the previous
one is healthy again.

* **Inventory**: the agent reports in every heartbeat `dnsdist_version` (installed,
  `dpkg-query -W dnsdist`), and every 6 h (and on the `check_updates` command) the result
  of refreshing ONLY the PowerDNS list (`apt-get update -o
  Dir::Etc::sourcelist=sources.list.d/<dnsdist list> -o Dir::Etc::sourceparts=- -o
  APT::Get::List-Cleanup=0`) + `apt-cache policy dnsdist`: `dnsdist_candidate`,
  `dnsdist_available[]` (versions in the configured series), `dnsdist_repo_series`
  (e.g. `20` for `…-dnsdist-20`). The panel stores these on the node and shows
  "update available".
* **Upgrade command** `{"type": "upgrade_dnsdist", "version": "<exact version>"}`:
  agent runs `DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade
  -o Dpkg::Options::=--force-confold dnsdist=<version>` (never touches other packages,
  keeps the DnsJos-rendered config), then verifies: dnsdist active, console answers,
  `dnsdist --check-config` passes with the current rendered config, a local test query
  resolves, and a blocklisted name returns the blockpage. On any failure it downgrades to
  the previous version (`--allow-downgrades dnsdist=<previous>`, .deb kept in the apt
  cache). The result is reported in the next heartbeat
  (`last_upgrade: {kind, from, to, ok, error, at}`; `upgrade_in_progress` while running).
* **Series switch** (e.g. 2.0 → 2.1) is a separate, explicit admin action
  `{"type": "set_dnsdist_series", "series": "21"}` that rewrites the PowerDNS apt source
  + pin, followed by a normal upgrade. The renderer only supports series listed in
  `dnsconf.SupportedSeries` (initially `20`, `21`); the panel refuses others.
* **Fleet rolling upgrade** (panel orchestrator, `upgrade_runs` + `upgrade_run_steps`
  tables): admin picks target version + node order (default: least busy first), panel
  sends the command to node 1, waits until it reports the target version, dnsdist running,
  no apply/upgrade error, not all backends down, and its test query (`dns_probe`) gets a
  proper reply (health gate, timeout
  10 min) — then node 2, … Any failure pauses the run (admin can resume/abort). Never more
  than one node upgrading at a time; refuse to start when any node is offline or degraded
  (a node degraded only by some — not all — backends down still serves and does not block).
* **Agent self-upgrade** `{"type": "upgrade_agent"}`: download `/dl/agent/linux/<arch>`,
  verify sha256, atomically replace `/usr/local/bin/dnsjos-agent`, exit so systemd restarts
  it; the panel shows agent version vs the panel's embedded agent version and offers a
  rolling agent upgrade the same way (agent restarts do not touch dnsdist).
* **Contract** (`internal/shared/api/upgrades.go`, migration `0003_upgrades`):
  `node_commands.params jsonb` carries `version`/`series`; `nodes` gains
  `dnsdist_candidate`, `dnsdist_available jsonb ('[]')`, `dnsdist_repo_series`,
  `inventory_at`, `last_upgrade jsonb` (`api.UpgradeResult`). `upgrade_runs(id, kind
  'dnsdist'|'agent'|'config' (§6.5), target_version, profile_id (config), status 'running'|'paused'|'done'|'failed'|'aborted',
  created_by, created_at, finished_at, message)` with a unique partial index allowing at
  most one `running`/`paused` run; `upgrade_run_steps(run_id, position, node_id, status
  'pending'|'running'|'ok'|'failed'|'skipped', started_at, finished_at, message,
  from_version, to_version, pk(run_id, position))`. A failed step pauses the run (run
  `paused`, step `failed`); resume retries that step; abort marks remaining steps
  `skipped`; the run is `done` when every step is `ok`; `failed` is reserved for
  orchestrator errors that cannot be resumed. Agent runs target the panel's
  embedded agent version; their health gate is: reports that version and is `online`.
  Orchestrator (`internal/panel/upgrades`, job every 5 s): steps run in position order
  (default: least queries in the last hour first; `node_ids` order when given); a pending
  step whose node already runs the target (or was deleted) is `skipped`; before sending
  the command every live node must be `online`, else the run pauses. dnsdist health gate:
  reports the target version, `online` (dnsdist running, no apply/blocklist error, all
  backends up), heartbeat within 3 × interval, `last_upgrade` of this attempt (`at` ≥ step
  start) with `ok`, and — when the 5 minutes before the step averaged > 1 qps — qps over
  the whole minutes since the step started (≤ 2 min window, ≥ 30 s) back to ≥ 50 % of that
  average. A `last_upgrade` of this attempt with `ok: false` fails the step at once;
  otherwise the gate times out after 10 min.
  Routes: §10 (`/nodes/{id}/versions`, `/upgrades…`, `/meta`).
* Every upgrade action is audited; UI: node detail "Versions" card (installed, candidate,
  available list, Upgrade button, last result) and a Fleet → Upgrades page (start rolling
  run, live progress per node, pause/resume/abort, history).

---

## 19. Traffic analytics — top queried domains

Complements §7/§9 (which only see *blocked* queries) with fleet-wide query analytics.
Client addresses are counted only for NXDOMAIN answers, and only while the setting
`analytics_client_tracking` is on (below: **Client tracking**).
Types live in `internal/shared/api/analytics.go`.

* **Config** (`ConfigSpec.analytics`, `api.Analytics`): `enabled` (default true),
  `sample_rate` (default 1, 1..1000), `top_k` (default 5000, 100..50000), `stream_addr`
  (default `127.0.0.1:6001`). See §6 for defaults of older stored specs.
* **Stream**: when `analytics.enabled`, the renderer adds a second dnstap logger to
  `stream_addr` (separate from the blocked stream on :6000) with `DnstapLogResponseAction`
  on every response AND `addCacheHitResponseAction` (cache hits count too), guarded by
  `ProbaRule(1 / sample_rate)` when `sample_rate > 1` (default 1 = every query).
  Counts are multiplied back by `sample_rate` in the agent. The agent's own health probe
  (`. NS` to 127.0.0.1 every heartbeat, `collect.Probe`) is excluded with
  `NotRule(AndRule{QNameRule("."), QTypeRule(DNSQType.NS)})`: clients do not send root
  priming queries to a forwarder, so nothing real is lost.
* **Agent aggregation** (bounded memory): per local day, Space-Saving top-K sketches
  (K = `top_k`) for the kinds (`api.AnalyticsKinds`):
  `queried` (raw qname), `queried_grouped` (registered domain via
  golang.org/x/net/publicsuffix EffectiveTLDPlusOne; names without one keep the raw name),
  `nxdomain` (raw qname of NXDOMAIN answers), `servfail` (raw qname of SERVFAIL answers),
  `nxdomain_clients` (client address of NXDOMAIN answers, K = `api.AnalyticsClientTopK`
  = 100; only while `AgentConfig.client_tracking`);
  plus exact counters by qtype (`"A"`, `"AAAA"`, …, `TYPEn` when unknown) and rcode
  (`"NOERROR"`, `"NXDOMAIN"`, `"SERVFAIL"`, …), and total responses. Every 60 s the agent
  POSTs a batch to `POST /agent/v1/analytics` (with an Idempotency-Key, §8); unsent batches
  spool to disk like §9.4:
  ```jsonc
  {"day": "2026-01-02", "total": 0, "sample_rate": 1,
   "by_qtype": {"A": 0}, "by_rcode": {"NOERROR": 0},
   "epoch": "3f9c…", "tops_mode": "cumulative",
   "tops": {"queried": [{"name": "example.com", "count": 0, "error": 0}]},  // error = Space-Saving over-estimate bound
   "evicted": {"queried": ["gone.example"]}}
  ```
  Names are lower-case without the trailing dot. `total`, `by_qtype` and `by_rcode` are
  always deltas since the previous batch. **Tops protocol v2** (`tops_mode`):
  * `"delta"` (or absent, legacy agents): the window's own sketch; items are added.
  * `"cumulative"`: the agent keeps ONE sketch per day across flushes; `epoch` (required,
    ≤ 64 bytes) is random per sketch lifetime (new on agent start and day rollover). Each
    item carries the name's **cumulative** count/error within the epoch; only items whose
    (count, error) changed since last sent are sent, plus `evicted[kind]` = names sent
    earlier in this epoch that have since left the sketch. `evicted` is rejected in delta mode.
* **Panel storage** (`migrations/0004_analytics`, `0005`): `analytics_daily_totals(day, node_id,
  total, by_qtype jsonb, by_rcode jsonb, sampled, pk(day,node_id))` (upsert-add; jsonb maps
  summed per key; `sampled` ORed from `sample_rate > 1`) and `analytics_top_daily(day,
  node_id, kind, name, count, error, epoch, base, base_error, pk(day,node_id,kind,name))`,
  index `(day, kind, count desc)`. A name's value is `base + count` (error
  `base_error + error`) — reports, trim and CSV all use it. Delta batches add to
  count/error. Cumulative items: when the row's `epoch` differs from the batch's, fold
  (`base += count`, `base_error += error`) and take the batch epoch; then `count`/`error`
  := the item's. Evicted names: fold likewise, then `count = error = 0`; a row left with
  `base = 0` and `count = 0` is deleted. Evictions apply before the batch's items. Rows
  stay ~bounded by `top_k` per (day, node, kind, epoch). An epoch's batches must arrive in
  order (the spool replays in order); a stale batch of an older epoch arriving after a
  newer one would be folded twice. A daily job trims each (day, node, kind) to the
  node's top 1000 plus any name in the fleet's top 1000 for that (day, kind) once the
  day is over. Retention: setting `analytics_retention_days` (default
  400, in `api.Settings`); `nxdomain_clients` rows 30 days (`migrations/0021` adds the kind).
* **Client tracking** (setting `analytics_client_tracking`, default true; `api.Settings`
  → `AgentConfig.client_tracking`): the agent reads the client from the dnstap frame's
  `query_address` (dnsdist fills it on `CLIENT_RESPONSE`) and counts NXDOMAIN answers per
  IPv4 address or IPv6 /64 (`2001:db8:1:2::/64`) in its own sketch. No query names are
  stored per client. Turning it on/off changes `configVersion` only while it is off (the
  profile key gets `|no-clients`), so it reaches every agent on the next poll without a
  fleet-wide refetch when it stays on. Off: agents stop counting (new sketch epoch), the
  panel drops the kind from incoming batches and the PUT deletes every stored
  `nxdomain_clients` row. The `nxdomain_high` alert links to this list (§21).
* **API** (§10): `GET /api/v1/analytics` → `api.AnalyticsReport` — `by_day` has every day
  of the range (zeros included); `top[]` = `{rank (1-based), name, count, share,
  approximate}` summed over the selected nodes, where `share` = count / `total` for
  `queried*` and count / `by_rcode["NXDOMAIN"|"SERVFAIL"]` for `nxdomain`/`servfail`,
  and `approximate` is true when any contributing day was sampled or has `error > 0`.
  Also: `by_day[].by_rcode` and `.blocked` (blocked_daily, as on Reports); `by_node[]` =
  `{node_id, name, total, by_rcode, by_day[] (aligned with by_day), days}` (days = days the
  node reported, so the UI can warn about gaps); `blocked`; `cache_hits`/`cache_misses`
  (metrics_minutely, so 0 past `metrics_retention_days`); `events[]` = audited changes
  that can move the numbers (config publish, upgrades, node enroll/delete/commands,
  blocklist sources and RPZ zones, recursors) from the range, `{at, action, label,
  node_id?}`, at most 200; with `node_id` only the ones touching that node or the fleet.
  `group=domain|pattern` (kind `nxdomain`/`servfail`; `pattern` with `nxdomain` only)
  fills `groups[]` = `{key, names, count, share, examples (top 3), approximate}`, largest
  first and cut to `limit`, `groups_total` and `itemised` (sum of every stored name: the
  rest of the rcode total is names past each node's trimmed daily list). Domain groups use
  EffectiveTLDPlusOne; patterns (`api.AnalyticsPatterns`, checked in order) are `reverse`
  (in-addr/ip6.arpa), `service` (a label starting with `_`), `local` (single label,
  home.arpa, or a TLD the public suffix list does not know), `random` (the registered
  label looks machine-made: DGA-like, `internal/panel/analytics/patterns.go`), `other`.
  Grouping classifies every stored name per request. `group_key` (with `group`) narrows
  `top` to that group's names. `.csv` export (kind + range in the filename; a groups CSV
  with `group` and no `group_key`). `GET /api/v1/analytics/name?name=&kind=&from=&to=&node_id=`
  → `api.AnalyticsNameReport` (one name's `by_day`, zeros included, and `by_node`).
  Viewer.
* **UI**: page **Analytics** (`/analytics`, `useAnalytics`): date presets, node filter,
  "Compare with previous period" (on unless `cmp=0`: the same number of days before
  `from`); a warning when a node missed days in either period; stat cards for queries,
  daily average (full days only, today shown as "so far"), NXDOMAIN %, SERVFAIL %,
  blocked and cache hit, with trends (counts per full day, ratios in points); answers
  per day stacked NOERROR / NXDOMAIN / other with today faded, the previous period as a
  dashed line and numbered event markers listed below; hourly bars from node counters
  for ranges of up to 2 days within the counters' retention; a table view of the chart;
  a nodes table (share, NX %, SF %, days, sparkline; click filters); kind tabs with
  "Group by" (each name / registered domain, plus pattern for NXDOMAIN) and drill-down
  into a group; a **Clients** tab (kind `nxdomain_clients`, hidden and redirected to
  NXDOMAIN while client tracking is off); clicking a name or client opens its daily trend
  and node split; qtype/rcode
  breakdowns; CSV export. Node detail gets a compact "Top domains today" card. Counts
  from sampled nodes are marked approximate.

## 20. Recursors — managed upstream resolvers

A **recursor** is a PowerDNS Recursor or Unbound host that nodes use as an upstream. The
panel installs, configures and monitors it; `dnsjos-agent` runs on it in **recursor mode**
(`agent.json` `role: "recursor"`, `kind: "pdns" | "unbound"`), never touching dnsdist.

* **Install**: Recursors → Add recursor creates a single-use token (`recursor_tokens`, kind
  fixed) and `curl -fsSL <panel>/install-recursor.sh | sudo sh -s -- --token T --kind K`.
  The script installs the resolver (PowerDNS Recursor 5.4 from repo.powerdns.com, or the
  distro Unbound), tunes UDP buffers and the source port range, downloads the agent
  (sha256-checked) and runs `dnsjos-agent enroll --recursor --kind K`. It refuses a host
  enrolled as a node and a kind other than the enrolled one.
* **Agent protocol** (bearer = recursor token; node and recursor tokens never open each
  other's routes): `POST /agent/v1/recursor/enroll` (public; the token's kind must match
  the installer's), `GET /agent/v1/recursor/config` (`api.RecursorConfig`, ETag = version),
  `POST /agent/v1/recursor/heartbeat` (`api.RecursorHeartbeat` → `api.RecursorAck` with the
  desired config version and queued commands `reapply`, `restart_resolver`, `upgrade_agent`).
* **Settings** (`recursors.settings`, `api.RecursorSettings`): extra allow entries, ECS on/off
  (default on) with optional zones, cache size in MB (0 = from RAM: PowerDNS 250 record
  entries per MB of RAM within 200k..2M, Unbound rrset cache RAM/16 within 64..1024 MB).
  DNSSEC `validate`, prefetch and serve-stale are fixed.
* **Allow-list**: loopback + every live node's `public_ip` and heartbeat `public_ipv6` + the
  extra entries. The whole fleet is allowed, not only the nodes using the recursor, so a
  profile publish or staged rollout never has a node querying before it is allowed. Extra
  entries in public space must be at least /16 (IPv4) or /32 (IPv6); private ranges (10/8,
  172.16/12, 192.168/16, 100.64/10, fc00::/7) may be added whole. The agent drops anything
  else again.
  The config version changes with any input, so a node joining or leaving reaches every
  recursor with its next heartbeat.
* **Rendering** (`internal/agent/resolver`): PowerDNS `recursor.d/dnsjos.yml` + the ACL file
  `/etc/powerdns/dnsjos-allow.txt` (`allow_from_file`); Unbound `unbound.conf.d/dnsjos.conf` +
  `dnsjos-acl.conf`. It listens on the local IPv4 holding the default route (behind NAT the
  private one), a global IPv6 if present and 127.0.0.1, port 53, with non-local bind. With
  ECS the resolver takes dnsdist's client subnet and sends it to authoritative servers;
  queries without one use the recursor's public IPv4 as scope-zero address (never a private
  or CGNAT one).
* **Apply**: only the ACL file changed → `rec_control reload-acls` / `unbound-control
  reload_keep_cache` (fallback `reload`), no restart. Otherwise a restart (Unbound after
  `unbound-checkconf`); a resolver that is not `active` (twice, 2 s apart) within ~10 s gets
  the previous files back and is restarted on them, and the error is reported. Invalid
  settings are never written.
* **Heartbeat / status**: resolver running, a test lookup of `a.root-servers.net` through
  127.0.0.1:53, counters (`rec_control get-all`: questions, packet cache hits/misses,
  servfail-answers, all-outqueries, qa-latency; `unbound-control stats_noreset`: total
  queries, cache hits/misses, SERVFAIL rcodes, udp/tcp out, recursion time), host stats
  (CPU %, load, memory, disk total/free) and listen addresses. Degraded = resolver down,
  test lookup failing or apply error; offline after 3 missed heartbeats. Deltas go to
  `recursor_metrics_minutely` (same retention as node metrics).
* **API**: `GET/PATCH/DELETE /api/v1/recursors[/{id}]` (each item carries `allow`, `used_by`
  = node upstreams pointing at its public or listen IP, config sync, live rates),
  `/{id}/live`, `/{id}/metrics` (node range parameters), `POST /{id}/commands`,
  `GET/POST/DELETE /api/v1/recursor-tokens`.
* **UI**: Monitoring → Recursors (list, pending tokens, Add recursor), detail page with
  traffic charts (QPS, cache hit, latency, SERVFAIL %, outgoing), network and host cards,
  "used by" with an ECS-mismatch warning, Settings and Actions tabs. The profile upstreams
  editor has **Add recursor**, which adds `<public IP>:53` with the recursor's ECS setting.

---

## 21. Alerts

The panel job `alerts` runs every minute (`internal/panel/alerts`). It evaluates the rules
below, keeps one `alerts` row per episode and notifies Telegram and/or a webhook when an
alert starts and when it ends. Each run is one transaction holding
`pg_try_advisory_xact_lock(hashtext('dnsjos.alerts'))`, so a second panel instance skips
the run instead of sending twice.

| Rule | Subject | Severity | Fires when | Announced after |
|---|---|---|---|---|
| `node_offline` / `recursor_offline` | node / recursor id | critical | status `offline` (§8, §20) | 2 min |
| `node_degraded` / `recursor_degraded` | node / recursor id | warning | status `degraded`; summary carries `last_error` | 5 min |
| `build_failed` | profile id, `""` = global | critical | the newest finished build (`ok`/`failed`) of a scope failed | at once |
| `build_stuck` | build id | warning | a build `running` for over 1 h | at once |
| `rpz_sync` | RPZ upstream id | warning | `last_error` set on an upstream whose source is enabled | 20 min |
| `blocked_drop` | `""` | critical | blocked answers yesterday < 50 % of the median of the 7 days before (median ≥ 1,000/day, ≥ 4 days of data). "Today" is the newest analytics day | at once |
| `traffic_drop` | node id | warning | an online node's last hour < 50 % of the usual (same hour 1 day and 7 days ago, per-minute rate, usual ≥ 600/h) | 10 min |
| `nxdomain_high` | node id | warning | NXDOMAIN ≥ 25 % of the last hour's queries, or ≥ 15 points above the usual share (≥ 600 queries/h) | 10 min |
| `servfail_high` | node id | warning | SERVFAIL ≥ 5 % of the last hour's queries (≥ 600 queries/h) | 10 min |
| `backup_failed` | `""` | critical | scheduled backups are on and the latest attempt failed, or none succeeded for 26 h (§22) | at once |

Node rules need ≥ 45 minutes of metrics in the last hour (a node that missed most of it is
the offline rule's business). Once open, an alert is held at a lower threshold (blocked
60 %, traffic 60 %, NXDOMAIN 20 % / 10 points, SERVFAIL 3 %) so a value hovering at the
line does not flap.

**Lifecycle.** A finding upserts the open row for `(rule, subject)` (`last_seen_at`, summary
and severity refreshed). State: *pending* while `last_seen_at − started_at` is under the
rule's announce delay, then *firing*; *resolved* once the finding has been absent for
5 minutes. Firing alerts are announced once (`notified_at`); a resolved alert that was
announced gets one "✅ Resolved after …" message (`resolved_notified_at`); one that never
fired resolves silently. Sending stops at the first failure and resumes on the next run, so
nothing is lost while a channel is down. Alerts are evaluated and listed even when
notifications are off.

**Channels** (`settings` key `alert_channels`, not part of `GET /settings`, which viewers and
API tokens read): `enabled`, Telegram bot token + chat ID (both or neither), webhook URL.
Telegram gets `sendMessage` with `🔴`/`🟠` + summary + panel link. The webhook gets
`POST` JSON `{text, content, status: firing|resolved|test, alert}` — `text` suits Slack,
Mattermost and Google Chat, `content` Discord. 10 s timeout per request; the environment
proxy is honoured. Secrets are write-only: the API returns `has_*` flags and the webhook
host only, the audit entry has no secrets, and delivery errors drop the request URL (it
carries the token).

**UI.** Overview → *Needs attention*; Settings → *Alerts* (admin): enable switch, Telegram,
webhook, **Send test** with a per-channel result, last alert sent / last delivery error since
the panel started.

---

## 22. Database backups

The panel job `backup` checks every minute whether today's backup is due
(`internal/panel/backup`). Settings (admin, `settings` key `backup`): `enabled`, a time
`HH:MM` and an IANA timezone (default 02:00 Asia/Jakarta, so each ISP picks its quiet hour),
and the R2 account ID, bucket, access key ID and secret access key.

* **Due**: the latest scheduled time has passed, no backup succeeded since it, and no
  attempt started in the last hour. So the first backup runs within a minute of turning
  backups on, and a failed one is retried hourly until it succeeds or the next day's run.
  The partial unique index on `backups` allows one running backup, across panel
  instances too. Rows left `running` by a panel restart are marked failed at startup.
* **Run**: `pg_dump --format=custom` of `DNSJOS_DATABASE_URL` (password passed as
  `PGPASSWORD`, not on the command line), streamed through [age](https://age-encryption.org)
  passphrase encryption (scrypt) with `DNSJOS_BACKUP_PASSPHRASE` into a temporary file under
  `$DNSJOS_DATA_DIR/backup` (removed afterwards), then one S3 `PutObject` to
  `https://<account>.r2.cloudflarestorage.com/<bucket>/dnsjos/YYYY/MM/dnsjos-<UTC time>-<panel version>.dump.age`,
  signed with AWS Signature V4 (region `auto`) and carrying the SHA-256 of the encrypted file.
  One hour timeout. Objects are capped at R2's 5 GiB single-upload limit.
* **Passphrase**: backups are always encrypted. Without `DNSJOS_BACKUP_PASSPHRASE` (≥ 16
  characters) backups cannot be enabled and none run; the UI says how to set it. It is not
  stored in the database, so a backup never carries its own key.
* **Retention**: the panel only writes. Old objects are removed by an R2 lifecycle rule on
  the bucket, and the API token needs no delete permission. `backups` rows are kept 400 days.
* **Alert**: `backup_failed` (§21).
* **Restore**: download the object, `age -d`, `pg_restore --no-owner` into an empty database
  (OPERATIONS.md). Not in the backup: the panel environment file (with the passphrase), the
  branding directory and blocklist artifacts (rebuilt by the next build).
* **UI**: Settings → *Database backups*: passphrase status, enable switch with the next run
  in the chosen timezone, time, timezone, R2 fields (secret write-only), **Back up now**, and
  the latest attempts with size, object key or error.
