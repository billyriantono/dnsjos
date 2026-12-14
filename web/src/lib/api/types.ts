// Exact mirror of internal/shared/api (docs/SPEC.md §6, §8, §10). Field names match the wire format.
// Go → TS: time.Time → RFC 3339 string; *T → T | null; `omitempty` → optional; json.RawMessage → unknown JSON.
// Agent-only DTOs (EnrollRequest, AgentConfig, BlockedBatch, AnalyticsBatch, NodeRuntime) are not mirrored; EnrollResponse is.

// ─── §6 ConfigSpec (config.go) ─────────────────────────────────────────────
export interface Do53 {
  enabled: boolean
  addresses: string[]
  reuse_port_listeners: number
}
/** §6.14: transparent interception of passing DNS queries (gateway/router nodes). */
export type TProxyMode = 'redirect' | 'tproxy'
export const TPROXY_MODES: TProxyMode[] = ['redirect', 'tproxy']
export interface TProxy {
  enabled: boolean
  /** redirect = nftables REDIRECT into dnsdist; tproxy = IP_TRANSPARENT relay for FBF routers. */
  mode: TProxyMode
  /** dnsdist listener for redirected queries; 0 = 5300. Must not collide with another listener. */
  port: number
  /** Client CIDRs to intercept; empty = every client. Added to the dnsdist ACL automatically. */
  sources: string[]
  /** Destination CIDRs never intercepted; upstream servers are always excluded. */
  exclude_dst: string[]
  /** Ingress interfaces to intercept; empty = every interface. */
  interfaces: string[]
  /** Turn off strict rp_filter on the interception interfaces (usually needed for FBF). */
  disable_rp_filter: boolean
}
export interface DoH {
  enabled: boolean
  addresses: string[]
  path: string
}
export interface DoT {
  enabled: boolean
  addresses: string[]
}
export interface TLS {
  cert_file: string
  key_file: string
}
export interface Listen {
  do53: Do53
  doh: DoH
  dot: DoT
  tls: TLS
  tproxy: TProxy
}

export type ServerPolicy = 'whashed' | 'whashedLatency' | 'wrandom' | 'leastOutstanding' | 'roundrobin' | 'firstAvailable'
export const POLICIES: ServerPolicy[] = ['whashed', 'whashedLatency', 'wrandom', 'leastOutstanding', 'roundrobin', 'firstAvailable']
export interface Upstream {
  address: string
  weight: number
  order: number
  sockets: number
  name: string
  ecs?: boolean // send EDNS Client Subnet (useClientSubnet); absent in older specs
}
export interface Upstreams {
  policy: ServerPolicy
  servers: Upstream[]
  health_check_interval_s: number
  /** whashedLatency only: upstreams faster than this count as equally fast (0 = 20 ms). */
  latency_floor_ms: number
  /** ECS prefix lengths for upstreams with ecs on (0 = 24 / 56). */
  ecs_prefix_v4: number
  ecs_prefix_v6: number
}

export interface Cache {
  enabled: boolean
  max_entries: number
  min_ttl: number
  max_ttl: number
  stale_ttl: number
}

export interface Blocking {
  enabled: boolean
  blockpage_ipv4: string
  blockpage_ipv6: string
  txt: string
  soa: string
  ns: string
  block_response_ips: boolean
  log_blocked: boolean
}

export type DynAction = 'truncate' | 'drop' | 'refused'
export const DYN_ACTIONS: DynAction[] = ['truncate', 'drop', 'refused']
export interface Abuse {
  enabled: boolean
  per_client_qps: number
  per_client_burst: number
  dyn_query_rate: number
  dyn_nxdomain_rate: number
  dyn_servfail_rate: number
  dyn_window_s: number
  dyn_block_s: number
  dyn_action: DynAction
  trusted: string[]
}

export interface CGK {
  enabled: boolean
  rewrite_pools: string[]
  alias_pools: string[]
  test_sites: string[]
  exclude: string[]
  aliases_wanted: number
  min_ok: number
  refresh_interval_h: number
}

/** SPEC §6.8: smartdns dualstack-ip-selection. NODATA for the slower family of a name, measured from the node. */
export interface DualStack {
  enabled: boolean
  threshold_ms: number // 0..1000, 0 = 10 (dualstack-ip-selection-threshold)
  allow_force_aaaa: boolean // also drop A when IPv6 is faster (dualstack-ip-allow-force-AAAA)
  exclude: string[] // names + subdomains never touched
}

/** IP-alias (smartdist ip-rules): pin A/AAAA answers inside a CDN range to a chosen edge IP. */
export interface IPAliasRule {
  name: string
  match_pools: string[] // CIDR ranges; an answer inside one of them is rewritten
  targets: string[] // preferred addresses, same family, used round-robin
  exclude: string[] // names + subdomains never rewritten by this rule
}

export interface IPAlias {
  enabled: boolean
  rules: IPAliasRule[]
}

/** SPEC §6.10: dnsdist sets the CD bit so upstreams (Unbound, public resolvers) skip DNSSEC validation. */
export interface DNSSEC {
  disable_validation: boolean // CD on every query
  exclude: string[] // names + subdomains answered without validation (negative trust anchors)
}

/** SPEC §6.9: smartdns speed test (shared with dual-stack) and fastest-IP answers. */
export interface SpeedCheck {
  mode: string // speed-check-mode: "ping,tcp:80,tcp:443" | "none" | …
  fastest_ip: boolean
  answer_mode: '' | 'fastest-ip' | 'fastest-response' // §6.11: reorder+merge or overwrite top N
  max_reply_ip_num: number // 0..64, 0 = 8
  max_response: number // 0..64, 0 = 2; top N of fastest-response
  exclude: string[]
}

/** SPEC §6.11: smartdns' cname /domain/target — resolve Name as Target. */
export interface CNameRule {
  name: string
  target: string
}

export interface CNames {
  enabled: boolean
  rules: CNameRule[]
}

/** SPEC §6.8: a name whose A or AAAA answers the node drops. */
export interface DualStackName {
  name: string
  prefer: 'ipv4' | 'ipv6'
  v4_ms: number // -1 = no answer
  v6_ms: number
  ttl: number
  hits: number
  checked_at: string
}

/** §6.9: one name the agent speed-checked for fastest-IP answers (qname with its fastest address). */
export interface SpeedCheckName {
  name: string
  hits: number
  top_ip: string // "" = no address answered
  top_ms: number // -1 = no address answered
  addresses: number // distinct addresses seen per answer (measured + unmeasured)
  checked_at: string
}

export interface SpeedCheckReport {
  names: SpeedCheckName[]
  checked: number // names measured at least once
  at: string // 0001-01-01… before the first report
}

export interface DualStackReport {
  names: DualStackName[]
  checked: number
  ipv6: boolean
  at: string // 0001-01-01… before the first report
}

export interface Tuning {
  udp_buffer_bytes: number
  tcp_workers: number
  extra_lua: string
}

export interface Webserver {
  listen: string
  prometheus_acl: string[]
}

export interface Analytics {
  enabled: boolean
  sample_rate: number // log 1 in N responses (1..1000)
  top_k: number // 100..50000
  stream_addr: string
}

export interface ConfigSpec {
  listen: Listen
  acl: string[]
  upstreams: Upstreams
  cache: Cache
  blocking: Blocking
  abuse: Abuse
  cgk: CGK
  speed_check: SpeedCheck
  cname: CNames
  dualstack: DualStack
  ip_alias: IPAlias
  dnssec: DNSSEC
  tuning: Tuning
  webserver: Webserver
  analytics: Analytics
}

// ─── §8 Heartbeat & CGK (agent.go) ─────────────────────────────────────────
export interface SystemStats {
  load1: number
  mem_total_mb: number
  mem_avail_mb: number
  disk_free_mb: number
  /** 0 from agents older than the recursor release. */
  disk_total_mb: number
  cpus: number
  /** Busy share of all CPUs since the previous heartbeat, 0..100. */
  cpu_pct: number
}

export interface Counters {
  queries: number
  responses: number
  cache_hits: number
  cache_misses: number
  blocked: number
  dyn_blocked: number
  rule_drops: number
  servfail: number
  nxdomain: number
  noerror: number
  cgk_rewrites: number
}

export interface BackendStat {
  address: string
  name: string
  pool: string
  state: string // raw dnsdist state: "up" | "down" | …
  weight: number
  order: number
  qps: number
  latency_ms: number
  queries: number
  drops: number
}

export type OffenderStage = 'warning' | 'blocked'
export interface DynBlock {
  client: string
  reason: string
  stage: OffenderStage
  seconds_left: number
  blocks: number
}

export interface CGKStatus {
  aliases: number
  /** Absent from agents older than IPv6 CGK support. */
  aliases6?: number
  rewrite_ranges: number
  last_refresh?: string
  last_error: string
}

export interface Heartbeat {
  time: string
  agent_version: string
  dnsdist_version: string
  os: string
  public_ipv6?: string // outbound IPv6 source address; absent from older agents, "" without IPv6
  uptime_s: number
  dnsdist_running: boolean
  applied_config_version: number
  apply_error: string
  blocklist_sha256: string
  blocklist_error: string
  system: SystemStats
  counters: Counters
  latency_avg_ms: number
  backends: BackendStat[]
  dynblocks: DynBlock[]
  cgk: CGKStatus
  acked_commands?: number[]
  dnsdist_candidate: string
  dnsdist_available: string[] | null
  dnsdist_repo_series: string
  inventory_at: string | null
  last_upgrade: UpgradeResult | null
  upgrade_in_progress: boolean
  /** Live interception state; absent when TProxy is disabled or the agent is old. */
  tproxy?: TProxyStatus | null
}

export interface TProxyStatus {
  enabled: boolean
  mode: TProxyMode
  port: number
  nft_loaded: boolean
  relay_active: boolean
  policy_routing: boolean
  intercepted_packets: number
  intercepted_bytes: number
  error: string
}

export type UpgradeKind = 'dnsdist' | 'agent'
export interface UpgradeResult {
  kind: UpgradeKind
  from: string
  to: string
  ok: boolean
  error: string
  at: string
}

export type CommandType =
  | 'cgk_refresh'
  | 'restart_dnsdist'
  | 'reapply'
  | 'check_updates'
  | 'upgrade_dnsdist'
  | 'set_dnsdist_series'
  | 'upgrade_agent'
  | 'restart_resolver'
/** version: upgrade_dnsdist only (one of the node's dnsdist_available); series: set_dnsdist_series only (Meta.supported_series). */
export interface CommandRequest {
  type: CommandType
  version?: string
  series?: string
}
export interface Command {
  id: number
  type: CommandType
  version?: string
  series?: string
}

export interface EnrollResponse {
  node_id: string
  name: string
  node_token: string
  poll_interval_s: number
}

export interface CGKPool {
  net: string
  colos: string[]
}
/** SPEC §6.6: a rewritten name the agent checked through its CGK alias. */
export interface CGKLearned {
  name: string
  real_ip: string
  alias_ip: string
  /** HTTP status via the real IP; "000" = no HTTPS answer (Spectrum / non-HTTP app). */
  real_code: string
  alias_code: string
  excluded: boolean
  hits: number
  checked_at: string
  last_seen: string
}
export interface CGKLearnedReport {
  excluded: CGKLearned[]
  checked: number
  /** Zero time before the first report. */
  at: string
}
/** SPEC §6.7: IPv6 half of a CGK measurement; "" from agents without IPv6 support. */
export type CGKIPv6 = 'ok' | 'not_configured' | 'no_connectivity' | 'too_few_aliases' | ''
export interface CGKReport {
  measured_at: string
  aliases: string[]
  aliases6: string[]
  ipv6: CGKIPv6
  rewrite_ranges: string[]
  pools: CGKPool[]
  ok: boolean
  message: string
}

// ─── §10 panel DTOs (panel.go, contract_extra.go) ──────────────────────────
export interface List<T> {
  items: T[]
  total: number
}

export interface ErrorBody {
  error: { code: string; message: string }
}

export type Role = 'admin' | 'viewer'
export interface User {
  id: string
  email: string
  name: string
  role: Role
  disabled: boolean
  created_at: string
  last_login_at: string | null
}

export interface LoginRequest {
  email: string
  password: string
}
/** Returned by POST /auth/login and GET /auth/me. */
export interface Session {
  user: User
  expires_at: string
}
export interface PasswordChange {
  current: string
  new: string
}
export interface UserCreate {
  email: string
  name: string
  password: string
  role: Role
}
export interface UserPatch {
  name?: string
  role?: Role
  disabled?: boolean
  password?: string
}

export type NodeStatus = 'pending' | 'online' | 'degraded' | 'offline'
export type Labels = Record<string, string>

export interface Node {
  id: string
  name: string
  hostname: string
  public_ip: string
  labels: Labels
  status: NodeStatus
  profile_id: string | null
  profile_name: string
  overrides: unknown // RFC 7396 merge patch over the profile spec (null when none)
  enrolled_at: string | null
  last_seen_at: string | null
  agent_version: string
  dnsdist_version: string
  os: string
  arch: string
  applied_config_version: number | null
  applied_blocklist_sha256: string
  last_error: string
  created_at: string
  desired_config_version: number | null
  desired_blocklist_sha256: string
  config_in_sync: boolean
  blocklist_in_sync: boolean
  qps: number
  cache_hit_ratio: number
  latency_avg_ms: number
  dnsdist_candidate: string
  dnsdist_available: string[]
  dnsdist_repo_series: string
  inventory_at: string | null
  last_upgrade: UpgradeResult | null
  agent_outdated: boolean
}

export interface NodePatch {
  name?: string
  labels?: Labels
  profile_id?: string
  overrides?: unknown
}

/** GET /nodes/{id}/live — heartbeat is null until the first one arrives. */
export interface NodeLive {
  node_id: string
  received_at: string | null
  heartbeat: Heartbeat | null
}

export interface MetricPoint {
  ts: string
  queries: number
  responses: number
  cache_hits: number
  cache_misses: number
  blocked: number
  dyn_blocked: number
  rule_drops: number
  servfail: number
  nxdomain: number
  noerror: number
  cgk_rewrites: number
  latency_avg_ms: number
}

export interface Metrics {
  from: string
  to: string
  step_s: number
  points: MetricPoint[]
}

/** A MetricPoint plus values derived for its step. */
export interface MetricSample extends MetricPoint {
  qps: number // queries / step seconds
  cache_hit_ratio: number // 0..1
}

/** GET /nodes/{id}/metrics and GET /overview/metrics (fleet sum). Empty buckets are present with zeros. */
export interface MetricSeries {
  from: string
  to: string
  step_s: number
  points: MetricSample[]
}

/** Query string of the metrics routes: from/to RFC 3339, step a Go duration (≥ 1m, e.g. "5m"). */
export interface MetricsQuery {
  from?: string
  to?: string
  step?: string
}

/** GET /nodes/{id}/config/rendered and POST /profiles/{id}/preview. Secrets are masked. */
export interface RenderedConfig {
  spec: ConfigSpec
  files: Record<string, string>
}

export interface Profile {
  id: string
  name: string
  description: string
  created_at: string
  latest_version: number
  published_version: number | null
  nodes: number
}

export interface ProfileRequest {
  name?: string
  description?: string
  /** Create only: profile id whose newest published spec becomes version 1 (default: built-in defaults). */
  copy_from?: string
}

export interface ConfigVersion {
  id: number
  profile_id: string
  version: number
  spec: ConfigSpec
  comment: string
  created_by: string | null
  created_at: string
  published: boolean
  published_at: string | null
}

export interface VersionCreate {
  spec: ConfigSpec
  comment: string
}

export interface PreviewRequest {
  spec: ConfigSpec
}

export interface VersionDiff {
  a: ConfigVersion
  b: ConfigVersion
}

export interface SpecChange {
  path: string // e.g. "upstreams.servers[0].weight"; "" = whole spec
  op: 'add' | 'remove' | 'replace'
  old: unknown // null for add
  new: unknown // null for remove
}

/** GET /profiles/{id}/versions/{a}/diff/{b}: both versions plus the changes that turn a into b. */
export interface ConfigVersionDiff extends VersionDiff {
  changes: SpecChange[]
}

export interface EnrollmentToken {
  id: string
  node_name: string
  labels: Labels
  profile_id: string | null
  created_by: string | null
  created_at: string
  expires_at: string
  used_at: string | null
  used_by_node: string | null
}

export interface EnrollmentTokenCreate {
  node_name: string
  labels: Labels
  profile_id: string | null
  ttl_hours: number
}

/** The only time the plaintext token is shown. */
export interface EnrollmentTokenCreated {
  id: string
  token: string
  install_command: string
  expires_at: string
}

export type BlocklistSourceKind =
  | 'trustpositif_domains'
  | 'trustpositif_ips'
  | 'url_domains'
  | 'url_ips'
  | 'manual_domains'
  | 'manual_ips'
  | 'rpz_domains'
  | 'whitelist'
  | 'whitelist_url'

export interface BlocklistSource {
  id: string
  name: string
  kind: BlocklistSourceKind
  /** Config profiles that share the source; empty = global (shared by all profiles). */
  profile_ids: string[]
  profile_names: string[]
  /** First profile, kept for single-profile clients; "" = global. */
  profile_id: string
  profile_name: string
  url: string
  content: string
  enabled: boolean
  etag: string
  last_modified: string
  last_fetch_at: string | null
  last_status: string
  entries: number
  created_at: string
  updated_at: string
}

export interface BlocklistSourceCreate {
  name: string
  kind: BlocklistSourceKind
  /** Owning config profiles; empty/omitted = global (shared by all profiles). */
  profile_ids?: string[]
  /** Legacy single profile; folded into profile_ids when that is absent. */
  profile_id?: string
  url: string
  content: string
  enabled?: boolean
}

export interface BlocklistSourcePatch {
  name?: string
  /** Replace the source's profile set (empty = global). */
  profile_ids?: string[]
  /** Legacy single-profile move ("" = global); ignored when profile_ids is set. */
  profile_id?: string
  url?: string
  content?: string
  enabled?: boolean
}

/** An RPZ master the panel pulls the blocklist zone from via AXFR/IXFR (SPEC §7.7). */
export interface RPZUpstream {
  id: string
  name: string
  upstream: string
  zone: string
  has_tsig: boolean
  interval_s: number
  serial: number
  total_domains: number
  last_sync_at: string | null
  last_error: string
  source_id: string
  /** Config profiles that share the RPZ master; empty = global. */
  profile_ids: string[]
  profile_names: string[]
  /** First profile, kept for single-profile clients; "" = global. */
  profile_id: string
  profile_name: string
  created_at: string
  updated_at: string
}

/** TSIG secret is write-only: set both tsig_key and tsig_secret, or neither. */
export interface RPZUpstreamCreate {
  name: string
  upstream: string
  zone: string
  tsig_key?: string
  tsig_secret?: string
  interval_s?: number
  /** Owning config profiles; empty/omitted = global. */
  profile_ids?: string[]
  /** Legacy single profile; folded into profile_ids when that is absent. */
  profile_id?: string
}

export interface RPZUpstreamPatch {
  name?: string
  upstream?: string
  zone?: string
  /** Replace the RPZ master's profile set (empty = global). */
  profile_ids?: string[]
  /** Legacy single-profile move ("" = global); ignored when profile_ids is set. */
  profile_id?: string
  /** "" clears TSIG. */
  tsig_key?: string
  tsig_secret?: string
  interval_s?: number
}

export type BuildStatus = 'running' | 'ok' | 'failed' | 'skipped'
export interface BlocklistBuild {
  id: number
  /** Config profile the build belongs to; "" = the global build. */
  profile_id: string
  profile_name: string
  started_at: string
  finished_at: string | null
  status: BuildStatus
  trigger: 'schedule' | 'manual'
  domains: number
  ips: number
  whitelisted: number
  skipped: number
  size_bytes: number
  sha256: string
  error: string
  added: number
  removed: number
}

/** GET /blocklist/profiles: every config profile plus its blocklist scope. */
export interface BlocklistProfile {
  id: string
  name: string
  description: string
  source_count: number
  /** The profile's own newest build, if any. */
  own_build: BlocklistBuild | null
  /** The build the profile is actually served (its own, or the global one). */
  effective_build: BlocklistBuild | null
  /** True when the profile has no own build and inherits the global one. */
  uses_global: boolean
}

export interface BlocklistLookup {
  name: string
  blocked: boolean
  match: string // the entry that matched (the name itself or a parent)
  /** An active allowlist entry covers the name/IP; blocked may still be true until the next build. */
  allowed: boolean
  allow_entry: AllowEntry | null
  /** When match was last added; null when it predates change tracking. */
  blocked_since: string | null
  history: BlocklistChange[] // the name and its parents, newest first
}

/** A name entering (added) or leaving the blocklist in a build. */
/** GET /blocklist/builds/{id}/changes: q = substring, limit 1..1000 (default 200). */
export interface BlocklistChangesQuery {
  q?: string
  kind?: 'added' | 'removed' // default both, added first
  limit?: number
  offset?: number
}

export interface BlocklistChange {
  build_id: number
  name: string
  added: boolean
  at: string // the build's finish time
}

/** SPEC §7.5: names/IPs never blocked (list mistakes such as shared CDN space). */
export type AllowKind = 'domain' | 'ip'
export interface AllowEntry {
  id: string
  kind: AllowKind
  value: string // normalized: lowercase name without trailing dot, or an address / masked CIDR
  reason: string
  created_by_email: string
  created_at: string
  expires_at: string | null // null = permanent
}
export interface AllowEntryCreate {
  kind: AllowKind
  value: string
  reason: string
  expires_at?: string // RFC 3339, must be in the future
}

/** SPEC §10: read-only API token (Authorization: Bearer djt_…); the secret is never listed. */
export interface APIToken {
  id: string
  name: string
  prefix: string // first 8 characters, for display
  created_by_email: string
  created_at: string
  last_used_at: string | null
  expires_at: string | null // null = never
  revoked: boolean
}
export interface APITokenCreate {
  name: string
  expires_in_days?: number // omitted/0 = never
}
/** Create response: the only time `token` is returned. */
export interface APITokenCreated extends APIToken {
  token: string
}

export interface BlockedReportQuery {
  from?: string
  to?: string
  node_id?: string
  limit?: number
}

export type CSVKind = 'summary' | 'monthly' | 'top'

export interface BlockedByNode {
  node_id: string
  node_name: string
  count: number
}
export interface BlockedByMonth {
  month: string // YYYY-MM
  count: number
}
export interface TopDomain {
  qname: string
  count: number
}
export interface BlockedReport {
  total: number
  by_node: BlockedByNode[]
  by_month: BlockedByMonth[]
  top_domains: TopDomain[]
}

// ─── §19 Analytics (analytics.go) ──────────────────────────────────────────
/** nxdomain_clients: client addresses (IPv6 per /64) by NXDOMAIN answers; only while analytics_client_tracking is on. */
export type AnalyticsKind = 'queried' | 'queried_grouped' | 'nxdomain' | 'servfail' | 'nxdomain_clients'

/** Group keys of group=pattern, in the order the panel checks them. */
export type AnalyticsPattern = 'reverse' | 'service' | 'local' | 'random' | 'other'

/**
 * from/to are dates YYYY-MM-DD (default: last 7 days); kind defaults to queried; limit 1..1000 (default 100).
 * group (nxdomain/servfail; pattern: nxdomain only) fills groups; group_key narrows top to one group.
 */
export interface AnalyticsQuery {
  from?: string
  to?: string
  node_id?: string
  kind?: AnalyticsKind
  limit?: number
  group?: 'domain' | 'pattern'
  group_key?: string
}

export interface AnalyticsDay {
  day: string // YYYY-MM-DD
  total: number
  by_rcode: Record<string, number>
  blocked: number
}

/** share is 0..1 of total (queried kinds) or of by_rcode NXDOMAIN/SERVFAIL; approximate = sampled or Space-Saving error. */
export interface AnalyticsTopEntry {
  rank: number
  name: string
  count: number
  share: number
  approximate: boolean
}

/** A node's part of the range; by_day lines up with the report's by_day, days = days it reported. */
export interface AnalyticsNode {
  node_id: string
  name: string
  total: number
  by_rcode: Record<string, number>
  by_day: number[]
  days: number
}

/** An audited change that can move the numbers; node_id when it concerns one node. */
export interface AnalyticsEvent {
  at: string
  action: string
  label: string
  node_id?: string
}

export interface AnalyticsGroup {
  key: string
  names: number
  count: number
  share: number
  examples: string[]
  approximate: boolean
}

export interface AnalyticsReport {
  from: string
  to: string
  total: number
  by_qtype: Record<string, number>
  by_rcode: Record<string, number>
  by_day: AnalyticsDay[]
  by_node: AnalyticsNode[]
  blocked: number
  /** From node counters, kept for metrics_retention_days only: both 0 for older ranges. */
  cache_hits: number
  cache_misses: number
  events: AnalyticsEvent[]
  top: AnalyticsTopEntry[]
  /** With group: the largest groups, how many there are, and the sum of every stored name of the kind. */
  groups?: AnalyticsGroup[]
  groups_total?: number
  itemised?: number
}

/** GET /analytics/name: one name's daily counts and node split. */
export interface AnalyticsNameReport {
  name: string
  kind: AnalyticsKind
  from: string
  to: string
  total: number
  by_day: { day: string; count: number }[]
  by_node: { node_id: string; name: string; count: number }[]
  approximate: boolean
}

export interface Offender {
  id: number
  node_id: string
  node_name: string
  client: string
  stage: OffenderStage
  reason: string
  first_seen: string
  last_seen: string
  blocks: number
  closed: boolean
}

export interface OffendersQuery {
  active?: boolean
  node_id?: string
}

export interface AuditEntry {
  id: number
  at: string
  user_id: string | null
  user_email: string
  action: string
  target_type: string
  target_id: string
  details: unknown
  ip: string
}

export interface AuditQuery {
  limit?: number
  before?: number // audit id; returns older entries
}

/** PUT decodes over the current values, so a partial body is fine. public_url "" = DNSJOS_PUBLIC_URL. */
export interface Settings {
  blocklist_build_interval_minutes: number
  metrics_retention_days: number
  blocked_retention_days: number
  analytics_retention_days: number
  agent_poll_interval_s: number
  agent_heartbeat_interval_s: number
  public_url: string
  blocklist_download_segments: number // 1..16 parallel byte ranges per large download; 1 = single stream
  /** Count NXDOMAIN answers per client on the nodes; turning it off deletes the stored client rows. */
  analytics_client_tracking: boolean
}

export interface Overview {
  nodes: Partial<Record<NodeStatus, number>> // by status; missing = 0
  nodes_total: number
  qps: number
  cache_hit_ratio: number
  blocked_24h: number
  current_build: BlocklistBuild | null
  active_offenders: number
}

// ─── §18 upgrades (upgrades.go) ────────────────────────────────────────────
/** GET /nodes/{id}/versions */
export interface NodeVersions {
  installed: string
  candidate: string
  available: string[]
  series: string
  inventory_at: string | null
  last_upgrade: UpgradeResult | null
  upgrade_in_progress: boolean
  agent_version: string
  panel_agent_version: string
  agent_outdated: boolean
}

export type UpgradeRunStatus = 'running' | 'paused' | 'done' | 'failed' | 'aborted'
export type UpgradeStepStatus = 'pending' | 'running' | 'ok' | 'failed' | 'skipped'

export interface UpgradeRunStep {
  position: number
  node_id: string
  node_name: string
  status: UpgradeStepStatus
  started_at: string | null
  finished_at: string | null
  message: string
  from_version: string
  to_version: string
}

export interface UpgradeRun {
  id: number
  /** config = a staged profile publish (target_version is the profile version). */
  kind: UpgradeKind | 'config'
  target_version: string
  profile_id: string | null
  status: UpgradeRunStatus
  created_by: string | null
  created_at: string
  finished_at: string | null
  message: string
  steps: UpgradeRunStep[]
}

/** node_ids omitted = every live node, least busy first. target_version: required for dnsdist, "" for agent = embedded version. */
export interface UpgradeRunCreate {
  kind: UpgradeKind
  target_version: string
  node_ids?: string[]
}

export type UpgradeAction = 'pause' | 'resume' | 'abort'

/** GET /meta */
export interface Meta {
  panel_version: string
  agent_version: string
  supported_series: string[]
}

// ─── §15 Branding (branding.go) — public, no session needed ────────────────
export type BrandingAssetKey =
  | 'login_logo'
  | 'navbar_light'
  | 'navbar_dark'
  | 'login_bg'
  | 'login_bg_mobile'
  | 'cloud'
  | 'favicon_ico'
  | 'icon_192'
  | 'icon_512'
  | 'apple_touch'

/** GET /api/v1/branding. Each asset is a cache-busted URL ('/branding/<file>?v=<mtime>') or null when absent. */
export interface Branding {
  name: string
  tagline: string
  assets: Record<BrandingAssetKey, string | null>
}

// ─── §20 Recursors (recursor.go) ───────────────────────────────────────────
export type RecursorKind = 'pdns' | 'unbound'
export const RECURSOR_KINDS: RecursorKind[] = ['pdns', 'unbound']

export interface RecursorSettings {
  allow_extra: string[]
  ecs: boolean
  ecs_zones: string[]
  /** 0 = sized from the host's RAM. */
  cache_mb: number
}

export interface RecursorUser {
  node_id: string
  node_name: string
  address: string
  ecs: boolean
}

export interface Recursor {
  id: string
  name: string
  kind: RecursorKind
  hostname: string
  public_ip: string
  listen_ip: string
  listen_ipv6: string
  status: NodeStatus
  settings: RecursorSettings
  enrolled_at: string | null
  last_seen_at: string | null
  agent_version: string
  agent_outdated: boolean
  resolver_version: string
  os: string
  arch: string
  applied_config_version: number | null
  desired_config_version: number
  config_in_sync: boolean
  last_error: string
  created_at: string
  qps: number
  cache_hit_ratio: number
  latency_avg_ms: number
  allow: string[]
  used_by: RecursorUser[]
}

export interface RecursorPatch {
  name?: string
  public_ip?: string
  settings?: RecursorSettings
}

export interface RecursorTokenCreate {
  name: string
  kind: RecursorKind
  ttl_hours: number
}

export interface RecursorTokenCreated {
  id: string
  token: string
  install_command: string
  expires_at: string
}

export interface RecursorToken {
  id: string
  name: string
  kind: RecursorKind
  created_by: string | null
  created_at: string
  expires_at: string
  used_at: string | null
  used_by: string | null
}

export interface RecursorCounters {
  queries: number
  cache_hits: number
  cache_misses: number
  servfail: number
  outgoing: number
}

export interface RecursorHeartbeat {
  time: string
  agent_version: string
  resolver_version: string
  os: string
  uptime_s: number
  resolver_running: boolean
  probe_ok: boolean
  probe_error: string
  probe_ms: number
  applied_config_version: number
  apply_error: string
  stats_error: string
  listen_ip: string
  listen_ipv6: string
  system: SystemStats
  counters: RecursorCounters
  latency_avg_ms: number
  acked_commands: number[] | null
  last_upgrade?: UpgradeResult
}

export interface RecursorLive {
  recursor_id: string
  heartbeat: RecursorHeartbeat | null
  received_at: string | null
}

export interface RecursorMetricSample {
  ts: string
  queries: number
  cache_hits: number
  cache_misses: number
  servfail: number
  outgoing: number
  latency_avg_ms: number
  qps: number
  cache_hit_ratio: number
  servfail_ratio: number
  outgoing_qps: number
}

export interface RecursorMetricSeries {
  from: string
  to: string
  step_s: number
  points: RecursorMetricSample[]
}

// ─── alerts (SPEC §21) ──────────────────────────────────────────────────────

export interface Alert {
  id: number
  rule: string
  /** node/recursor/RPZ upstream id, build id or profile id; "" = fleet-wide */
  subject: string
  severity: 'warning' | 'critical'
  summary: string
  /** pending: seen, not announced yet (still within its hold time) */
  state: 'pending' | 'firing' | 'resolved'
  /** panel path, e.g. /nodes/<id> */
  link: string
  started_at: string
  last_seen_at: string
  resolved_at: string | null
}

/** Secrets are write-only: only whether they are set comes back. */
export interface AlertChannels {
  enabled: boolean
  telegram_chat_id: string
  has_telegram_token: boolean
  has_webhook: boolean
  webhook_host: string
  last_sent_at: string | null
  last_error: string
}

/** Omitted keeps a field; "" removes it. */
export interface AlertChannelsUpdate {
  enabled?: boolean
  telegram_bot_token?: string
  telegram_chat_id?: string
  webhook_url?: string
}

export interface AlertTestResult {
  channel: 'telegram' | 'webhook'
  ok: boolean
  error?: string
}

// ─── database backups (SPEC §22) ────────────────────────────────────────────

export interface Backup {
  id: number
  started_at: string
  finished_at: string | null
  status: 'running' | 'ok' | 'failed'
  trigger: 'schedule' | 'manual'
  object_key: string
  size_bytes: number
  /** of the encrypted object */
  sha256: string
  error: string
}

/** The R2 secret is write-only. */
export interface BackupSettings {
  enabled: boolean
  /** HH:MM in `timezone` */
  time: string
  timezone: string
  r2_account_id: string
  r2_bucket: string
  r2_access_key_id: string
  has_r2_secret: boolean
  /** DNSJOS_BACKUP_PASSPHRASE: usable, unset, or under 16 characters */
  passphrase: 'ok' | 'missing' | 'short'
  next_run_at: string | null
}

/** Omitted keeps a field; "" removes the secret. */
export interface BackupSettingsUpdate {
  enabled?: boolean
  time?: string
  timezone?: string
  r2_account_id?: string
  r2_bucket?: string
  r2_access_key_id?: string
  r2_secret_access_key?: string
}
