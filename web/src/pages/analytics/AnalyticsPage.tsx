import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import {
  LuActivity,
  LuCalendarDays,
  LuChartColumn,
  LuChartNoAxesColumn,
  LuCircleX,
  LuDownload,
  LuGlobe,
  LuSearchX,
  LuShieldBan,
  LuTable,
  LuTriangleAlert,
  LuX,
  LuZap,
} from 'react-icons/lu'
import { useSearchParams } from 'react-router'

import { NameSheet } from '@/components/analytics/NameSheet'
import { ApproxMark, ShareBar } from '@/components/analytics/shared'
import { VolumeChart, VolumeTable, type VolumeMark, type VolumeRow } from '@/components/analytics/VolumeChart'
import { ymd } from '@/components/analytics/ymd'
import { CopyButton } from '@/components/CopyButton'
import { DataTable, type Column } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { NodeSelect } from '@/components/ops/NodeSelect'
import { PageHeader } from '@/components/PageHeader'
import { StatCard } from '@/components/StatCard'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { addDays, change, coverage, dayCount, perFullDay, previousRange, ratio, split } from '@/lib/analytics'
import { api, useAnalytics, useSettings } from '@/lib/api/client'
import type { AnalyticsGroup, AnalyticsKind, AnalyticsNode, AnalyticsQuery, AnalyticsTopEntry, MetricSeries, MetricsQuery } from '@/lib/api/types'
import { fmtCompact, fmtDateTime, fmtNumber, fmtPercent } from '@/lib/format'

const PRESETS = {
  today: { label: 'Today', range: (n: Date) => [n, n] },
  '7d': { label: 'Last 7 days', range: (n: Date) => [new Date(n.getFullYear(), n.getMonth(), n.getDate() - 6), n] },
  '30d': { label: 'Last 30 days', range: (n: Date) => [new Date(n.getFullYear(), n.getMonth(), n.getDate() - 29), n] },
  month: { label: 'This month', range: (n: Date) => [new Date(n.getFullYear(), n.getMonth(), 1), n] },
  year: { label: 'This year', range: (n: Date) => [new Date(n.getFullYear(), 0, 1), n] },
} satisfies Record<string, { label: string; range: (n: Date) => Date[] }>
type Preset = keyof typeof PRESETS | 'custom'

type View = 'queried' | 'nxdomain' | 'servfail' | 'nxdomain_clients'
type Grouping = 'names' | 'domain' | 'pattern'
const VIEWS: Record<View, { label: string; what: string; empty: string; groupings: Grouping[] }> = {
  queried: { label: 'Top domains', what: 'Queries', empty: 'No queries recorded', groupings: ['names', 'domain'] },
  nxdomain: { label: 'NXDOMAIN', what: 'NXDOMAIN answers', empty: 'No NXDOMAIN answers', groupings: ['names', 'domain', 'pattern'] },
  servfail: { label: 'SERVFAIL', what: 'SERVFAIL answers', empty: 'No SERVFAIL answers', groupings: ['names', 'domain'] },
  nxdomain_clients: { label: 'Clients', what: 'NXDOMAIN answers', empty: 'No client got NXDOMAIN answers', groupings: ['names'] },
}
const GROUPING_LABEL: Record<Grouping, string> = { names: 'Names', domain: 'Registered domain', pattern: 'Pattern' }
const PATTERNS: Record<string, string> = {
  random: 'Machine-made labels (DGA-like): usually malware or a broken app behind one client network.',
  local: 'Single-label and private names (wpad, *.lan, home.arpa) that should not leave the LAN.',
  reverse: 'Reverse lookups of addresses that have no PTR record.',
  service: 'Service discovery names (_dns, _https, SRV records).',
  other: 'Names that match none of the patterns above.',
}

const dayLabel = (d: string) => new Date(`${d}T00:00:00`).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })

/** Change of a ratio in percentage points, for StatCard. */
const points = (cur: number | undefined, prev: number | undefined) =>
  cur === undefined || prev === undefined ? {} : { trend: cur - prev, trendText: `${Math.abs((cur - prev) * 100).toFixed(1)} pt` }

/** Metrics of local days from..to by hour. */
const hourQuery = (from: string, to: string): MetricsQuery => ({
  from: new Date(`${from}T00:00:00`).toISOString(),
  to: new Date(`${addDays(to, 1)}T00:00:00`).toISOString(),
  step: '1h',
})

/** Hourly bars from node counters; hours still to come are dropped. */
function hourRows(cur: MetricSeries, prev: MetricSeries | undefined, multiDay: boolean): VolumeRow[] {
  const now = Date.now()
  return cur.points
    .filter((p) => Date.parse(p.ts) <= now)
    .map((p, i) => {
      const t = new Date(p.ts)
      const hh = t.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
      const dd = dayLabel(ymd(t))
      return {
        key: p.ts,
        label: `${dd}, ${hh}`,
        tick: multiDay && t.getHours() === 0 ? dd : hh,
        noerror: p.noerror,
        nxdomain: p.nxdomain,
        other: Math.max(0, p.queries - p.noerror - p.nxdomain),
        total: p.queries,
        blocked: p.blocked,
        prev: prev?.points[i]?.queries,
        partial: now - t.getTime() < cur.step_s * 1000,
      }
    })
}

export default function AnalyticsPage() {
  // All filters live in the URL so views can be linked (e.g. from a node's detail page).
  const [params, setParams] = useSearchParams()
  const set = (p: Record<string, string | undefined>) =>
    setParams(
      (cur) => {
        for (const [k, v] of Object.entries(p)) {
          if (v) cur.set(k, v)
          else cur.delete(k)
        }
        return cur
      },
      { replace: true },
    )
  const preset = (params.get('range') ?? '7d') as Preset
  // Client tracking off: no Clients tab, and links to it land on NXDOMAIN.
  const tracking = useSettings().data?.analytics_client_tracking ?? false
  const k = params.get('kind') ?? ''
  const view: View = k === 'nxdomain_clients' && !tracking ? 'nxdomain' : Object.hasOwn(VIEWS, k) ? (k as View) : 'queried'
  const grouped = params.get('grouped') === '1'
  const nodeId = params.get('node') ?? ''
  const limit = Number(params.get('limit')) || 100
  const cmp = params.get('cmp') !== '0'
  const g = params.get('group')
  const group: AnalyticsQuery['group'] = view !== 'queried' && (g === 'domain' || g === 'pattern') && VIEWS[view].groupings.includes(g) ? g : undefined
  const gkey = (group && params.get('gkey')) || undefined
  const grouping: Grouping = view === 'queried' ? (grouped ? 'domain' : 'names') : (group ?? 'names')
  const [openName, setOpenName] = useState('')
  const [asTable, setAsTable] = useState(false)
  const today = ymd(new Date())

  const { from, to } = useMemo(() => {
    if (preset in PRESETS) {
      const [f, t] = PRESETS[preset as keyof typeof PRESETS].range(new Date())
      return { from: ymd(f), to: ymd(t) }
    }
    return { from: params.get('from') ?? '', to: params.get('to') ?? '' }
  }, [preset, params])
  const kind: AnalyticsKind = view === 'queried' && grouped ? 'queried_grouped' : view
  const valid = from !== '' && to !== '' && from <= to
  const node_id = nodeId || undefined
  const q = { from, to, node_id, kind, limit, group, group_key: gkey }
  const { data, isPending, isFetching, error } = useAnalytics(q, valid)
  const pr = valid ? previousRange(from, to) : { from: '', to: '' }
  // The previous period only feeds totals: ask for the shortest top list.
  const prev = useAnalytics({ ...pr, node_id, limit: 1 }, valid && cmp)
  const pd = cmp ? prev.data : undefined
  const loading = !valid || isPending

  // Short ranges within the counters' retention get hourly bars.
  const span = valid ? dayCount(from, to) : 0
  const hourly = valid && span <= 2 && from >= addDays(today, -34)
  const metrics = (m: MetricsQuery) => (nodeId ? api.nodes.metrics(nodeId, m) : api.overview.metrics(m))
  const curH = useQuery({
    queryKey: ['analytics', 'hourly', nodeId, from, to],
    queryFn: () => metrics(hourQuery(from, to)),
    enabled: hourly,
    refetchInterval: to >= today ? 60_000 : false,
  })
  const prevH = useQuery({ queryKey: ['analytics', 'hourly', nodeId, pr.from, pr.to], queryFn: () => metrics(hourQuery(pr.from, pr.to)), enabled: hourly && cmp })

  const total = data?.total ?? 0
  const nx = data?.by_rcode.NXDOMAIN ?? 0
  const sf = data?.by_rcode.SERVFAIL ?? 0
  const days = data?.by_day ?? []
  const pdays = pd?.by_day ?? []
  const avg = perFullDay(days, today, (d) => d.total)
  const fullDays = days.filter((d) => d.day < today).length
  const todayTotal = days.find((d) => d.day === today)?.total
  const cache = data && ratio(data.cache_hits, data.cache_hits + data.cache_misses)
  const vs = !pd ? `${from} → ${to}` : pd.from === pd.to ? `vs ${dayLabel(pd.from)}` : `vs ${dayLabel(pd.from)} – ${dayLabel(pd.to)}`
  const queriesTrend = change(avg, pd && perFullDay(pdays, today, (d) => d.total))
  const gaps = data ? coverage(data, pd, today) : []
  const approx = data?.top.some((t) => t.approximate) || data?.groups?.some((t) => t.approximate)

  const dayRows: VolumeRow[] = days.map((d, i) => ({
    key: d.day,
    label: dayLabel(d.day),
    tick: dayLabel(d.day),
    ...split(d.by_rcode, d.total),
    total: d.total,
    blocked: d.blocked,
    prev: pdays[i]?.total,
    partial: d.day === today,
  }))
  const hours = hourly && curH.data ? hourRows(curH.data, cmp ? prevH.data : undefined, span > 1) : undefined
  // Counters older than their retention come back as zeros: keep the daily bars then.
  const byHour = hours?.some((r) => r.total > 0) ?? false
  const rows = byHour && hours ? hours : dayRows
  const chartLoading = loading || (hourly && curH.isPending)

  const nodeName = new Map(data?.by_node.map((n) => [n.node_id, n.name]))
  const events = (data?.events ?? []).filter((e) => {
    const d = ymd(new Date(e.at))
    return d >= from && d <= to
  })
  // Events on the same bar share one marker: "3, 4".
  const marks: VolumeMark[] = []
  events.forEach((e, i) => {
    const at = Date.parse(e.at)
    let key: string | undefined = byHour ? undefined : ymd(new Date(at))
    if (byHour) for (const r of rows) if (Date.parse(r.key) <= at) key = r.key
    const m = marks.find((m) => m.key === key)
    if (m) m.label += `, ${i + 1}`
    else if (key) marks.push({ key, label: String(i + 1) })
  })

  const nameCell = (name: string) => (
    <div className="group flex items-center gap-2">
      <button type="button" className="text-left font-mono text-xs break-all hover:underline" onClick={() => setOpenName(name)}>
        {name}
      </button>
      <CopyButton value={name} className="size-6 shrink-0 opacity-60 group-hover:opacity-100 [&_svg]:size-3" />
    </div>
  )
  const countCell = (r: { count: number; approximate: boolean }) => (
    <span className="tabular inline-flex items-center gap-1">
      {r.approximate && <ApproxMark />}
      {fmtNumber(r.count)}
    </span>
  )
  const columns: Column<AnalyticsTopEntry>[] = [
    { key: 'rank', header: '#', sortValue: (r) => r.rank, cell: (r) => <span className="text-muted-foreground">{r.rank}</span> },
    {
      key: 'name',
      header: view === 'nxdomain_clients' ? 'Client' : grouped && view === 'queried' ? 'Registered domain' : 'Name',
      className: 'whitespace-normal',
      sortValue: (r) => r.name,
      cell: (r) => nameCell(r.name),
    },
    { key: 'count', header: VIEWS[view].what, align: 'right', sortValue: (r) => r.count, cell: countCell },
    { key: 'share', header: 'Share', align: 'right', className: 'hidden sm:table-cell', sortValue: (r) => r.share, cell: (r) => <ShareBar ratio={r.share} /> },
  ]
  const groupColumns: Column<AnalyticsGroup>[] = [
    {
      key: 'key',
      header: GROUPING_LABEL[grouping],
      className: 'whitespace-normal',
      sortValue: (r) => r.key,
      cell: (r) => (
        <button type="button" className="grid text-left hover:underline" onClick={() => set({ gkey: r.key })}>
          <span className={group === 'pattern' ? 'font-medium' : 'font-mono text-xs break-all'}>{r.key}</span>
          {group === 'pattern' && <span className="text-xs text-muted-foreground">{PATTERNS[r.key]}</span>}
        </button>
      ),
    },
    { key: 'names', header: 'Names', align: 'right', sortValue: (r) => r.names, cell: (r) => <span className="tabular">{fmtNumber(r.names)}</span> },
    { key: 'count', header: VIEWS[view].what, align: 'right', sortValue: (r) => r.count, cell: countCell },
    { key: 'share', header: 'Share', align: 'right', className: 'hidden sm:table-cell', sortValue: (r) => r.share, cell: (r) => <ShareBar ratio={r.share} /> },
    {
      key: 'examples',
      header: 'Examples',
      className: 'hidden max-w-64 lg:table-cell',
      cell: (r) => (
        <div className="grid font-mono text-xs text-muted-foreground">
          {r.examples.map((e) => (
            <span key={e} className="truncate" title={e}>
              {e}
            </span>
          ))}
        </div>
      ),
    },
  ]
  const rcodeBase = view === 'queried' ? 0 : (data?.by_rcode[view === 'servfail' ? 'SERVFAIL' : 'NXDOMAIN'] ?? 0)
  const notItemised = group && data?.itemised !== undefined ? rcodeBase - data.itemised : 0

  return (
    <>
      <PageHeader
        title="Analytics"
        description={
          tracking
            ? 'Most-queried domains, failing names, the clients behind them, and query mix across the fleet.'
            : 'Most-queried domains, failing names, and query mix across the fleet. No client addresses are collected.'
        }
        actions={
          <Button variant="outline" size="sm" asChild disabled={!valid}>
            <a href={valid ? api.analytics.csvUrl(q) : undefined} download>
              <LuDownload />
              Export CSV
            </a>
          </Button>
        }
      />

      <Card className="py-4">
        <CardContent className="flex flex-wrap items-end gap-3 px-4">
          <div className="grid gap-1.5">
            <span className="text-xs text-muted-foreground">Period</span>
            <Select value={preset} onValueChange={(v) => set(v === 'custom' ? { range: v, from, to } : { range: v, from: undefined, to: undefined })}>
              <SelectTrigger className="w-40" aria-label="Period">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {Object.entries(PRESETS).map(([k, p]) => (
                  <SelectItem key={k} value={k}>
                    {p.label}
                  </SelectItem>
                ))}
                <SelectItem value="custom">Custom range</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <label className="grid gap-1.5">
            <span className="text-xs text-muted-foreground">From</span>
            <Input type="date" className="w-40" value={from} max={to} onChange={(e) => set({ range: 'custom', from: e.target.value, to })} />
          </label>
          <label className="grid gap-1.5">
            <span className="text-xs text-muted-foreground">To</span>
            <Input type="date" className="w-40" value={to} min={from} onChange={(e) => set({ range: 'custom', from, to: e.target.value })} />
          </label>
          <div className="grid gap-1.5">
            <span className="text-xs text-muted-foreground">Node</span>
            <NodeSelect value={nodeId} onChange={(id) => set({ node: id || undefined })} />
          </div>
          <label className="flex h-9 items-center gap-2 text-sm">
            <Switch checked={cmp} onCheckedChange={(c) => set({ cmp: c ? undefined : '0' })} />
            Compare with previous period
          </label>
          {!valid && <p className="text-sm text-destructive">“From” must be on or before “To”.</p>}
          {error && <p className="text-sm text-destructive">{error.message}</p>}
          {isFetching && !isPending && <span className="text-xs text-muted-foreground">Updating…</span>}
        </CardContent>
      </Card>

      {gaps.length > 0 && (
        <div role="status" className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/5 px-4 py-3 text-sm">
          <LuTriangleAlert className="mt-0.5 size-4 shrink-0 text-warning" />
          <p>
            <span className="font-medium">Incomplete data:</span> {gaps.join('; ')}. Totals{pd ? ' and comparisons' : ''} undercount.
          </p>
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 2xl:grid-cols-6">
        <StatCard
          title="Queries"
          icon={LuActivity}
          value={fmtNumber(total)}
          trend={queriesTrend}
          hint={queriesTrend === undefined ? `${from} → ${to}` : `per day, ${vs}`}
          loading={loading}
        />
        <StatCard
          title="Daily average"
          icon={LuCalendarDays}
          value={fmtCompact(avg ?? todayTotal)}
          hint={avg === undefined ? 'today so far' : `${fullDays} full days${todayTotal !== undefined ? ` · today ${fmtCompact(todayTotal)} so far` : ''}`}
          loading={loading}
        />
        <StatCard
          title="NXDOMAIN"
          icon={LuSearchX}
          value={fmtPercent(ratio(nx, total) ?? 0)}
          {...points(ratio(nx, total), pd && ratio(pd.by_rcode.NXDOMAIN ?? 0, pd.total))}
          trendGood="down"
          hint={`${fmtCompact(nx)} answers`}
          loading={loading}
        />
        <StatCard
          title="SERVFAIL"
          icon={LuCircleX}
          value={fmtPercent(ratio(sf, total) ?? 0, 2)}
          {...points(ratio(sf, total), pd && ratio(pd.by_rcode.SERVFAIL ?? 0, pd.total))}
          trendGood="down"
          hint={`${fmtCompact(sf)} answers`}
          loading={loading}
        />
        <StatCard
          title="Blocked"
          icon={LuShieldBan}
          value={fmtNumber(data?.blocked ?? 0)}
          trend={change(perFullDay(days, today, (d) => d.blocked), pd && perFullDay(pdays, today, (d) => d.blocked))}
          hint={`${fmtPercent(ratio(data?.blocked ?? 0, total) ?? 0, 2)} of queries`}
          loading={loading}
        />
        <StatCard
          title="Cache hit"
          icon={LuZap}
          value={fmtPercent(cache)}
          {...points(cache, pd && ratio(pd.cache_hits, pd.cache_hits + pd.cache_misses))}
          hint={cache === undefined ? 'no node counters for this range' : `${fmtCompact(data?.cache_hits)} hits`}
          loading={loading}
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{byHour ? 'Hourly queries' : 'Daily answers'}</CardTitle>
          <CardDescription>
            {byHour ? 'Queries per hour from node counters (the agent health probe included)' : 'Answers per day by response code'},{' '}
            {nodeId ? 'selected node' : 'all nodes'}.{rows.some((r) => r.partial) && ' The faded bar is still filling.'}
            {rows.some((r) => r.prev !== undefined) && ' Dashed line: the previous period.'}
          </CardDescription>
          <CardAction>
            <Tabs value={asTable ? 'table' : 'chart'} onValueChange={(v) => setAsTable(v === 'table')}>
              <TabsList className="h-8" aria-label="Show as">
                <TabsTrigger value="chart" className="px-2.5 text-xs">
                  <LuChartColumn /> Chart
                </TabsTrigger>
                <TabsTrigger value="table" className="px-2.5 text-xs">
                  <LuTable /> Table
                </TabsTrigger>
              </TabsList>
            </Tabs>
          </CardAction>
        </CardHeader>
        <CardContent className="grid gap-4">
          {chartLoading ? (
            <Skeleton className="h-64 w-full" />
          ) : total === 0 && !byHour ? (
            <EmptyState
              icon={LuChartNoAxesColumn}
              title="No queries recorded in this period"
              description="Nodes report analytics every minute when it is enabled in their profile."
              className="h-64"
            />
          ) : asTable ? (
            <VolumeTable rows={rows} unit={byHour ? 'Hour' : 'Day'} />
          ) : (
            <VolumeChart rows={rows} marks={marks} />
          )}
          {events.length > 0 && (
            <ol className="grid max-h-32 gap-1 overflow-y-auto text-xs text-muted-foreground" aria-label="Changes in this period">
              {events.map((e, i) => {
                const node = e.node_id && nodeName.get(e.node_id)
                return (
                  <li key={`${e.at}-${i}`} className="flex items-baseline gap-2">
                    <span className="tabular inline-flex size-4 shrink-0 items-center justify-center rounded-full border text-[10px]">{i + 1}</span>
                    <span className="tabular shrink-0">{fmtDateTime(e.at)}</span>
                    <span className="text-foreground">
                      {e.label}
                      {node && !e.label.includes(node) ? ` on ${node}` : ''}
                    </span>
                  </li>
                )
              })}
            </ol>
          )}
        </CardContent>
      </Card>

      {!nodeId && (data?.by_node.length ?? 0) > 1 && (
        <NodesCard nodes={data!.by_node} total={total} days={days.map((d) => d.day)} today={today} onPick={(id) => set({ node: id })} />
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader className="gap-3">
            <Tabs value={view} onValueChange={(v) => set({ kind: v === 'queried' ? undefined : v, gkey: undefined })}>
              <div className="flex flex-wrap items-center gap-2">
                <TabsList aria-label="List">
                  {Object.entries(VIEWS)
                    .filter(([k]) => tracking || k !== 'nxdomain_clients')
                    .map(([k, v]) => (
                      <TabsTrigger key={k} value={k} className="px-3">
                        {v.label}
                      </TabsTrigger>
                    ))}
                </TabsList>
                {VIEWS[view].groupings.length > 1 && (
                  <Select
                    value={grouping}
                    onValueChange={(v) =>
                      view === 'queried' ? set({ grouped: v === 'domain' ? '1' : undefined }) : set({ group: v === 'names' ? undefined : v, gkey: undefined })
                    }
                  >
                    <SelectTrigger size="sm" className="w-48" aria-label="Group by">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {VIEWS[view].groupings.map((g) => (
                        <SelectItem key={g} value={g}>
                          {g === 'names' ? 'Each name' : `By ${GROUPING_LABEL[g].toLowerCase()}`}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
                <Select value={String(limit)} onValueChange={(v) => set({ limit: v === '100' ? undefined : v })}>
                  <SelectTrigger size="sm" className="ml-auto w-28" aria-label="Rows">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {[25, 100, 500, 1000].map((n) => (
                      <SelectItem key={n} value={String(n)}>
                        Top {n}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </Tabs>
            {gkey && group && (
              <Button variant="secondary" size="sm" className="w-fit" onClick={() => set({ gkey: undefined })}>
                {GROUPING_LABEL[group]}: <code className="font-mono">{gkey}</code>
                <LuX aria-label="Show all groups" />
              </Button>
            )}
            <CardDescription>
              {view === 'nxdomain_clients'
                ? 'Client addresses (IPv6 per /64) by NXDOMAIN answers; share is of all NXDOMAIN answers. Each node keeps its top 100 a day, for 30 days.'
                : view === 'queried'
                  ? grouped
                    ? 'Grouped by registered domain (www.example.com and api.example.com count as example.com).'
                    : 'Exact query names.'
                  : gkey
                    ? `Names in ${gkey}. ${group === 'pattern' ? (PATTERNS[gkey] ?? '') : ''}`
                    : group
                      ? `${fmtNumber(data?.groups_total ?? 0)} ${group === 'pattern' ? 'patterns' : 'registered domains'}; pick one to see its names. Share is of all ${view.toUpperCase()} answers.`
                      : `Names answered with ${view.toUpperCase()}; share is of all ${view.toUpperCase()} answers.`}{' '}
              {!group || gkey ? 'Pick a name to see its trend.' : ''}
              {notItemised > 0 && (
                <>
                  {' '}
                  {fmtCompact(notItemised)} answers ({fmtPercent(ratio(notItemised, rcodeBase))}) are from names below each node’s daily top list and are not
                  grouped.
                </>
              )}
              {approx && (
                <>
                  {' '}
                  <ApproxMark /> marks approximate counts.
                </>
              )}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {group && !gkey ? (
              <DataTable
                columns={groupColumns}
                rows={valid ? data?.groups : undefined}
                loading={loading}
                error={error}
                rowKey={(r) => r.key}
                defaultSort={{ key: 'count', desc: true }}
                skeletonRows={8}
                empty={<EmptyState icon={LuGlobe} title={VIEWS[view].empty} />}
              />
            ) : (
              <DataTable
                columns={columns}
                rows={valid ? data?.top : undefined}
                loading={loading}
                error={error}
                rowKey={(r) => r.name}
                defaultSort={{ key: 'rank' }}
                skeletonRows={10}
                empty={<EmptyState icon={LuGlobe} title={VIEWS[view].empty} />}
              />
            )}
          </CardContent>
        </Card>
        <div className="grid content-start gap-4">
          <Breakdown title="Query types" data={data?.by_qtype} total={total} loading={loading} />
          <Breakdown
            title="Response codes"
            data={data?.by_rcode}
            total={total}
            loading={loading}
            color={(n) => (n === 'NOERROR' ? 'bg-chart-1' : n === 'NXDOMAIN' ? 'bg-chart-2' : 'bg-chart-3')}
          />
        </div>
      </div>

      <NameSheet name={openName} kind={kind} from={from} to={to} nodeId={node_id} onClose={() => setOpenName('')} />
    </>
  )
}

function NodesCard(props: { nodes: AnalyticsNode[]; total: number; days: string[]; today: string; onPick: (id: string) => void }) {
  const { nodes, total, days, today, onPick } = props
  const elapsed = days.filter((d) => d <= today).length
  const columns: Column<AnalyticsNode>[] = [
    {
      key: 'name',
      header: 'Node',
      sortValue: (n) => n.name,
      cell: (n) => (
        <button type="button" className="font-medium hover:underline" onClick={() => onPick(n.node_id)}>
          {n.name}
        </button>
      ),
    },
    { key: 'total', header: 'Queries', align: 'right', sortValue: (n) => n.total, cell: (n) => <span className="tabular">{fmtNumber(n.total)}</span> },
    { key: 'share', header: 'Share', align: 'right', className: 'hidden sm:table-cell', sortValue: (n) => n.total, cell: (n) => <ShareBar ratio={ratio(n.total, total) ?? 0} /> },
    ...(['NXDOMAIN', 'SERVFAIL'] as const).map(
      (rc): Column<AnalyticsNode> => ({
        key: rc,
        header: rc,
        align: 'right',
        sortValue: (n) => ratio(n.by_rcode[rc] ?? 0, n.total),
        cell: (n) => <span className="tabular">{fmtPercent(ratio(n.by_rcode[rc] ?? 0, n.total), rc === 'SERVFAIL' ? 2 : 1)}</span>,
      }),
    ),
    {
      key: 'days',
      header: 'Days',
      align: 'right',
      sortValue: (n) => n.days,
      cell: (n) => (
        <span className={n.days < elapsed ? 'tabular font-medium text-warning' : 'tabular text-muted-foreground'}>
          {n.days}/{elapsed}
        </span>
      ),
    },
    {
      key: 'trend',
      header: 'Per day',
      align: 'right',
      className: 'hidden md:table-cell',
      cell: (n) => <Spark values={n.by_day.filter((_, i) => days[i] < today)} />,
    },
  ]
  return (
    <Card>
      <CardHeader>
        <CardTitle>Nodes</CardTitle>
        <CardDescription>Each node’s share of the period. Pick one to filter the page by it.</CardDescription>
      </CardHeader>
      <CardContent>
        <DataTable columns={columns} rows={nodes} rowKey={(n) => n.node_id} defaultSort={{ key: 'total', desc: true }} />
      </CardContent>
    </Card>
  )
}

/** Daily totals as a 64×20 line; full days only. */
function Spark({ values }: { values: number[] }) {
  if (values.length < 2) return null
  const max = Math.max(1, ...values)
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * 62 + 1).toFixed(1)},${(19 - (v / max) * 18).toFixed(1)}`).join(' ')
  return (
    <svg width={64} height={20} viewBox="0 0 64 20" className="ml-auto text-muted-foreground" aria-hidden>
      <polyline points={pts} fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  )
}

function Breakdown(props: { title: string; data?: Record<string, number>; total: number; loading: boolean; color?: (name: string) => string }) {
  const { title, data, total, loading, color = () => 'bg-foreground/35' } = props
  const rows = Object.entries(data ?? {})
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1])
  const top = rows.slice(0, 10)
  const rest = rows.slice(10).reduce((s, [, n]) => s + n, 0)
  if (rest) top.push(['other', rest])
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-sm">{title}</CardTitle>
      </CardHeader>
      <CardContent>
        {loading ? (
          <Skeleton className="h-40 w-full" />
        ) : top.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">No data</p>
        ) : (
          <ul className="grid gap-2 text-sm">
            {top.map(([name, n]) => (
              <li key={name} className="grid grid-cols-[5.5rem_1fr_auto] items-center gap-2">
                <span className="truncate font-mono text-xs">{name}</span>
                <div className="h-2 overflow-hidden rounded-full bg-muted">
                  <div className={`h-full rounded-full ${color(name)}`} style={{ width: `${total ? (n / total) * 100 : 0}%` }} />
                </div>
                <span className="tabular w-24 text-right text-xs text-muted-foreground">
                  {fmtCompact(n)} · {fmtPercent(total ? n / total : 0)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
