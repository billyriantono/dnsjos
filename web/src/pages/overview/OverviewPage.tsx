import { Link } from 'react-router'
import { LuActivity, LuCircleCheck, LuDatabaseZap, LuOctagonAlert, LuServer, LuShieldAlert, LuShieldBan, LuListChecks, LuTriangleAlert } from 'react-icons/lu'

import { PageHeader } from '@/components/PageHeader'
import { StatCard } from '@/components/StatCard'
import { MetricChart } from '@/components/nodes/MetricChart'
import { toRows } from '@/components/nodes/metrics'
import { NodesTable } from '@/components/nodes/NodesTable'
import { TimeAgo } from '@/components/TimeAgo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { useAlerts, useFleetMetrics, useNodes, useOverview } from '@/lib/api/client'
import type { Alert } from '@/lib/api/types'
import { fmtAgo, fmtCompact, fmtNumber, fmtPercent, fmtQps, shortSha } from '@/lib/format'

export default function OverviewPage() {
  const ov = useOverview()
  const metrics = useFleetMetrics()
  const nodes = useNodes()
  const o = ov.data
  const rows = toRows(metrics.data)
  const build = o?.current_build
  const loading = ov.isPending

  return (
    <>
      <PageHeader title="Overview" description="Fleet health at a glance." />
      {ov.error && <p className="text-sm text-destructive">Could not load the overview: {ov.error.message}</p>}
      <NeedsAttention />
      <div className="stagger grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatCard
          title="Nodes online"
          icon={LuServer}
          loading={loading}
          value={`${o?.nodes.online ?? 0} / ${o?.nodes_total ?? 0}`}
          hint={o && [o.nodes.degraded && `${o.nodes.degraded} degraded`, o.nodes.offline && `${o.nodes.offline} offline`].filter(Boolean).join(' · ')}
        />
        <StatCard title="Fleet QPS" icon={LuActivity} loading={loading} value={fmtQps(o?.qps)} />
        <StatCard title="Cache hit" icon={LuDatabaseZap} loading={loading} value={fmtPercent(o?.cache_hit_ratio)} />
        <StatCard title="Blocked 24 h" icon={LuShieldBan} loading={loading} value={fmtCompact(o?.blocked_24h)} hint={`${fmtNumber(o?.blocked_24h)} queries`} />
        <StatCard title="Offenders" icon={LuShieldAlert} loading={loading} value={fmtNumber(o?.active_offenders)} hint={<Link to="/offenders" className="hover:underline">View offenders</Link>} />
        <StatCard
          title="Blocklist"
          icon={LuListChecks}
          loading={loading}
          value={build ? fmtAgo(build.finished_at ?? build.started_at) : 'none'}
          hint={build ? `${fmtCompact(build.domains)} domains · ${shortSha(build.sha256)}` : 'No build published yet'}
        />
      </div>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <MetricChart title="Fleet queries per second" description="All nodes, last 6 hours" rows={rows} loading={metrics.isPending} series={[{ key: 'qps', label: 'QPS', color: 'var(--chart-1)' }]} />
        <MetricChart
          title="Cache hit ratio"
          description="All nodes, last 6 hours"
          kind="line"
          unit="%"
          domain={[0, 100]}
          rows={rows}
          loading={metrics.isPending}
          series={[{ key: 'hit', label: 'Cache hit %', color: 'var(--chart-2)' }]}
        />
      </div>
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-medium">Nodes</h2>
          <Button asChild variant="ghost" size="sm">
            <Link to="/nodes">All nodes</Link>
          </Button>
        </div>
        <NodesTable rows={nodes.data?.items} loading={nodes.isPending} error={nodes.error} compact />
      </div>
    </>
  )
}

const ALERT_ICON = {
  critical: { icon: LuOctagonAlert, className: 'text-destructive', label: 'Critical' },
  warning: { icon: LuTriangleAlert, className: 'text-warning', label: 'Warning' },
  resolved: { icon: LuCircleCheck, className: 'text-success', label: 'Resolved' },
}

/** Open alerts, critical first, then those resolved in the last 24 hours. Hidden when there are none. */
function NeedsAttention() {
  const { data } = useAlerts()
  const items = data?.items ?? []
  if (!items.length) return null
  const open = items.filter((a) => a.state !== 'resolved').length
  return (
    <Card className="gap-3 py-4">
      <CardHeader className="px-4">
        <CardTitle className="flex items-center gap-2 text-sm">
          Needs attention
          {open > 0 && <Badge variant="secondary">{open} open</Badge>}
        </CardTitle>
      </CardHeader>
      <CardContent className="px-4">
        <ul className="divide-y">
          {items.map((a) => (
            <AlertRow key={a.id} a={a} />
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}

function AlertRow({ a }: { a: Alert }) {
  const resolved = a.state === 'resolved'
  const look = ALERT_ICON[resolved ? 'resolved' : a.severity]
  return (
    <li className={`flex items-start gap-2.5 py-2 text-sm ${resolved ? 'text-muted-foreground' : ''}`}>
      <look.icon className={`mt-0.5 size-4 shrink-0 ${look.className}`} role="img" aria-label={look.label} />
      <Link to={a.link} className="min-w-0 flex-1 hover:underline">
        {a.summary}
      </Link>
      <span className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
        {a.state === 'pending' && (
          <Badge variant="outline" title="Seen, not announced yet: it may clear by itself">
            pending
          </Badge>
        )}
        {resolved ? 'resolved ' : 'started '}
        <TimeAgo date={a.resolved_at ?? a.started_at} />
      </span>
    </li>
  )
}
