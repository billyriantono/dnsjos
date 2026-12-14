import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from 'recharts'

import { ApproxMark, ShareBar } from '@/components/analytics/shared'
import { CopyButton } from '@/components/CopyButton'
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { Skeleton } from '@/components/ui/skeleton'
import { useAnalyticsName } from '@/lib/api/client'
import type { AnalyticsKind } from '@/lib/api/types'
import { fmtCompact, fmtNumber } from '@/lib/format'

const WHAT: Record<AnalyticsKind, { label: string; color: string }> = {
  queried: { label: 'Queries', color: 'var(--chart-4)' },
  queried_grouped: { label: 'Queries', color: 'var(--chart-4)' },
  nxdomain: { label: 'NXDOMAIN answers', color: 'var(--chart-2)' },
  servfail: { label: 'SERVFAIL answers', color: 'var(--chart-3)' },
  nxdomain_clients: { label: 'NXDOMAIN answers', color: 'var(--chart-2)' },
}

const dayLabel = (d: string) => new Date(`${d}T00:00:00`).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })

/** One name's daily counts and node split; open while name is non-empty. */
export function NameSheet(props: { name: string; kind: AnalyticsKind; from: string; to: string; nodeId?: string; onClose: () => void }) {
  const { name, kind, from, to, nodeId, onClose } = props
  const { data, isPending, error } = useAnalyticsName({ name, kind, from, to, node_id: nodeId })
  const what = WHAT[kind]
  const config = { count: { label: what.label, color: what.color } } satisfies ChartConfig
  return (
    <Sheet open={name !== ''} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2 pr-6">
            <code className="font-mono text-sm break-all">{name}</code>
            <CopyButton value={name} className="size-6 shrink-0 [&_svg]:size-3" />
          </SheetTitle>
          <SheetDescription>
            {what.label}, {from} → {to}
            {nodeId ? ', selected node' : ', all nodes'}.
          </SheetDescription>
        </SheetHeader>
        <div className="grid gap-6 overflow-y-auto px-4 pb-6">
          {error ? (
            <p className="text-sm text-destructive">{error.message}</p>
          ) : isPending || !data ? (
            <Skeleton className="h-48 w-full" />
          ) : (
            <>
              <div className="tabular flex items-baseline gap-2 font-display text-3xl">
                {data.approximate && <ApproxMark />}
                {fmtNumber(data.total)}
                <span className="font-sans text-sm text-muted-foreground">{what.label.toLowerCase()}</span>
              </div>
              <ChartContainer config={config} className="aspect-auto h-48 w-full">
                <BarChart data={data.by_day} margin={{ left: 4, right: 4 }}>
                  <CartesianGrid vertical={false} />
                  <XAxis dataKey="day" tickLine={false} axisLine={false} tickFormatter={dayLabel} minTickGap={16} />
                  <YAxis tickLine={false} axisLine={false} width={44} tickFormatter={(v: number) => fmtCompact(v)} />
                  <ChartTooltip content={<ChartTooltipContent labelFormatter={(v) => dayLabel(String(v))} />} />
                  <Bar dataKey="count" fill="var(--color-count)" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ChartContainer>
              {data.by_node.length > 0 && (
                <div className="grid gap-2">
                  <h3 className="text-xs font-medium tracking-[0.2em] text-muted-foreground uppercase">By node</h3>
                  <ul className="grid gap-2 text-sm">
                    {data.by_node.map((n) => (
                      <li key={n.node_id} className="grid grid-cols-[1fr_auto_auto] items-center gap-3">
                        <span className="truncate">{n.name}</span>
                        <span className="tabular text-xs text-muted-foreground">{fmtNumber(n.count)}</span>
                        <ShareBar ratio={data.total ? n.count / data.total : 0} />
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  )
}
