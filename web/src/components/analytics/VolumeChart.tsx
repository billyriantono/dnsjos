import { Bar, CartesianGrid, ComposedChart, Line, Rectangle, ReferenceLine, XAxis, YAxis } from 'recharts'

import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { fmtCompact, fmtNumber } from '@/lib/format'

/** One bar: a day, or an hour of a short range. partial = still filling (today, this hour). */
export interface VolumeRow {
  key: string
  label: string // tooltip and table
  tick: string // x axis
  noerror: number
  nxdomain: number
  other: number
  total: number
  blocked: number
  prev?: number
  partial: boolean
}

/** A marker on the bar events fall in; label lists their numbers. */
export interface VolumeMark {
  key: string
  label: string
}

const config = {
  noerror: { label: 'NOERROR', color: 'var(--chart-1)' },
  nxdomain: { label: 'NXDOMAIN', color: 'var(--chart-2)' },
  other: { label: 'Other (SERVFAIL, REFUSED…)', color: 'var(--chart-3)' },
  prev: { label: 'Previous period', color: 'var(--muted-foreground)' },
} satisfies ChartConfig

const SERIES = ['noerror', 'nxdomain', 'other'] as const

export function VolumeChart({ rows, marks }: { rows: VolumeRow[]; marks: VolumeMark[] }) {
  const tick = new Map(rows.map((r) => [r.key, r.tick]))
  const label = new Map(rows.map((r) => [r.key, r.partial ? `${r.label} (so far)` : r.label]))
  const hasPrev = rows.some((r) => r.prev !== undefined)
  return (
    <ChartContainer config={config} className="aspect-auto h-64 w-full">
      <ComposedChart data={rows} margin={{ top: 14, left: 4, right: 4 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="key" tickLine={false} axisLine={false} tickFormatter={(k: string) => tick.get(k) ?? k} minTickGap={16} />
        <YAxis tickLine={false} axisLine={false} width={48} tickFormatter={(v: number) => fmtCompact(v)} />
        <ChartTooltip
          content={<ChartTooltipContent labelFormatter={(k) => label.get(String(k)) ?? String(k)} />}
        />
        <ChartLegend content={<ChartLegendContent />} />
        {SERIES.map((k) => (
          <Bar
            key={k}
            dataKey={k}
            stackId="a"
            fill={`var(--color-${k})`}
            // A surface-coloured edge keeps a gap between stacked segments.
            stroke="var(--card)"
            strokeWidth={1}
            shape={(p) => <Rectangle {...p} fillOpacity={rows[p.index]?.partial ? 0.4 : 1} />}
          />
        ))}
        {hasPrev && <Line dataKey="prev" stroke="var(--color-prev)" strokeWidth={1.5} strokeDasharray="4 4" dot={false} isAnimationActive={false} />}
        {marks.map((m) => (
          <ReferenceLine
            key={m.key}
            x={m.key}
            stroke="var(--muted-foreground)"
            strokeDasharray="2 3"
            label={{ value: m.label, position: 'top', fill: 'var(--muted-foreground)', fontSize: 10 }}
          />
        ))}
      </ComposedChart>
    </ChartContainer>
  )
}

export function VolumeTable({ rows, unit }: { rows: VolumeRow[]; unit: string }) {
  const hasPrev = rows.some((r) => r.prev !== undefined)
  return (
    <div className="max-h-80 overflow-auto rounded-md border">
      <Table>
        <TableHeader className="sticky top-0 bg-card">
          <TableRow>
            <TableHead>{unit}</TableHead>
            {['Total', 'NOERROR', 'NXDOMAIN', 'Other', 'Blocked', ...(hasPrev ? ['Previous'] : [])].map((h) => (
              <TableHead key={h} className="text-right">
                {h}
              </TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((r) => (
            <TableRow key={r.key}>
              <TableCell>
                {r.label}
                {r.partial && <span className="ml-1 text-xs text-muted-foreground">so far</span>}
              </TableCell>
              {[r.total, r.noerror, r.nxdomain, r.other, r.blocked, ...(hasPrev ? [r.prev] : [])].map((v, i) => (
                <TableCell key={i} className="tabular text-right">
                  {fmtNumber(v)}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
