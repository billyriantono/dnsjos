import type { AnalyticsDay, AnalyticsReport } from './api/types.ts'

/** YYYY-MM-DD plus n days (calendar arithmetic, no time zone involved). */
export function addDays(day: string, n: number) {
  const d = new Date(`${day}T00:00:00Z`)
  d.setUTCDate(d.getUTCDate() + n)
  return d.toISOString().slice(0, 10)
}

/** Days from..to inclusive. */
export const dayCount = (from: string, to: string) => Math.round((Date.parse(to) - Date.parse(from)) / 864e5) + 1

/** The period of the same length that ends the day before from. */
export function previousRange(from: string, to: string) {
  const n = dayCount(from, to)
  return { from: addDays(from, -n), to: addDays(from, -1) }
}

/** Average of pick over the days before today (today is still filling); undefined when there are none. */
export function perFullDay(days: AnalyticsDay[], today: string, pick: (d: AnalyticsDay) => number) {
  const full = days.filter((d) => d.day < today)
  return full.length ? full.reduce((s, d) => s + pick(d), 0) / full.length : undefined
}

/** Relative change of cur against prev; undefined when either is missing or prev is 0. */
export const change = (cur: number | undefined, prev: number | undefined) =>
  cur === undefined || prev === undefined || prev === 0 ? undefined : cur / prev - 1

/** a / b, undefined when b is 0. */
export const ratio = (a: number, b: number) => (b ? a / b : undefined)

/** NOERROR / NXDOMAIN / everything else (SERVFAIL, REFUSED, …) of one total. */
export function split(byRcode: Record<string, number>, total: number) {
  const noerror = byRcode.NOERROR ?? 0
  const nxdomain = byRcode.NXDOMAIN ?? 0
  return { noerror, nxdomain, other: Math.max(0, total - noerror - nxdomain) }
}

/** Sentences naming nodes that did not report on every day so far, in either period. */
export function coverage(cur: AnalyticsReport, prev: AnalyticsReport | undefined, today: string) {
  const out: string[] = []
  const elapsed = cur.by_day.filter((d) => d.day <= today).length
  for (const n of cur.by_node) if (n.days < elapsed) out.push(`${n.name} reported on ${n.days} of ${elapsed} days`)
  if (!prev) return out
  const here = new Set(cur.by_node.map((n) => n.node_id))
  for (const n of prev.by_node) {
    if (!here.has(n.node_id)) out.push(`${n.name} reported in the previous period only`)
    else if (n.days < prev.by_day.length) out.push(`${n.name} reported on ${n.days} of ${prev.by_day.length} days of the previous period`)
  }
  return out
}
