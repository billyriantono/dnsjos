/// <reference types="node" />
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { addDays, change, coverage, dayCount, perFullDay, previousRange, split } from './analytics.ts'
import type { AnalyticsDay, AnalyticsNode, AnalyticsReport } from './api/types.ts'

const day = (d: string, total: number): AnalyticsDay => ({ day: d, total, by_rcode: {}, blocked: 0 })
const node = (id: string, days: number): AnalyticsNode => ({ node_id: id, name: id, total: 1, by_rcode: {}, by_day: [], days })
const report = (days: AnalyticsDay[], nodes: AnalyticsNode[]) => ({ by_day: days, by_node: nodes }) as AnalyticsReport

test('ranges cross month and year ends', () => {
  assert.equal(addDays('2026-03-01', -1), '2026-02-28')
  assert.equal(dayCount('2026-12-08', '2026-12-14'), 7)
  assert.deepEqual(previousRange('2026-12-08', '2026-12-14'), { from: '2026-12-01', to: '2026-12-07' })
  assert.deepEqual(previousRange('2027-01-01', '2027-01-01'), { from: '2026-12-31', to: '2026-12-31' })
})

test('the daily average leaves out today', () => {
  const days = [day('2026-12-12', 100), day('2026-12-13', 300), day('2026-12-14', 5)]
  assert.equal(perFullDay(days, '2026-12-14', (d) => d.total), 200)
  assert.equal(perFullDay(days.slice(2), '2026-12-14', (d) => d.total), undefined)
  assert.equal(change(150, 100), 0.5)
  assert.equal(change(1, 0), undefined)
})

test('split keeps every answer in one part', () => {
  assert.deepEqual(split({ NOERROR: 60, NXDOMAIN: 30, SERVFAIL: 4 }, 100), { noerror: 60, nxdomain: 30, other: 10 })
})

test('coverage names missing days in both periods', () => {
  const cur = report([day('2026-12-13', 1), day('2026-12-14', 1), day('2026-12-15', 0)], [node('a', 2), node('b', 1)])
  const prev = report([day('2026-12-10', 1), day('2026-12-11', 1), day('2026-12-12', 1)], [node('a', 3), node('b', 2), node('c', 3)])
  assert.deepEqual(coverage(cur, prev, '2026-12-14'), [
    'b reported on 1 of 2 days',
    'b reported on 2 of 3 days of the previous period',
    'c reported in the previous period only',
  ])
})
