import { test } from 'node:test'
import assert from 'node:assert/strict'
import { chunks, planCoverage } from './hunt.ts'

const NOW = 1_800_000_000
test('a 90-day request over 3 days of data reports 3 days searched and says so', () => {
  const c = planCoverage(90, NOW, { oldest: NOW - 3 * 86400 - 600, newest: NOW - 30 })
  assert.equal(c.requested_days, 90); assert.equal(c.complete, false)
  assert.ok(c.searched_days! > 2.9 && c.searched_days! < 3.1); assert.equal(c.searched_from, NOW - 3 * 86400 - 600)
  assert.match(c.message, /90 days were requested but ClickHouse holds only 3/); assert.match(c.message, /not to the 90 days/)
})
test('full coverage is only claimed when the oldest data reaches the start of the requested range', () => {
  const c = planCoverage(7, NOW, { oldest: NOW - 40 * 86400, newest: NOW - 5 }); assert.equal(c.complete, true); assert.equal(c.searched_from, NOW - 7 * 86400); assert.match(c.message, /full 7-day range/)
  assert.equal(planCoverage(90, NOW, { oldest: NOW - 89 * 86400, newest: NOW }).complete, false)
})
test('no data means nothing was searched', () => {
  const c = planCoverage(90, NOW, { oldest: null, newest: null }); assert.equal(c.searched_from, null); assert.equal(c.searched_days, null); assert.equal(c.complete, false); assert.match(c.message, /nothing could be searched/)
})
test('chunks tile the range exactly', () => {
  const ch = chunks(0, 100, 30); assert.deepEqual(ch, [[0, 30], [30, 60], [60, 90], [90, 100]])
  assert.deepEqual(chunks(5, 5, 10), [])
})
