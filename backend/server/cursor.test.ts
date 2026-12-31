import test from 'node:test'
import assert from 'node:assert/strict'
import { parseCursor, nextCursor } from './routes.ts'

test('parseCursor accepts only digits', () => {
  assert.deepEqual(parseCursor('1760000000:12'), { t: 1760000000, skip: 12 })
  assert.equal(parseCursor('1760000000:12; DROP'), null)
  assert.equal(parseCursor(5), null)
})
test('nextCursor counts rows sharing the boundary second', () => {
  const rows = [{ event_time: '2026-01-01 00:00:05' }, { event_time: '2026-01-01 00:00:04' }, { event_time: '2026-01-01 00:00:04' }]
  const t = Date.UTC(2026, 0, 1, 0, 0, 4) / 1000
  assert.equal(nextCursor(rows, null, true), `${t}:2`)
  assert.equal(nextCursor(rows, null, false), null)
})
test('nextCursor accumulates when a whole page sits in the boundary second', () => {
  const rows = [{ event_time: '2026-01-01 00:00:04' }, { event_time: '2026-01-01 00:00:04' }]
  const t = Date.UTC(2026, 0, 1, 0, 0, 4) / 1000
  assert.equal(nextCursor(rows, { t, skip: 3 }, true), `${t}:5`)
})
