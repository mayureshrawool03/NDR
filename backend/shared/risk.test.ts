import { test } from 'node:test'
import assert from 'node:assert/strict'
import { scoreEntity } from './risk.ts'

const base = { events: 100, sessions: 100, max_risk: 1, high_risk_events: 0, denied: 0, unsanct_saas_events: 0, tunneled_events: 0, ext_out_bytes: 0, max_elapsed: 0, unknown_events: 0 }

test('quiet entity scores 0 with no reasons', () => {
  const r = scoreEntity(base)
  assert.equal(r.score, 0)
  assert.deepEqual(r.reasons, [])
  assert.equal(r.level, 'normal')
})

test('score is the sum of listed reasons, capped at 100', () => {
  const r = scoreEntity({ ...base, max_risk: 5, high_risk_events: 500, denied: 90, unsanct_saas_events: 3, tunneled_events: 2, ext_out_bytes: 8 * 1024 ** 3, max_elapsed: 90000, unknown_events: 60 })
  assert.equal(r.score, Math.min(100, r.reasons.reduce((s, x) => s + x.points, 0)))
  assert.ok(r.score <= 100 && r.score >= 80)
  assert.ok(r.unavailable.length > 0, 'unscorable inputs are disclosed')
})
