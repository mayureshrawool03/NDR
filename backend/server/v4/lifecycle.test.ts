import { test } from 'node:test'
import assert from 'node:assert/strict'
import { durationText, lifecycle, lifecycleConfig, UNKNOWN_NOTICE, type LifeInput } from './lifecycle.ts'

const NOW = 1_800_000_000
const base: LifeInput = { first_seen: NOW - 2843, last_seen: NOW - 30, workflow: 'new', resolved_at: null }
const fresh = { newest: NOW - 2 }

test('recent event with a fresh feed is ACTIVE and the duration keeps running', () => {
  const l = lifecycle(base, NOW, fresh)
  assert.equal(l.activity, 'ACTIVE'); assert.equal(l.state, 'ACTIVE'); assert.equal(l.ended_at, null)
  assert.equal(l.duration_sec, 2843); assert.equal(durationText(l.duration_sec), '47 minutes 23 seconds')
})
test('silence while the feed is fresh is STOPPED with inactivity suspected, never "ended"', () => {
  const l = lifecycle({ ...base, first_seen: NOW - 7200, last_seen: NOW - 3600 }, NOW, fresh)
  assert.equal(l.activity, 'STOPPED'); assert.equal(l.inactivity_suspected, true); assert.equal(l.ended_at, null)
})
test('a stale feed makes a recently-active alert UNKNOWN with the required wording', () => {
  const l = lifecycle(base, NOW, { newest: NOW - 4000 })
  assert.equal(l.activity, 'UNKNOWN'); assert.equal(l.notice, UNKNOWN_NOTICE); assert.equal(l.state, 'UNKNOWN')
})
test('a stale feed does not turn an alert that went quiet before the outage into ACTIVE', () => {
  const l = lifecycle({ ...base, last_seen: NOW - 9000 }, NOW, { newest: NOW - 4000 })
  assert.equal(l.activity, 'STOPPED'); assert.equal(l.inactivity_suspected, true)
})
test('an unreadable or empty feed is UNKNOWN, not STOPPED and not ACTIVE', () => {
  assert.equal(lifecycle(base, NOW, { newest: null, error: true }).activity, 'UNKNOWN')
  assert.equal(lifecycle({ ...base, last_seen: NOW - 9000 }, NOW, { newest: null }).activity, 'UNKNOWN')
})
test('analyst decisions win the headline state but activity stays separate', () => {
  assert.equal(lifecycle({ ...base, workflow: 'investigating' }, NOW, fresh).state, 'UNDER_INVESTIGATION')
  assert.equal(lifecycle({ ...base, workflow: 'investigating' }, NOW, fresh).activity, 'ACTIVE')
  assert.equal(lifecycle({ ...base, workflow: 'reopened' }, NOW, fresh).state, 'REOPENED')
  const r = lifecycle({ ...base, workflow: 'resolved', resolved_at: NOW - 10 }, NOW, fresh)
  assert.equal(r.state, 'RESOLVED'); assert.equal(r.ended_at, NOW - 10); assert.equal(r.activity, 'ACTIVE')
})
test('duration stops at the last event once activity is not ACTIVE', () => {
  const l = lifecycle({ first_seen: NOW - 7200, last_seen: NOW - 3600, workflow: 'new', resolved_at: null }, NOW, fresh)
  assert.equal(l.duration_sec, 3600)
})
test('thresholds are clamped and configurable', () => {
  assert.equal(lifecycleConfig({}).activeWindowSec, 300)
  assert.equal(lifecycleConfig({ NDR_ACTIVE_WINDOW_SEC: '900' }).activeWindowSec, 900)
  assert.equal(lifecycleConfig({ NDR_ACTIVE_WINDOW_SEC: '1' }).activeWindowSec, 30)
  assert.equal(lifecycleConfig({}, { active_window_sec: 1800 }).activeWindowSec, 1800)
  assert.equal(lifecycleConfig({}, { active_window_sec: 'x' }).activeWindowSec, 300)
})
