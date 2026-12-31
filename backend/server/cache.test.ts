import test from 'node:test'
import assert from 'node:assert/strict'
import { cached, clearCache, ttlFor, windowOf } from './cache.ts'
import type { Handler } from './routes.ts'

const ctx = { user: 't', permissions: new Set<string>() }
const NOW = 1_800_000_000_000 // ms
const nowSec = NOW / 1000

test('ttl scales with the range and stays within 10..60 s', () => {
  assert.equal(ttlFor(300), 10)
  assert.equal(ttlFor(3600), 10)
  assert.equal(ttlFor(86400), 60)
  assert.equal(ttlFor(86400 * 30), 60)
})

test('a window ending now is relative; an older one is absolute', () => {
  assert.equal(windowOf({ from: nowSec - 3600, to: nowSec - 5 }, nowSec)?.relative, true)
  assert.equal(windowOf({ from: nowSec - 90000, to: nowSec - 3600 }, nowSec)?.relative, false)
  assert.equal(windowOf(undefined, nowSec), null)
})

test('polls inside the TTL share one query and see the same floored window', async () => {
  clearCache()
  const seen: any[] = []
  const h: Handler = async (b) => { seen.push(b.scope); return { data: seen.length, meta: [] } }
  const c = cached('t1', h, () => NOW)
  // both polls fall in the same 60 s bucket [nowSec, nowSec+60)
  const a = await c({ scope: { from: nowSec - 86400 + 4, to: nowSec + 4 } }, ctx)
  const b = await c({ scope: { from: nowSec - 86400 + 11, to: nowSec + 11 } }, ctx)
  assert.equal(seen.length, 1)
  assert.deepEqual(a, b)
  assert.equal(seen[0].to % 60, 0)
  assert.equal(seen[0].to - seen[0].from, 86400 + 0, 'span is preserved')
})

test('an absolute window is never altered, so it matches a direct query', async () => {
  clearCache()
  let got: any
  const c = cached('t2', async (b) => { got = b.scope; return { data: 1, meta: [] } }, () => NOW)
  const scope = { from: nowSec - 200_007, to: nowSec - 113_011 }
  await c({ scope }, ctx)
  assert.deepEqual(got, scope)
})

test('different filters never share a cache entry', async () => {
  clearCache()
  let n = 0
  const c = cached('t3', async () => ({ data: ++n, meta: [] }), () => NOW)
  const s = { from: nowSec - 7200, to: nowSec - 5000 }
  await c({ scope: { ...s, filters: [{ field: 'src_ip', op: '=', value: '1.1.1.1' }] } }, ctx)
  await c({ scope: { ...s, filters: [{ field: 'src_ip', op: '=', value: '2.2.2.2' }] } }, ctx)
  assert.equal(n, 2)
})

test('concurrent identical requests run one query; a failure is not cached', async () => {
  clearCache()
  let n = 0
  const slow = cached('t4', async () => { n++; await new Promise((r) => setTimeout(r, 20)); return { data: n, meta: [] } }, () => NOW)
  const s = { from: nowSec - 7200, to: nowSec - 5000 }
  await Promise.all([slow({ scope: s }, ctx), slow({ scope: s }, ctx), slow({ scope: s }, ctx)])
  assert.equal(n, 1)
  let fails = 0
  const flaky = cached('t5', async () => { if (++fails === 1) throw new Error('boom'); return { data: 1, meta: [] } }, () => NOW)
  await assert.rejects(flaky({ scope: s }, ctx))
  await flaky({ scope: s }, ctx)
  assert.equal(fails, 2)
})

test('a request without a scope bypasses the cache', async () => {
  clearCache()
  let n = 0
  const c = cached('t6', async () => ({ data: ++n, meta: [] }), () => NOW)
  await c({}, ctx); await c({}, ctx)
  assert.equal(n, 2)
})

test('a poll in the next bucket is a new question', async () => {
  clearCache()
  let n = 0
  const c = cached('t7', async () => ({ data: ++n, meta: [] }), () => NOW)
  await c({ scope: { from: nowSec - 86400 + 4, to: nowSec + 4 } }, ctx)
  await c({ scope: { from: nowSec - 86400 + 64, to: nowSec + 64 } }, ctx)
  assert.equal(n, 2)
})
