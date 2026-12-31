import assert from 'node:assert/strict'
import { test } from 'node:test'
import { globalSearch, isIpFragment, normalizeQuery } from './globalSearch.ts'

test('query normalisation trims, collapses whitespace and caps length', () => {
  assert.equal(normalizeQuery('   Example   Media \n'), 'Example Media')
  assert.equal(normalizeQuery(null), '')
  assert.equal(normalizeQuery('x'.repeat(200)).length, 80)
})
test('IP fragments need a separator and only address characters', () => {
  for (const ok of ['10.0', '45.125.47.11', '156.224.', 'fe80::1']) assert.equal(isIpFragment(ok), true, ok)
  for (const no of ['deadbeef', '12', 'example.net', 'a b.c']) assert.equal(isIpFragment(no), false, no)
})
test('a source the caller may not search is reported as denied, never silently empty', async () => {
  const r: any = await globalSearch({ q: '10.0.0', scope: { from: 1_700_000_000, to: 1_700_003_600, filters: {} } }, { user: 'u', permissions: new Set(['dashboard.view']) })
  const byId = Object.fromEntries(r.data.sources.map((s: any) => [s.id, s]))
  for (const id of ['ip', 'asset', 'alert', 'finding']) { assert.equal(byId[id].state, 'denied', id); assert.match(byId[id].message, /not searched/) }
  assert.ok(r.data.not_searchable.length > 0)
})
test('a one-character query searches nothing and says so', async () => {
  const r: any = await globalSearch({ q: ' a ' }, { user: 'u', permissions: new Set() })
  assert.equal(r.data.too_short, true); assert.deepEqual(r.data.sources, [])
})
