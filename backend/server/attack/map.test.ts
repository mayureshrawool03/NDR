import test from 'node:test'
import assert from 'node:assert/strict'
import { mapEvent, clean } from './map.ts'
import { TACTICS, TECHNIQUES, resolve } from './catalog.ts'

const ev = (over: Record<string, unknown> = {}) => ({ threat_category: 'brute-force', threat_name: 'SSH Brute Force', src_zone: 'untrust', dst_zone: 'dmz', ...over })

test('every technique in the catalog resolves to a known tactic', () => {
  for (const [id, t] of Object.entries(TECHNIQUES)) {
    assert.ok(t.tactics.length, `${id} has no tactic`)
    for (const ta of t.tactics) assert.ok(TACTICS[ta], `${id} references unknown tactic ${ta}`)
    assert.ok(resolve(id), `${id} does not resolve`)
  }
})

// one sample per rule: a rule whose technique id is missing from the catalog maps nothing, and this fails
const SAMPLES: [string, Record<string, unknown>, string][] = [
  ['pan.code-execution', { threat_category: 'code-execution' }, 'T1190'],
  ['pan.sql-injection', { threat_category: 'sql-injection' }, 'T1190'],
  ['pan.overflow', { threat_category: 'overflow' }, 'T1190'],
  ['pan.info-leak', { threat_category: 'info-leak' }, 'T1190'],
  ['pan.brute-force', { threat_category: 'brute-force' }, 'T1110'],
  ['pan.dos', { threat_category: 'dos' }, 'T1498'],
  ['pan.command-and-control', { threat_category: 'command-and-control' }, 'T1071'],
  ['pan.spyware', { threat_category: 'spyware' }, 'T1071'],
  ['name.webshell', { threat_category: 'x', threat_name: 'China Chopper Web Shell Detection' }, 'T1505.003'],
]
for (const [rule, over, tech] of SAMPLES) {
  test(`rule ${rule} maps ${tech}`, () => {
    const r = mapEvent(ev(over))
    assert.equal(r.status, 'mapped')
    if (r.status === 'mapped') {
      const m = r.mappings.find((x) => x.rule_id === rule)
      assert.ok(m, 'rule did not fire')
      assert.equal(m!.technique_id, tech)
      assert.equal(m!.evidenced_as, 'attempt')
      assert.ok(m!.tactic && m!.technique && m!.basis && m!.evidence.length)
    }
  })
}

test('inbound exploit is high confidence, unknown direction is medium, never higher', () => {
  const hi = mapEvent(ev({ threat_category: 'code-execution' }))
  const unk = mapEvent(ev({ threat_category: 'code-execution', src_zone: '', dst_zone: '' }))
  assert.equal(hi.status === 'mapped' && hi.mappings[0].confidence, 'high')
  assert.equal(unk.status === 'mapped' && unk.mappings[0].confidence, 'medium')
})

test('a category with two plausible techniques returns both, low confidence, ordered', () => {
  const r = mapEvent(ev({ threat_category: 'info-leak' }))
  assert.equal(r.status, 'mapped')
  if (r.status === 'mapped') { assert.deepEqual(r.mappings.map((m) => m.technique_id), ['T1190', 'T1595']); assert.ok(r.mappings.every((m) => m.confidence === 'low')) }
})

test('unknown category is unmapped with a reason, not defaulted', () => {
  assert.deepEqual(mapEvent(ev({ threat_category: 'something-new', threat_name: 'Odd' })), { status: 'unmapped', reason: 'no_rule' })
})

test('empty or malformed input never throws', () => {
  assert.deepEqual(mapEvent({}), { status: 'unmapped', reason: 'insufficient_fields' })
  assert.deepEqual(mapEvent(null as any), { status: 'unmapped', reason: 'malformed' })
  for (const v of [undefined, 7, {}, [], Symbol.iterator as any, 'a'.repeat(1_000_000)]) mapEvent({ threat_category: v, threat_name: v, src_zone: v })
})

test('hostile log content is bounded and stripped', () => {
  const bad = '<img src=x onerror=alert(1)>\n\x1b[31m' + 'A'.repeat(5000)
  const c = clean(bad)
  assert.ok(c.length <= 120); assert.ok(!/[\n\x1b]/.test(c))
  const r = mapEvent(ev({ threat_category: 'x', threat_name: bad + ' web shell' }))
  if (r.status === 'mapped') for (const m of r.mappings) for (const e of m.evidence) assert.ok(e.value.length <= 120 && !/[\n\x1b]/.test(e.value))
  // an injection string in the category must not match a rule by accident
  assert.equal(mapEvent(ev({ threat_category: 'brute-force; DROP TABLE' })).status, 'unmapped')
})
