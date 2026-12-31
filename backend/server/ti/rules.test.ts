import { test } from 'node:test'
import assert from 'node:assert/strict'
import { RULE, RULES, UNSUPPORTED, defaultsFor, validateParams } from './rules.ts'

test('advisory thresholds are the defaults of the beaconing rule', () => {
  const d = defaultsFor(RULE.c2_beacon_port); assert.deepEqual(d.ports, [8080]); assert.equal(d.min_count, 20); assert.equal(d.max_targets, 2); assert.equal(d.critical_count, 100); assert.equal(d.bucket_sec, 600)
})
test('every rule has unique id, documented telemetry and bounded numeric parameters', () => {
  assert.equal(new Set(RULES.map((r) => r.id)).size, RULES.length)
  for (const r of RULES) { assert.ok(r.telemetry && r.advisory && r.description, r.id); for (const p of r.params) if (p.type === 'int' || p.type === 'float') { assert.ok(p.min != null && p.max != null && (p.default as number) >= p.min && (p.default as number) <= p.max, `${r.id}.${p.key}`) } }
})
test('parameter validation: accepted, rejected, nothing clamped silently', () => {
  const r = RULE.c2_beacon_port
  const ok = validateParams(r, { min_count: 30, ports: [8080, '9090', 8080], ignore_destinations: ['203.0.113.0/24', '198.51.100.7'] }); assert.equal(ok.min_count, 30); assert.deepEqual(ok.ports, [8080, 9090]); assert.deepEqual(ok.ignore_destinations, ['203.0.113.0/24', '198.51.100.7/32'])
  assert.equal(ok.max_targets, 2)                                              // untouched values stay
  for (const bad of [{ min_count: 1 }, { min_count: 1.5 }, { min_count: 'x' }, { nope: 1 }, { ports: [0] }, { ports: [70000] }, { ports: 'a' }, { ignore_destinations: ['not-an-ip'] }, { ignore_destinations: ['10.0.0.0/33'] }, { bucket_sec: 5 }]) assert.throws(() => validateParams(r, bad), Error)
  assert.throws(() => validateParams(r, null)); assert.throws(() => validateParams(r, []))
})
test('everything the advisories ask for that needs absent telemetry is listed as unsupported, with what it needs', () => {
  const ids = UNSUPPORTED.map((u) => u.id)
  for (const must of ['http_headers', 'csb1', 'ja3s', 'dns_llm', 'txn_validation', 'api_endpoints', 'yara_endpoint', 'file_hash']) assert.ok(ids.includes(must), must)
  for (const u of UNSUPPORTED) assert.ok(u.requires && u.today && u.advisory, u.id)
})
