import test from 'node:test'
import assert from 'node:assert/strict'
import { NEGATABLE, compile } from './model.ts'
import { describeScope } from './flows.ts'

const scope = { from: 1_700_000_000, to: 1_700_003_600 }

test('Does not equal compiles to NOT (...) with a bound parameter, never the literal value', () => {
  const c = compile('traffic', { ...scope, filters: { not: { dst_ip: ['8.8.8.8'] } } })
  assert.match(c.where, /AND NOT \(`dst_ip` = \{p\d+:String\}\)/)
  assert.ok(!c.where.includes('8.8.8.8'))
  assert.ok(Object.values(c.params).includes('8.8.8.8'))
})

test('several exclusions on one field are each removed; several fields are ANDed together', () => {
  const c = compile('traffic', { ...scope, filters: { application: ['ssl'], not: { dst_ip: ['8.8.8.8', '1.1.1.1'], dst_port: [53] } } })
  assert.equal((c.where.match(/AND NOT \(/g) ?? []).length, 3)
  assert.match(c.where, /`application` IN \(/)
  assert.match(c.where, /NOT \(`dst_port` = \{p\d+:UInt64\}\)/)
})

test('either-side fields exclude rows matching on EITHER side', () => {
  const c = compile('traffic', { ...scope, filters: { not: { ip: ['10.0.0.5'] } } })
  assert.match(c.where, /NOT \(\(`src_ip` = \{p\d+:String\} OR `dst_ip` = \{p\d+:String\}\)\)/)
})

test('CIDR and prefix exclusions are supported; invalid values are rejected with a clear message', () => {
  assert.match(compile('traffic', { ...scope, filters: { not: { src_ip: ['10.0.0.0/8'] } } }).where, /NOT \(.*isIPAddressInRange/)
  assert.match(compile('traffic', { ...scope, filters: { not: { src_ip: ['10.0.*'] } } }).where, /NOT \(startsWith/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { dst_ip: ['not an ip'] } } }), /not an IP address/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { dst_port: ['abc'] } } }), /non-negative integer/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { dst_port: [70000] } } }), /0 to 65535/)
  assert.throws(() => compile('traffic', { ...scope, filters: { dst_port: 70000 } }), /0 to 65535/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { outcome: ['maybe'] } } }), /allowed|denied/)
})

test('fields without a meaningful complement, and malformed input, are refused', () => {
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { q: ['x'] } } }), /not available for q/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { min_bytes: [1] } } }), /not available/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { 'dst_ip; DROP TABLE x': ['1'] } } }), /not available/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: 'dst_ip' as any } }), /must map a field/)
  assert.throws(() => compile('traffic', { ...scope, filters: { not: { dst_ip: Array.from({ length: 201 }, (_, i) => `1.1.1.${i}`) } } }), /too many/)
  assert.ok(['ip', 'src_ip', 'dst_ip', 'port', 'protocol', 'application', 'rule', 'action', 'country'].every((f) => NEGATABLE.has(f)))
})

test('hostile values only ever travel as parameters', () => {
  const c = compile('traffic', { ...scope, filters: { not: { application: ["ssl'; DROP TABLE x"] } } })
  assert.ok(!c.where.includes('DROP'))
})

test('a field a log type lacks: excluding it keeps every row, equals still matches none', () => {
  const ex = compile('traffic', { ...scope, filters: { not: { severity: ['critical'] } } })
  assert.equal(ex.impossible, false)
  assert.match(ex.where, /NOT \(0\)/)
  assert.equal(compile('traffic', { ...scope, filters: { severity: ['critical'] } }).impossible, true)
})

test('no exclusions: the generated SQL is the same as before this feature', () => {
  const a = compile('traffic', { ...scope, filters: { dst_ip: '8.8.8.8', application: ['ssl'] } })
  const b = compile('traffic', { ...scope, filters: { dst_ip: '8.8.8.8', application: ['ssl'], not: {} } })
  assert.equal(a.where, b.where)
  assert.ok(!a.where.includes('NOT ('))
})

test('export summary states how the filters combine', () => {
  const t = describeScope({ ...scope, filters: { dst_port: 443, not: { dst_ip: ['8.8.8.8', '1.1.1.1'] } } as any }, '').join('\n')
  assert.match(t, /Filters \(all must match\): dst_port = 443; dst_ip != 8\.8\.8\.8\|1\.1\.1\.1/)
})
