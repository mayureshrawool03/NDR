import test from 'node:test'
import assert from 'node:assert/strict'
import { classifyLocation, ipScope, setLocationIndex, rawFor } from './geo.ts'
import { compile, condSql } from './model.ts'
import { Params } from '../sql.ts'

const scope = { from: 1_700_000_000, to: 1_700_003_600 }

test('hostile IP text is rejected', () => {
  assert.throws(() => compile('traffic', { ...scope, filters: { src_ip: "1.1.1.1' OR 1=1 --" } }), /not an IP/)
})
test('filter values appear only as {pN:Type} placeholders', () => {
  const c = compile('traffic', { ...scope, filters: { application: ["ssl'; DROP TABLE x"], dst_port: 443, outcome: 'denied' } })
  assert.ok(!c.where.includes('DROP'))
  assert.ok(Object.values(c.params).includes("ssl'; DROP TABLE x"))
  assert.match(c.where, /\{p\d+:String\}/)
})
test('unknown fields, operators and deep trees are rejected', () => {
  assert.throws(() => condSql('traffic', 'src_ip; drop', '=', '1', new Params()), /Unknown field/)
  assert.throws(() => condSql('traffic', 'src_ip', '= 1 OR 1=1', '1', new Params()), /Unsupported operator/)
  let n: any = { type: 'cond', field: 'dst_port', op: '=', value: 1 }
  for (let i = 0; i < 8; i++) n = { type: 'group', op2: 'AND', children: [n] }
  assert.throws(() => compile('traffic', { ...scope, tree: n }), /nesting/)
})
test('a field missing from a log type can never match there', () => {
  assert.equal(compile('traffic', { ...scope, filters: { severity: ['critical'] } }).impossible, true)
  assert.equal(compile('threat', { ...scope, filters: { severity: ['critical'] } }).impossible, false)
})
test('time range is validated', () => {
  assert.throws(() => compile('traffic', { from: 10, to: 5 }), /after/)
  assert.throws(() => compile('traffic', { from: 1, to: 1 + 40 * 86400 }), /31 days/)
})
test('location classification: private ranges, countries, placeholders, junk', () => {
  assert.equal(classifyLocation('10.0.0.0-10.255.255.255').kind, 'internal')
  assert.equal(classifyLocation('United States').key, 'United States of America')
  assert.equal(classifyLocation('Korea Republic Of').key, 'South Korea')
  assert.equal(classifyLocation('Asia Pacific Region').kind, 'placeholder')
  assert.equal(classifyLocation('').kind, 'unknown')
  assert.match(classifyLocation('7663763712532060625').key, /^Unrecognised/)
  assert.equal(classifyLocation('India').lonlat?.length, 2)
})
test('country key maps back to every raw spelling seen in the data', () => {
  setLocationIndex(['United States', 'India'])
  assert.deepEqual(rawFor('United States of America'), ['United States'])
})
test('IP scope: private, loopback, link-local, CGNAT, public, IPv6', () => {
  assert.equal(ipScope('10.1.2.3').scope, 'private'); assert.equal(ipScope('172.20.0.1').scope, 'private'); assert.equal(ipScope('172.32.0.1').scope, 'public')
  assert.equal(ipScope('127.0.0.1').scope, 'loopback'); assert.equal(ipScope('169.254.1.1').scope, 'link-local'); assert.equal(ipScope('100.64.0.1').scope, 'cgnat')
  assert.equal(ipScope('8.8.8.8').scope, 'public'); assert.equal(ipScope('fd00::1').scope, 'private'); assert.equal(ipScope('2606:4700::1111').scope, 'public'); assert.equal(ipScope('999.1.1.1').scope, 'invalid')
})
