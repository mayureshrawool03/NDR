import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Params, compileFilter, compileScope, sanitizeWhere } from './sql.ts'

const f = (field: string, op: any, value?: any) => {
  const p = new Params()
  const sql = compileFilter({ field, op, value }, p)
  return { sql, vals: p.vals }
}

test('values are always bound parameters, never inlined', () => {
  const { sql, vals } = f('src_ip', '=', "1.1.1.1' OR 1=1 --")
  assert.match(sql, /`src_ip` = \{p0:String\}/)
  assert.equal(vals.p0, "1.1.1.1' OR 1=1 --")
  assert.ok(!sql.includes('OR 1=1'))
})

test('unknown fields are rejected', () => {
  assert.throws(() => f('information_schema; DROP TABLE x', '=', 1), /Unknown field/)
})

test('numeric columns reject non-numbers', () => {
  assert.throws(() => f('bytes', '>', 'abc'), /numeric/)
  assert.match(f('bytes', '>', '1000').sql, /`bytes` > \{p0:UInt64\}/)
})

test('negated operators wrap NOT', () => {
  assert.match(f('action', '!=', 'allow').sql, /^NOT \(`action` = /)
  assert.match(f('src_ip', 'not_in', ['a', 'b']).sql, /^NOT \(`src_ip` IN/)
})

test('virtual multi-column fields expand to OR', () => {
  assert.match(f('any_ip', '=', '10.0.0.1').sql, /^\(src_ip = \{p0:String\} OR dst_ip = \{p1:String\}\)$/)
})

test('array column uses has()', () => {
  assert.match(f('app_characteristics', '=', 'used-by-malware').sql, /^has\(/)
})

test('BETWEEN needs two values', () => {
  assert.throws(() => f('bytes', 'between', [1]), /exactly two/)
})

test('scope always filters event_time first', () => {
  const c = compileScope({ from: 1000, to: 2000, filters: [{ field: 'action', op: '=', value: 'deny' }] })
  assert.match(c.where, /^WHERE event_time >= fromUnixTimestamp/)
  assert.throws(() => compileScope({ from: 5, to: 1 }), /after/)
})

test('advanced WHERE: dangerous constructs are rejected', () => {
  for (const bad of [
    '1=1) UNION ALL SELECT (1', 'x IN (SELECT 1)', "1=1; DROP TABLE t", 'a=1 -- c', '/* x */ a=1', 'a = 1) OR (1=1',
    "dst_ip IN url('http://x','CSV')", 'a=1 FORMAT JSON', 'file(\'/etc/passwd\')', 'a=1 SETTINGS max_threads=1',
  ]) assert.throws(() => sanitizeWhere(bad), /./, bad)
})

test('advanced WHERE: normal expressions pass, keywords inside strings are fine', () => {
  assert.equal(sanitizeWhere("src_ip = '10.0.0.1' AND dst_port IN (443, 80)"), "src_ip = '10.0.0.1' AND dst_port IN (443, 80)")
  assert.doesNotThrow(() => sanitizeWhere("application = 'select from union'"))
  assert.doesNotThrow(() => sanitizeWhere("match(application, '^te') AND has(app_characteristics, 'x')"))
  assert.doesNotThrow(() => sanitizeWhere('url_category = 1'))
})
