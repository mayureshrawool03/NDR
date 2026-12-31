import { test } from 'node:test'
import assert from 'node:assert/strict'
import { canTransition, changeSpec, isOpen, normaliseCandidate, STATUSES, TRANSITIONS } from './enforce.ts'
import { evaluateRollback, summarize, validateTarget, type CheckResult, type Summary } from './health.ts'

const CFG: any = { minBlockHours: 1, maxBlockHours: 72 }

test('the state machine has no way to apply a change without approval, and terminal states stay terminal', () => {
  for (const to of STATUSES) if (to !== 'approved' && to !== 'rejected' && to !== 'cancelled') assert.equal(canTransition('pending_approval', to as any), false, `pending_approval -> ${to}`)
  assert.equal(canTransition('draft', 'applied'), false); assert.equal(canTransition('draft', 'approved'), false); assert.equal(canTransition('pending_approval', 'applied'), false)
  assert.equal(canTransition('approved', 'applied'), true); assert.equal(canTransition('applied', 'verified'), true); assert.equal(canTransition('applied', 'unhealthy'), true); assert.equal(canTransition('unhealthy', 'rolled_back'), true)
  for (const t of ['rejected', 'rolled_back', 'expired', 'cancelled', 'failed'] as const) { assert.deepEqual(TRANSITIONS[t], []); assert.equal(isOpen(t), false) }
  assert.equal(isOpen('applied'), true)
})

test('a request needs an expiry in range, a stated reason and valid ports; an open-ended block cannot be expressed', () => {
  const ok = { target: '203.0.113.50', direction: 'both', ttl_hours: 24, reason: 'allowed C2 session from the payment server, listed in the advisory' }
  assert.equal(normaliseCandidate(ok as any, 'alice', CFG).ttl_hours, 24)
  for (const bad of [{ ttl_hours: 0 }, { ttl_hours: 500 }, { ttl_hours: undefined }, { ttl_hours: 'forever' }, { direction: 'sideways' }, { reason: 'short' }, { ports: [0] }, { ports: [70000] }, { attest_not_shared: 'too short' }]) assert.throws(() => normaliseCandidate({ ...ok, ...bad } as any, 'alice', CFG), /./, JSON.stringify(bad))
  assert.equal(normaliseCandidate({ ...ok, attest_not_shared: 'The hosting provider confirmed this VPS is dedicated to one customer' } as any, 'alice', CFG).attest_not_shared?.by, 'alice')
})

test('the change specification is one address, carries the expiry and says the NDR does not run it', () => {
  const r = { id: 'BLK-2026-00007', target: '203.0.113.50', direction: 'both', scope: { ports: [8080], protocol: 'tcp' }, expires_at: 1_800_000_000, approved_by: 'bob', approved_at: 1_799_990_000 }
  const s = changeSpec(r)
  assert.match(s.cli_template, /never executes/); assert.match(s.cli_template, /ip-netmask 203\.0\.113\.50\/32/); assert.match(s.cli_template, /port 8080/); assert.match(s.cli_template, /action deny/); assert.match(s.cli_template, /schedule object/)
  assert.equal(s.scope_note, 'One address/object. No network ranges.'); assert.ok(s.rollback.length >= 2)
  assert.doesNotMatch(changeSpec({ ...r, direction: 'inbound' }).cli_template, /-out/)
  assert.match(changeSpec({ ...r, target: '2001:4860::8888' }).cli_template, /\/128/)
})

const res = (name: string, ok: boolean, critical = true): CheckResult => ({ target_id: name, target_name: name, kind: 'http', critical, ok, status_code: ok ? 200 : 503, latency_ms: 40, error: null, reasons: ok ? [] : ['HTTP 503'], at: 1 })
const sum = (rs: CheckResult[], configured = true): Summary => ({ ...summarize(rs, configured), at: 1 })
const input = (pre: Summary | null, post: Summary[], o: Partial<{ consecutive: number; deniedSinceChange: number | null }> = {}) => ({ pre, post, consecutive: 2, deniedSinceChange: 40, ...o })

test('rollback: not blind. Healthy, transient, pre-existing, unrelated, non-critical and unmeasured failures are NOT rolled back', () => {
  const healthy = sum([res('site', true), res('api', true)]), down = sum([res('site', false), res('api', true)])
  assert.equal(evaluateRollback(input(healthy, [healthy])).decision, 'healthy')
  assert.equal(evaluateRollback(input(healthy, [])).decision, 'watch')
  const transient = evaluateRollback(input(healthy, [down])); assert.equal(transient.decision, 'watch'); assert.equal(transient.recommended, false); assert.equal(transient.consecutive_failures, 1)
  const pre = sum([res('site', false), res('api', true)]); const already = evaluateRollback(input(pre, [down, down])); assert.equal(already.decision, 'not_attributable'); assert.equal(already.recommended, false); assert.deepEqual(already.already_failing, ['site'])
  const unrelated = evaluateRollback(input(healthy, [down, down], { deniedSinceChange: 0 })); assert.equal(unrelated.decision, 'unlikely_related'); assert.equal(unrelated.recommended, false)
  const soft = sum([res('site', true), res('api', false, false)]); const degraded = evaluateRollback(input(healthy, [soft, soft])); assert.equal(degraded.decision, 'degraded_only'); assert.equal(degraded.recommended, false)
  const none = evaluateRollback(input(null, [sum([], false)])); assert.equal(none.decision, 'cannot_assess'); assert.match(none.reason, /No website health checks/)
})

test('rollback is recommended only for a CRITICAL target that was healthy before, failed on consecutive checks, while the rule is refusing traffic', () => {
  const healthy = sum([res('site', true), res('api', true)]), down = sum([res('site', false), res('api', true)])
  const v = evaluateRollback(input(healthy, [down, down])); assert.equal(v.decision, 'rollback_recommended'); assert.equal(v.recommended, true); assert.deepEqual(v.newly_failing, ['site']); assert.equal(v.consecutive_failures, 2); assert.match(v.reason, /a person must do it/)
  // a recovery in between resets the streak
  assert.equal(evaluateRollback(input(healthy, [down, healthy, down])).decision, 'watch')
  assert.equal(evaluateRollback(input(healthy, [down, down], { deniedSinceChange: null })).decision, 'rollback_recommended')   // unknown refused count does not block the recommendation
})

test('health targets: validation (no credentials, no metadata or loopback, bounded)', () => {
  const ok = validateTarget({ id: 'site-https', name: 'Website', url: 'https://www.example.com/health', expected_codes: [200, 204], max_latency_ms: 2000 }); assert.equal(ok.kind, 'http'); assert.deepEqual(ok.expected_codes, [200, 204]); assert.equal(ok.critical, true)
  for (const bad of [{ url: 'ftp://x.com' }, { url: 'https://u:p@x.com/' }, { url: 'http://169.254.169.254/latest' }, { url: 'http://localhost/' }, { url: 'http://127.0.0.1/' }, { url: 'not a url' }, { id: 'X' }, { name: '' }, { max_latency_ms: 5 }, { expected_codes: [99] }, { method: 'POST' }]) assert.throws(() => validateTarget({ id: 'ok-id', name: 'n', url: 'https://x.com/', ...bad }), /./, JSON.stringify(bad))
  assert.equal(validateTarget({ id: 'db-tcp', name: 'DB', kind: 'tcp', host: '10.0.0.5', port: 5432 }).kind, 'tcp'); assert.throws(() => validateTarget({ id: 'db-tcp', name: 'DB', kind: 'tcp', host: '10.0.0.5', port: 0 }))
})

test('a health probe refuses a name that resolves to a loopback or link-local address (a DNS name is not a way around the address check)', async () => {
  const { probe } = await import('./health.ts')
  delete process.env.TI_HEALTH_ALLOW_LOOPBACK
  const t = (o: object) => ({ id: 'x', name: 'x', kind: 'http', url: 'http://localhost:9/', host: null, port: null, method: 'GET', expected_codes: [200], max_latency_ms: 500, critical: true, enabled: true, ...o }) as any
  const r = await probe(t({}), 1000); assert.equal(r.ok, false); assert.match(r.error ?? '', /refused: localhost resolves to/)
  const k = await probe(t({ kind: 'tcp', url: null, host: 'localhost', port: 9 }), 1000); assert.equal(k.ok, false); assert.match(k.error ?? '', /refused/)
})
