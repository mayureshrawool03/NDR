import { test } from 'node:test'
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describeTarget, judge, type Facts } from './safety.ts'
import { BUILTIN, matchRange, parseProviderFile, providerRanges, resetProviderCache } from './providers.ts'

const CFG = { minBlockHours: 1, maxBlockHours: 72, evidenceMaxAgeDays: 14, legitSessionsWarn: 50, enforcementEnabled: false }
const NOW = 1_800_000_000
/** A baseline in which a block is acceptable; every test changes ONE thing. */
function facts(over: Omit<Partial<Facts>, 'target'> & { target?: string } = {}): Facts {
  const t = describeTarget(over.target ?? '203.0.113.50'); if ('error' in t) throw new Error(t.error)
  const base: Facts = {
    target: t, candidate: { target: t.text, direction: 'both', ttl_hours: 24, reason: 'listed C2 contacted by production', attest_not_shared: { by: 'alice', note: 'dedicated VPS confirmed by the hosting contact' } },
    iocs: [{ id: 1, type: 'ip', normalized: t.text, effective_status: 'active', review_status: 'confirmed', expires_at: NOW + 60 * 86400, last_seen_in_source_at: NOW - 3 * 86400, first_imported_at: NOW - 5 * 86400, sources: ['CSIRT-FIN-261830103401'] }], range_fully_listed: null,
    local: { findings: 3, exact_indicator: 3, max_severity: 'critical', latest: NOW - 600, hosts: ['10.1.1.10'], window_days: 14 },
    never_block: [], detection_allowlist: [], own: [], protected: { configured: true, services: 2, payment_endpoint: false },
    traffic: { available: true, window_days: 7, inbound_allowed: 0, inbound_denied: 12, inbound_days: 1, days_before_first_finding: 0, protected_allowed: 0, protected_total: 40_000, share: 0, outbound_allowed: 4, internal_callers: [], ports: [443] },
    ownership: { shared: 'unknown', kind: null, provider: null, basis: 'none', detail: 'Not found in the loaded ranges. UNKNOWN.', ranges_loaded: 22, operator_ranges: 0 },
    health: { targets: 2, critical: 2 }, existing: [], enforcement: { enabled: true, mode: 'manual' }, now: NOW,
  }
  const { target: _ignored, ...rest } = over
  void _ignored
  return { ...base, ...rest, target: t, candidate: { ...base.candidate, ...(over.candidate ?? {}), target: t.text } }
}
const factor = (a: ReturnType<typeof judge>, id: string) => a.factors.find((x) => x.id === id)!

test('a narrow, evidenced, reviewed, attested target with no dependency is acceptable for approval', () => {
  const a = judge(facts(), CFG); assert.equal(a.verdict, 'acceptable'); assert.deepEqual(a.blockers, []); assert.equal(a.impact.level, 'low'); assert.ok(a.rollback.ready)
})

test('cloud-provider address: ownership is not evidence; a /32 with its own evidence needs REVIEW, never an automatic yes', () => {
  const a = judge(facts({ ownership: { shared: 'yes', kind: 'cloud', provider: 'AWS', basis: 'range', detail: '13.229.236.43 is inside AWS range 13.229.0.0/16', ranges_loaded: 9000, operator_ranges: 8000 }, candidate: { target: 'x', direction: 'both', ttl_hours: 24, attest_not_shared: null } }), CFG)
  assert.equal(factor(a, 'shared_infrastructure').status, 'warn'); assert.equal(a.verdict, 'review_required'); assert.match(factor(a, 'shared_infrastructure').detail, /NOT evidence of malice/)
  // and with NO evidence of its own the cloud address is prohibited outright
  const none = judge(facts({ ownership: { shared: 'yes', kind: 'cloud', provider: 'AWS', basis: 'range', detail: 'AWS', ranges_loaded: 1, operator_ranges: 1 }, iocs: [], local: { findings: 0, exact_indicator: 0, max_severity: null, latest: null, hosts: [], window_days: 14 } }), CFG)
  assert.equal(none.verdict, 'prohibited'); assert.match(none.blockers.join(' '), /no basis for a block/i)
})

test('broad-range blocking is prevented whatever the evidence: whole provider ranges, /16, /24 not fully listed, /8', () => {
  for (const t of ['13.0.0.0/8', '13.229.0.0/16', '52.95.110.0/24', '104.16.0.0/13', '45.0.0.0/8', '203.0.113.0/27']) {
    const a = judge(facts({ target: t }), CFG); assert.equal(a.verdict, 'prohibited', t); assert.equal(factor(a, 'scope').status, 'fail'); assert.match(factor(a, 'scope').detail, /never allowed|not all of them/)
  }
  const v6 = judge(facts({ target: '2600:1f18::/32' }), CFG); assert.equal(v6.verdict, 'prohibited')
  // a /29 is allowed only when EVERY address in it is individually listed by an active indicator, and still only at "review"
  const listed = judge(facts({ target: '203.0.113.48/29', range_fully_listed: true }), CFG); assert.equal(factor(listed, 'scope').status, 'warn'); assert.notEqual(listed.verdict, 'prohibited')
  const partial = judge(facts({ target: '203.0.113.48/29', range_fully_listed: false }), CFG); assert.equal(partial.verdict, 'prohibited')
})

test('CDN or reverse-proxy ranges are PROHIBITED as block targets', () => {
  const a = judge(facts({ ownership: { shared: 'yes', kind: 'cdn', provider: 'Cloudflare', basis: 'range', detail: '104.21.9.205 is inside Cloudflare range 104.16.0.0/13', ranges_loaded: 22, operator_ranges: 0 } }), CFG)
  assert.equal(a.verdict, 'prohibited'); assert.match(factor(a, 'shared_infrastructure').detail, /fronts many sites/)
  assert.equal(judge(facts({ ownership: { shared: 'yes', kind: 'proxy', provider: 'x', basis: 'range', detail: 'proxy', ranges_loaded: 1, operator_ranges: 1 } }), CFG).verdict, 'prohibited')
})

test('no evidence, unobserved listing, weak evidence, stale or withdrawn indicators', () => {
  const none = judge(facts({ iocs: [], local: { findings: 0, exact_indicator: 0, max_severity: null, latest: null, hosts: [], window_days: 14 } }), CFG); assert.equal(none.verdict, 'prohibited')
  const listedOnly = judge(facts({ local: { findings: 0, exact_indicator: 0, max_severity: null, latest: null, hosts: [], window_days: 14 } }), CFG); assert.equal(listedOnly.verdict, 'not_recommended'); assert.match(factor(listedOnly, 'threat_evidence').detail, /never observed/)
  const weak = judge(facts({ local: { findings: 2, exact_indicator: 0, max_severity: 'low', latest: NOW, hosts: ['10.1.1.1'], window_days: 14 } }), CFG); assert.equal(weak.verdict, 'not_recommended')
  const expired = judge(facts({ iocs: [{ ...facts().iocs[0], effective_status: 'expired' }], local: { findings: 2, exact_indicator: 0, max_severity: 'high', latest: NOW, hosts: ['10.1.1.1'], window_days: 14 } }), CFG); assert.equal(expired.verdict, 'prohibited')
  const pending = judge(facts({ iocs: [{ ...facts().iocs[0], review_status: 'pending' }] }), CFG); assert.equal(factor(pending, 'indicator_freshness').status, 'warn'); assert.equal(pending.verdict, 'review_required'); assert.match(factor(pending, 'indicator_freshness').detail, /nobody has reviewed/)
  const old = judge(facts({ iocs: [{ ...facts().iocs[0], last_seen_in_source_at: NOW - 100 * 86400 }] }), CFG); assert.equal(factor(old, 'indicator_freshness').status, 'warn')
})

test('allow-lists, own infrastructure, shared load-balancer addresses and payment endpoints are never blocked', () => {
  assert.equal(judge(facts({ never_block: [{ name: 'payment partner', cidr: '203.0.113.50/32', reason: 'disbursement API' }] }), CFG).verdict, 'prohibited')
  const al = judge(facts({ detection_allowlist: [{ rule_id: 'outbound_c2', entity: '203.0.113.50', reason: 'pentest' }] }), CFG); assert.equal(factor(al, 'allowlist').status, 'warn'); assert.equal(al.verdict, 'review_required')
  assert.equal(judge(facts({ own: [{ name: 'web-prod-1', kind: 'host' }] }), CFG).verdict, 'prohibited')
  const lb = judge(facts({ own: [{ name: 'edge-lb', kind: 'shared' }] }), CFG); assert.equal(lb.verdict, 'prohibited'); assert.match(factor(lb, 'own_infrastructure').detail, /shared load balancer/)
  assert.equal(judge(facts({ protected: { configured: true, services: 1, payment_endpoint: true } }), CFG).verdict, 'prohibited')
})

test('dependency and website-impact knowledge: UNKNOWN is shown as UNKNOWN and keeps the verdict at review', () => {
  const unk = judge(facts({ protected: { configured: false, services: 0, payment_endpoint: false } }), CFG)
  assert.equal(factor(unk, 'dependencies').status, 'unknown'); assert.equal(unk.impact.level, 'unknown'); assert.match(unk.impact.summary, /^UNKNOWN/); assert.equal(unk.verdict, 'review_required'); assert.ok(unk.unknown.length >= 1)
  const noTraffic = judge(facts({ traffic: { ...facts().traffic, available: false, error: 'ClickHouse unreachable' } }), CFG); assert.equal(noTraffic.impact.level, 'unknown'); assert.equal(factor(noTraffic, 'dependencies').status, 'unknown'); assert.equal(noTraffic.verdict, 'review_required')
  const callers = judge(facts({ traffic: { ...facts().traffic, internal_callers: [{ ip: '10.1.1.9', sessions: 400, ports: [443] }] } }), CFG); assert.equal(factor(callers, 'dependencies').status, 'warn'); assert.match(factor(callers, 'dependencies').detail, /outbound dependency/)
})

test('website impact: high when the address is a large share of protected-service traffic or was active long before any finding', () => {
  const share = judge(facts({ traffic: { ...facts().traffic, protected_allowed: 3000, protected_total: 40_000, share: 0.075 } }), CFG); assert.equal(share.impact.level, 'high'); assert.equal(share.verdict, 'review_required'); assert.match(share.impact.summary, /may affect the website/)
  const old = judge(facts({ traffic: { ...facts().traffic, protected_allowed: 90, protected_total: 40_000, share: 0.002, days_before_first_finding: 4 } }), CFG); assert.equal(old.impact.level, 'high'); assert.match(old.impact.summary, /legitimate use/)
  assert.equal(judge(facts({ traffic: { ...facts().traffic, protected_allowed: 60, share: 0.001 } }), CFG).impact.level, 'medium')
})

test('expiry is mandatory and bounded; missing health checks are called out; duplicates are flagged', () => {
  for (const ttl of [0, 100, NaN]) assert.equal(judge(facts({ candidate: { target: 'x', direction: 'both', ttl_hours: ttl } }), CFG).verdict, 'prohibited', String(ttl))
  const nohc = judge(facts({ health: { targets: 0, critical: 0 } }), CFG); assert.equal(factor(nohc, 'rollback_readiness').status, 'warn'); assert.match(factor(nohc, 'rollback_readiness').detail, /NO website health checks/); assert.equal(nohc.rollback.ready, false)
  const dup = judge(facts({ existing: [{ id: 'BLK-2026-00001', status: 'approved', target: '203.0.113.50' }] }), CFG); assert.equal(factor(dup, 'existing_requests').status, 'warn')
  assert.ok(judge(facts(), CFG).rollback.steps.some((s) => /Remove the firewall rule/.test(s)))
})

test('alert-only mode is stated on every assessment', () => {
  const a = judge(facts(), CFG); assert.equal(factor(a, 'enforcement_mode').status, 'warn'); assert.match(factor(a, 'enforcement_mode').detail, /Alert-only/)
})

test('targets are validated and normalised', () => {
  assert.equal((describeTarget('13[.]229[.]236[.]43') as any).text, '13.229.236.43')
  assert.equal((describeTarget('10.0.0.1/32') as any).kind, 'ip'); assert.ok('error' in describeTarget('banana')); assert.ok('error' in describeTarget('1.2.3.4/40'))
})

test('provider ranges: Cloudflare is built in (the advisory lists 104.21.9.205, a Cloudflare address); operator files add cloud providers; unknown stays unknown', () => {
  resetProviderCache(); assert.ok(BUILTIN.length >= 22)
  const cf = matchRange({}, ['104.21.9.205']); assert.equal(cf?.provider, 'Cloudflare'); assert.equal(cf?.kind, 'cdn')
  assert.equal(matchRange({}, ['203.0.113.50']), null)
  const aws = parseProviderFile(JSON.stringify({ prefixes: [{ ip_prefix: '13.229.0.0/16', service: 'EC2' }, { ip_prefix: 'bad' }], ipv6_prefixes: [{ ipv6_prefix: '2600:1f18::/36' }] }), 'test'); assert.equal(aws.ranges.length, 2); assert.equal(aws.skipped, 1)
  const gen = parseProviderFile(JSON.stringify({ providers: [{ provider: 'Azure', kind: 'cloud', ranges: ['20.235.0.0/16'] }] }), 'test'); assert.equal(gen.ranges[0].provider, 'Azure')
  assert.throws(() => parseProviderFile('{"nope":1}', 't'), /unrecognised/); assert.throws(() => parseProviderFile(JSON.stringify({ providers: [{ provider: 'x', kind: 'weird', ranges: [] }] }), 't'), /each provider needs/)
  const f = join(tmpdir(), `ti-prov-${process.pid}.json`); writeFileSync(f, JSON.stringify({ providers: [{ provider: 'AWS', kind: 'cloud', ranges: ['13.229.0.0/16'] }] }))
  resetProviderCache(); process.env.TI_PROVIDER_RANGES_FILE = f
  try { assert.equal(matchRange({}, ['13.229.236.43'])?.provider, 'AWS'); assert.equal(providerRanges().operator_ranges, 1) } finally { delete process.env.TI_PROVIDER_RANGES_FILE; resetProviderCache() }
})
