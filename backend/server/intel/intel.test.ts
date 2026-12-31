// AbuseIPDB integration: classification, client, cache, budgets, failure handling. Every external call is a mocked fetch: no network and no real API quota is used.
import assert from 'node:assert/strict'
import { beforeEach, describe, it } from 'node:test'
import { backoffMs, checkIp, parseCheck } from './abuseipdb.ts'
import { classifyIp } from './classify.ts'
import { loadIntelConfig, type IntelConfig } from './config.ts'
import { briefOf, cachedView, enrichInBackground, intelStatus, lookup, setIntelEnvForTests } from './service.ts'
import { memoryRepo } from './store.ts'

const KEY = 'k'.repeat(40) + 'SECRETKEY1234'
const cfgOf = (o: Record<string, string | undefined> = {}): IntelConfig => loadIntelConfig({ ABUSEIPDB_ENABLED: '1', ABUSEIPDB_API_KEY: KEY, ...o })
const body = (ip: string, o: Record<string, unknown> = {}) => ({ data: { ipAddress: ip, isPublic: true, ipVersion: ip.includes(':') ? 6 : 4, isWhitelisted: false, abuseConfidenceScore: 87, countryCode: 'NL', usageType: 'Data Center/Web Hosting/Transit', isp: 'Example Hosting', domain: 'example.test', hostnames: ['h.example.test'], isTor: false, totalReports: 42, numDistinctUsers: 19, lastReportedAt: '2026-10-12T10:00:00+00:00', ...o } })
const json = (b: unknown, status = 200, headers: Record<string, string> = {}) => new Response(JSON.stringify(b), { status, headers })

interface Call { url: string; key: string | null; accept: string | null; redirect?: string }
function mock(handler: (n: number, ip: string) => Response | Promise<Response>) {
  const calls: Call[] = []
  const f = (async (u: URL | string, init?: RequestInit) => {
    const url = new URL(String(u)); const h = new Headers(init?.headers)
    calls.push({ url: String(u), key: h.get('key'), accept: h.get('accept'), redirect: init?.redirect })
    return handler(calls.length, url.searchParams.get('ipAddress') ?? '')
  }) as typeof fetch
  return { f, calls }
}
let clock = 1_800_000_000_000
const sleeps: number[] = []
const setup = (cfg: IntelConfig, f: typeof fetch) => { const repo = memoryRepo(); setIntelEnvForTests({ repo, cfg: () => cfg, fetch: f, sleep: async (ms) => { sleeps.push(ms) }, random: () => 0, now: () => clock }); return repo }
beforeEach(() => { clock = 1_800_000_000_000; sleeps.length = 0 })

describe('IP classification (what may be sent to a public service)', () => {
  const eligible = (ip: string) => classifyIp(ip).lookup_eligible
  it('accepts only globally routable unicast addresses, IPv4 and IPv6', () => {
    assert.equal(eligible('8.8.8.8'), true); assert.equal(eligible('202.87.54.11'), true); assert.equal(eligible('2606:4700:4700::1111'), true)
  })
  it('never sends private, loopback, link-local, multicast, shared, documentation or special-purpose addresses', () => {
    for (const ip of ['10.1.2.3', '172.16.0.1', '192.168.5.239', '127.0.0.1', '169.254.1.1', '224.0.0.1', '100.64.0.1', '0.0.0.0', '255.255.255.255', '192.0.2.1', '198.51.100.7', '203.0.113.9', '198.18.0.1',
      '::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1', '2001:db8::1', '2002::1', '2001::1', '3fff::1', '::ffff:8.8.8.8', '64:ff9b::1']) assert.equal(eligible(ip), false, ip)
  })
  it('names the class', () => {
    assert.equal(classifyIp('192.168.5.239').scope, 'private'); assert.equal(classifyIp('fd00::1').scope, 'private'); assert.equal(classifyIp('127.0.0.1').scope, 'loopback')
    assert.equal(classifyIp('fe80::1').scope, 'link-local'); assert.equal(classifyIp('ff02::1').scope, 'multicast'); assert.equal(classifyIp('100.64.1.1').scope, 'cgnat'); assert.equal(classifyIp('2001:db8::1').scope, 'reserved')
  })
  it('rejects invalid text, including leading zeros, URLs, hostnames, whitespace tricks and oversize input', () => {
    for (const v of ['', 'not-an-ip', '256.1.1.1', '1.2.3', '08.8.8.8', '1.1.1.1/32', 'http://1.1.1.1', '1.1.1.1\n2.2.2.2', "1.1.1.1'; DROP TABLE x", 'a'.repeat(100), null, undefined, 12345, {}]) assert.equal(classifyIp(v).ip, null, String(v))
  })
  it('normalises IPv6 so one address has one cache key', () => assert.equal(classifyIp(' 2606:4700:4700:0:0:0:0:1111 ').ip, '2606:4700:4700::1111'))
})

describe('configuration', () => {
  it('is off by default and says why', () => { const c = loadIntelConfig({}); assert.equal(c.enabled, false); assert.match(c.reason, /ABUSEIPDB_ENABLED/) })
  it('is off when switched on without a key', () => { const c = loadIntelConfig({ ABUSEIPDB_ENABLED: '1' }); assert.equal(c.enabled, false); assert.match(c.reason, /API_KEY/) })
  it('is off when a key exists but it is not switched on', () => assert.equal(loadIntelConfig({ ABUSEIPDB_API_KEY: KEY }).enabled, false))
  it('refuses a key that could split an HTTP header, and out-of-range numbers', () => {
    assert.throws(() => loadIntelConfig({ ABUSEIPDB_API_KEY: 'abc\r\nX-Evil: 1' + 'x'.repeat(20) }), /not a valid key/)
    assert.throws(() => loadIntelConfig({ ABUSEIPDB_MAX_AGE_IN_DAYS: '400' }), /between 1 and 365/)
    assert.throws(() => loadIntelConfig({ ABUSEIPDB_TIMEOUT_SECONDS: '0' }), /ABUSEIPDB_TIMEOUT_SECONDS/)
  })
  it('uses the documented defaults', () => { const c = cfgOf(); assert.equal(c.maxAgeDays, 30); assert.equal(c.timeoutMs, 5000); assert.equal(c.cacheTtlSec, 86400); assert.equal(c.enabled, true) })
})

describe('client: request and response handling', () => {
  const cfg = cfgOf()
  it('calls only the fixed AbuseIPDB endpoint, with the key in a header and never in the URL, and refuses redirects', async () => {
    const m = mock(() => json(body('8.8.8.8')))
    const r = await checkIp('8.8.8.8', cfg, { fetch: m.f })
    assert.equal(r.ok, true)
    const c = m.calls[0]
    assert.ok(c.url.startsWith('https://api.abuseipdb.com/api/v2/check?'))
    assert.ok(!c.url.includes(KEY)); assert.equal(c.key, KEY); assert.equal(c.accept, 'application/json'); assert.equal(c.redirect, 'error')
    assert.equal(new URL(c.url).searchParams.get('maxAgeInDays'), '30')
  })
  it('parses a high score and keeps only returned fields', async () => {
    const r = await checkIp('8.8.8.8', cfg, { fetch: mock(() => json(body('8.8.8.8'))).f })
    assert.ok(r.ok); assert.equal(r.data.abuse_confidence_score, 87); assert.equal(r.data.total_reports, 42); assert.equal(r.data.num_distinct_users, 19); assert.equal(r.data.country_code, 'NL'); assert.equal(r.data.is_tor, false)
    assert.deepEqual(r.data.hostnames, ['h.example.test']); assert.equal(r.data.last_reported_at, '2026-10-12T10:00:00.000Z')
  })
  it('parses a zero score with no reports, leaving absent fields null (Unknown), not invented', async () => {
    const r = await checkIp('1.1.1.1', cfg, { fetch: mock(() => json({ data: { ipAddress: '1.1.1.1', abuseConfidenceScore: 0, totalReports: 0, lastReportedAt: null } })).f })
    assert.ok(r.ok); assert.equal(r.data.abuse_confidence_score, 0); assert.equal(r.data.total_reports, 0); assert.equal(r.data.last_reported_at, null)
    assert.equal(r.data.isp, null); assert.equal(r.data.country_code, null); assert.equal(r.data.is_tor, null); assert.equal(r.data.num_distinct_users, null); assert.deepEqual(r.data.hostnames, [])
  })
  it('reads an IPv6 answer', async () => { const r = await checkIp('2606:4700:4700::1111', cfg, { fetch: mock((_n, ip) => json(body(ip))).f }); assert.ok(r.ok); assert.equal(r.data.ip_version, 6) })
  it('rejects malformed answers: bad JSON, missing fields, wrong types, out-of-range score, an answer about another address, oversize', async () => {
    const bad: Response[] = [new Response('<html>', { status: 200 }), json({}), json({ data: { ipAddress: '8.8.8.8' } }), json(body('8.8.8.8', { abuseConfidenceScore: '87' })), json(body('8.8.8.8', { abuseConfidenceScore: 101 })),
      json(body('8.8.8.8', { totalReports: -1 })), json(body('1.2.3.4')), new Response('x'.repeat(70_000), { status: 200 }), json({ data: [] })]
    for (const res of bad) { const r = await checkIp('8.8.8.8', cfg, { fetch: async () => res.clone() }); assert.equal(r.ok, false); assert.equal(!r.ok && r.kind, 'malformed') }
  })
  it('classifies 401, 403, 422, 429 and unexpected statuses and does not retry them', async () => {
    for (const [status, kind] of [[401, 'auth'], [403, 'forbidden'], [422, 'bad_request'], [429, 'rate_limited'], [418, 'unexpected'], [302, 'unexpected']] as const) {
      const m = mock(() => new Response('{}', { status })); const r = await checkIp('8.8.8.8', cfg, { fetch: m.f, sleep: async () => {} })
      assert.equal(!r.ok && r.kind, kind, String(status)); assert.equal(m.calls.length, 1, `${status} must not be retried`)
    }
  })
  it('429 reports when to retry, from Retry-After or the reset header', async () => {
    const a = await checkIp('8.8.8.8', cfg, { fetch: mock(() => new Response('{}', { status: 429, headers: { 'Retry-After': '120', 'X-RateLimit-Remaining': '0', 'X-RateLimit-Limit': '1000' } })).f })
    assert.ok(!a.ok); assert.equal(a.retry_after_sec, 120); assert.equal(a.rate?.remaining, 0); assert.equal(a.rate?.limit, 1000)
    const reset = Math.floor(Date.now() / 1000) + 600
    const b = await checkIp('8.8.8.8', cfg, { fetch: mock(() => new Response('{}', { status: 429, headers: { 'X-RateLimit-Reset': String(reset) } })).f })
    assert.ok(!b.ok && b.retry_after_sec! > 500 && b.retry_after_sec! <= 600)
  })
  it('retries a server error a bounded number of times with growing backoff, then reports it', async () => {
    const m = mock(() => new Response('{}', { status: 503 })); const waits: number[] = []
    const r = await checkIp('8.8.8.8', { ...cfg, maxRetries: 2 }, { fetch: m.f, sleep: async (ms) => { waits.push(ms) }, random: () => 0 })
    assert.equal(!r.ok && r.kind, 'server'); assert.equal(m.calls.length, 3); assert.deepEqual(waits, [400, 800]); assert.equal(!r.ok && r.attempts, 3)
  })
  it('recovers when a retry succeeds', async () => {
    const m = mock((n) => (n === 1 ? new Response('{}', { status: 500 }) : json(body('8.8.8.8'))))
    const r = await checkIp('8.8.8.8', cfg, { fetch: m.f, sleep: async () => {} }); assert.ok(r.ok); assert.equal(r.attempts, 2)
  })
  it('times out and retries, then reports a timeout', async () => {
    const m = mock((_n) => new Promise<Response>(() => {})) // never answers
    const fast = { ...cfg, timeoutMs: 30, maxRetries: 1 }
    const f = ((u: URL, init?: RequestInit) => new Promise<Response>((_res, rej) => { m.calls.push({ url: String(u), key: null, accept: null }); init?.signal?.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' }))) })) as typeof fetch
    const r = await checkIp('8.8.8.8', fast, { fetch: f, sleep: async () => {} })
    assert.equal(!r.ok && r.kind, 'timeout'); assert.equal(m.calls.length, 2)
  })
  it('reports a network failure without leaking the key or the underlying message', async () => {
    const r = await checkIp('8.8.8.8', { ...cfg, maxRetries: 0 }, { fetch: async () => { throw new Error(`connect ECONNREFUSED with Key: ${KEY}`) } })
    assert.ok(!r.ok); assert.equal(r.kind, 'network'); assert.ok(!JSON.stringify(r).includes(KEY))
  })
  it('backoff is exponential, jittered and capped', () => { assert.equal(backoffMs(0, () => 0), 400); assert.equal(backoffMs(1, () => 0), 800); assert.equal(backoffMs(2, () => 0), 1600); assert.equal(backoffMs(10, () => 0.99), 5000); assert.ok(backoffMs(0, () => 0.99) < 650) })
  it('parseCheck strips markup and control characters from provider text', () => {
    const d = parseCheck(body('8.8.8.8', { isp: '<script>alert(1)</script>\u0007Evil `ISP`', hostnames: ['a<b>.test', 5, '\u0000'] }), '8.8.8.8')!
    assert.ok(!/[<>`\u0007]/.test(d.isp ?? '')); assert.deepEqual(d.hostnames, ['a b .test'])
  })
})

describe('service: cache, failures, budgets, concurrency', () => {
  it('does a live lookup once, then answers from the cache (hit)', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf(), m.f)
    const a = await lookup('8.8.8.8'); assert.equal(a.status, 'ok'); assert.equal(a.source, 'live'); assert.equal(a.data?.abuse_confidence_score, 87); assert.equal(a.data?.country_name, 'Netherlands'); assert.equal(a.fresh, true)
    const b = await lookup('8.8.8.8'); assert.equal(b.source, 'cache'); assert.equal(m.calls.length, 1)
  })
  it('expires the cache after the configured lifetime and looks up again', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf({ ABUSEIPDB_CACHE_TTL_SECONDS: '3600' }), m.f)
    await lookup('8.8.8.8'); clock += 3599_000; assert.equal((await lookup('8.8.8.8')).source, 'cache'); assert.equal(m.calls.length, 1)
    clock += 2_000; const c = await lookup('8.8.8.8'); assert.equal(m.calls.length, 2); assert.equal(c.source, 'live')
  })
  it('shows stale data as stale, with the age, when the cache expired and the refresh failed', async () => {
    let fail = false; const m = mock((_n, ip) => (fail ? new Response('{}', { status: 503 }) : json(body(ip)))); setup(cfgOf({ ABUSEIPDB_CACHE_TTL_SECONDS: '3600', ABUSEIPDB_MAX_RETRIES: '0' }), m.f)
    await lookup('8.8.8.8'); clock += 4000_000; fail = true
    const v = await lookup('8.8.8.8'); assert.equal(v.status, 'stale'); assert.equal(v.fresh, false); assert.ok(v.age_sec! > 3600); assert.equal(v.last_error?.kind, 'server'); assert.equal(v.data?.abuse_confidence_score, 87)
  })
  it('coalesces concurrent lookups of one address into one API call', async () => {
    let release!: () => void; const gate = new Promise<void>((r) => { release = r })
    const m = mock(async (_n, ip) => { await gate; return json(body(ip)) }); setup(cfgOf(), m.f)
    const all = Promise.all([lookup('8.8.8.8'), lookup('8.8.8.8'), lookup(' 8.8.8.8 '), lookup('8.8.8.8')])
    await new Promise((r) => setTimeout(r, 20)); release()
    const rs = await all; assert.equal(m.calls.length, 1); assert.ok(rs.every((r) => r.status === 'ok'))
  })
  it('a failed lookup is "Lookup failed", never a clean result, and is not stored as a reputation', async () => {
    const m = mock(() => new Response('{}', { status: 500 })); const repo = setup(cfgOf({ ABUSEIPDB_MAX_RETRIES: '0' }), m.f)
    const v = await lookup('8.8.8.8'); assert.equal(v.status, 'lookup_failed'); assert.equal(v.data, null); assert.equal(v.looked_up_at, null); assert.match(v.note, /not a clean result/)
    assert.equal(await repo.current('8.8.8.8'), null); assert.equal(repo.snapshots.length, 0)
  })
  it('does not hammer the provider after a failure: a cooldown answers without a request, then it tries again', async () => {
    const m = mock(() => new Response('{}', { status: 500 })); setup(cfgOf({ ABUSEIPDB_MAX_RETRIES: '0', ABUSEIPDB_FAILURE_COOLDOWN_SECONDS: '60' }), m.f)
    await lookup('8.8.8.8'); await lookup('8.8.8.8'); await lookup('8.8.8.8'); assert.equal(m.calls.length, 1)
    clock += 61_000; await lookup('8.8.8.8'); assert.equal(m.calls.length, 2)
  })
  it('an authentication failure is reported as such and the key is not echoed anywhere', async () => {
    const m = mock(() => new Response('{"errors":[{"detail":"Authentication failed. Your API key is either missing, incorrect, or revoked."}]}', { status: 401 })); setup(cfgOf(), m.f)
    const v = await lookup('8.8.8.8'); assert.equal(v.status, 'lookup_failed'); assert.equal(v.last_error?.kind, 'auth'); assert.ok(!JSON.stringify(v).includes(KEY))
  })
  it('after a 429 it pauses ALL lookups until the provider says, and reports rate_limited, not clean', async () => {
    const m = mock(() => new Response('{}', { status: 429, headers: { 'Retry-After': '600' } })); setup(cfgOf(), m.f)
    const a = await lookup('8.8.8.8'); assert.equal(a.status, 'rate_limited')
    const b = await lookup('1.1.1.1'); assert.equal(b.status, 'rate_limited'); assert.equal(m.calls.length, 1, 'no request while paused')
    clock += 601_000; const ok = mock((_n, ip) => json(body(ip))); void ok // the pause has ended: the next lookup is allowed to call again
    await lookup('9.9.9.9'); assert.equal(m.calls.length, 2)
  })
  it('enforces the per-minute and daily budgets', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf({ ABUSEIPDB_MAX_LOOKUPS_PER_MINUTE: '2' }), m.f)
    await lookup('8.8.8.1'); await lookup('8.8.8.2'); const v = await lookup('8.8.8.3'); assert.equal(v.status, 'rate_limited'); assert.equal(v.last_error?.kind, 'budget'); assert.equal(m.calls.length, 2)
    clock += 61_000; assert.equal((await lookup('8.8.8.3')).status, 'ok')
    const d = mock((_n, ip) => json(body(ip))); setup(cfgOf({ ABUSEIPDB_DAILY_BUDGET: '1' }), d.f)
    await lookup('8.8.4.1'); assert.equal((await lookup('8.8.4.2')).status, 'rate_limited'); assert.equal(d.calls.length, 1)
  })
  it('never calls out for private, loopback, reserved or invalid addresses', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf(), m.f)
    for (const ip of ['192.168.5.239', '10.0.0.1', '127.0.0.1', 'fd00::1', '2001:db8::1', '224.0.0.1']) { const v = await lookup(ip); assert.equal(v.status, 'not_applicable', ip); assert.equal(v.data, null) }
    assert.equal((await lookup('garbage')).status, 'not_applicable'); assert.equal(m.calls.length, 0)
  })
  it('does a lookup for a public IPv6 address', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf(), m.f); const v = await lookup('2606:4700:4700:0:0:0:0:1111'); assert.equal(v.status, 'ok'); assert.equal(m.calls.length, 1); assert.equal(v.ip, '2606:4700:4700::1111')
  })
  it('makes no call when the key is missing or the integration is disabled, and says Not checked, not clean', async () => {
    const m = mock((_n, ip) => json(body(ip)))
    setup(loadIntelConfig({ ABUSEIPDB_ENABLED: '1' }), m.f); const a = await lookup('8.8.8.8'); assert.equal(a.status, 'not_configured'); assert.match(a.note, /API_KEY/)
    setup(loadIntelConfig({ ABUSEIPDB_API_KEY: KEY }), m.f); const b = await lookup('8.8.8.8'); assert.equal(b.status, 'disabled')
    assert.equal(m.calls.length, 0)
  })
  it('a disabled integration still shows an earlier cached reputation, marked by its age', async () => {
    const m = mock((_n, ip) => json(body(ip))); const repo = setup(cfgOf({ ABUSEIPDB_CACHE_TTL_SECONDS: '3600' }), m.f); await lookup('8.8.8.8')
    setIntelEnvForTests({ repo, cfg: () => loadIntelConfig({}), fetch: m.f, now: () => clock + 100_000_000 })
    const v = await lookup('8.8.8.8'); assert.equal(v.status, 'stale'); assert.equal(v.data?.abuse_confidence_score, 87); assert.equal(m.calls.length, 1)
  })
  it('manual refresh is declined while the stored lookup is younger than the minimum, then allowed', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf({ ABUSEIPDB_REFRESH_MIN_AGE_SECONDS: '300' }), m.f); await lookup('8.8.8.8')
    const a = await lookup('8.8.8.8', { refresh: true }); assert.equal(m.calls.length, 1); assert.match(a.note, /Refresh declined/)
    clock += 301_000; const b = await lookup('8.8.8.8', { refresh: true }); assert.equal(m.calls.length, 2); assert.equal(b.source, 'live')
  })
  it('keeps a history of snapshots when reputation changes, and not for an identical answer', async () => {
    let score = 10; const m = mock((_n, ip) => json(body(ip, { abuseConfidenceScore: score }))); const repo = setup(cfgOf({ ABUSEIPDB_REFRESH_MIN_AGE_SECONDS: '0' }), m.f)
    await lookup('8.8.8.8'); clock += 1000; await lookup('8.8.8.8', { refresh: true }); assert.equal(repo.snapshots.length, 1, 'same answer: no new snapshot')
    score = 55; clock += 1000; await lookup('8.8.8.8', { refresh: true }); assert.equal(repo.snapshots.length, 2)
    const h = await repo.history('8.8.8.8', 10); assert.deepEqual(h.map((x) => x.score), [55, 10])
  })
  it('records provider, lookup time and source on every snapshot', async () => {
    const m = mock((_n, ip) => json(body(ip))); const repo = setup(cfgOf(), m.f); await lookup('8.8.8.8', { source: 'alert', user: 'analyst1' })
    const s = await repo.current('8.8.8.8'); assert.equal(s?.provider, 'abuseipdb'); assert.equal(s?.source, 'alert'); assert.equal(s?.looked_up_at, Math.floor(clock / 1000)); assert.equal(s?.requested_by, 'analyst1')
  })
  it('cachedView never touches the network (the alerting path)', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf(), m.f)
    const a = await cachedView('8.8.8.8'); assert.equal(a.status, 'not_checked'); assert.equal(m.calls.length, 0)
    await lookup('8.8.8.8'); const b = await cachedView('8.8.8.8'); assert.equal(b.status, 'ok'); assert.equal(m.calls.length, 1)
  })
  it('enrichInBackground is non-blocking, bounded and never throws, even when the provider is down', async () => {
    const m = mock(() => { throw new Error('boom') }); setup(cfgOf({ ABUSEIPDB_MAX_RETRIES: '0' }), m.f)
    assert.doesNotThrow(() => { enrichInBackground('8.8.8.8'); enrichInBackground('8.8.8.9'); enrichInBackground('8.8.8.10') })
    await new Promise((r) => setTimeout(r, 30)); assert.ok(m.calls.length <= 2)
  })
  it('a storage failure is reported as a failed lookup, not as a clean address and not as an exception', async () => {
    const repo = { ...memoryRepo(), current: async () => { throw new Error('db down') } }
    setIntelEnvForTests({ repo: repo as any, cfg: () => cfgOf(), fetch: mock((_n, ip) => json(body(ip))).f, now: () => clock })
    const v = await lookup('8.8.8.8'); assert.equal(v.status, 'lookup_failed'); assert.equal(v.data, null)
  })
  it('the brief used by Slack and the AI layer carries only returned fields plus the status', async () => {
    const m = mock((_n, ip) => json(body(ip, { abuseConfidenceScore: 0, totalReports: 0, lastReportedAt: null, countryCode: undefined, isp: undefined }))); setup(cfgOf(), m.f)
    const b = briefOf(await lookup('8.8.8.8')); assert.equal(b.status, 'ok'); assert.equal(b.score, 0); assert.equal(b.country, null); assert.equal(b.isp, null)
    const n = briefOf(await cachedView('192.168.1.1')); assert.equal(n.status, 'not_applicable'); assert.equal(n.score, null)
  })
  it('status reports usage without exposing the key', async () => {
    const m = mock((_n, ip) => json(body(ip))); setup(cfgOf({ ABUSEIPDB_DAILY_BUDGET: '10' }), m.f); await lookup('8.8.8.8')
    const s = await intelStatus(); assert.equal(s.enabled, true); assert.equal(s.today_utc.calls, 1); assert.equal(s.today_utc.budget_remaining, 9); assert.ok(!JSON.stringify(s).includes(KEY))
  })
})
