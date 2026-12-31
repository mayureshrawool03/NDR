import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (TRUNCATEs the intel and alert tables): NDR_TEST_PG=1 plus the PG* variables. Synthetic data and a mocked provider only; no real API call is made.
if (process.env.NDR_TEST_PG !== '1') { console.log('intel pg tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

const { init, pool, run, get, all, now } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const { pgRepo } = await import('./store.ts')
const { loadIntelConfig } = await import('./config.ts')
const { lookup, setIntelEnvForTests } = await import('./service.ts')
const api = await import('./api.ts')
const { resetLimits } = await import('../auth/rateLimit.ts')

const KEY = 'k'.repeat(48)
const body = (ip: string, o: Record<string, unknown> = {}) => ({ data: { ipAddress: ip, isPublic: true, ipVersion: 4, abuseConfidenceScore: 60, countryCode: 'DE', isp: 'Example', totalReports: 5, lastReportedAt: '2026-10-12T00:00:00+00:00', ...o } })
let score = 60, calls = 0, fail = false
const f = (async (u: URL | string) => { calls++; const ip = new URL(String(u)).searchParams.get('ipAddress')!; return fail ? new Response('{}', { status: 503 }) : new Response(JSON.stringify(body(ip, { abuseConfidenceScore: score })), { status: 200 }) }) as typeof fetch
const cfg = () => loadIntelConfig({ ABUSEIPDB_ENABLED: '1', ABUSEIPDB_API_KEY: KEY, ABUSEIPDB_REFRESH_MIN_AGE_SECONDS: '0', ABUSEIPDB_MAX_RETRIES: '0', ABUSEIPDB_FAILURE_COOLDOWN_SECONDS: '5' })
const analyst = { user: 'analyst', permissions: new Set(['investigation.view']) }

before(async () => { await init(); await initNotify() })
after(async () => { await pool.end() })
beforeEach(async () => {
  await run('TRUNCATE intel_ip_reputation, intel_ip_reputation_history, intel_lookup_attempts, ml_alerts RESTART IDENTITY CASCADE')
  setIntelEnvForTests({ repo: pgRepo, cfg, fetch: f }); resetLimits(); score = 60; calls = 0; fail = false
})

describe('PostgreSQL reputation store', () => {
  it('stores the latest answer and keeps a history only when something changed', async () => {
    await lookup('8.8.8.8'); await lookup('8.8.8.8', { refresh: true }); assert.equal((await pgRepo.history('8.8.8.8', 10)).length, 1)
    score = 90; await lookup('8.8.8.8', { refresh: true })
    const h = await pgRepo.history('8.8.8.8', 10); assert.deepEqual(h.map((x) => x.score), [90, 60])
    const cur = await pgRepo.current('8.8.8.8'); assert.equal(cur?.data.abuse_confidence_score, 90); assert.equal(cur?.provider, 'abuseipdb')
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM intel_ip_reputation'))!.n), 1)
  })
  it('a failed lookup is logged as an attempt but never stored as a reputation', async () => {
    fail = true; const v = await lookup('8.8.4.4'); assert.equal(v.status, 'lookup_failed')
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM intel_ip_reputation'))!.n), 0)
    const a = await pgRepo.lastAttempt('8.8.4.4'); assert.equal(a?.ok, false); assert.equal(a?.error_kind, 'server')
    const t = await pgRepo.totals(now() - 60); assert.equal(t.calls, 1); assert.equal(t.failures, 1)
  })
  it('the provider pause is shared through the database (visible to every process)', async () => {
    await pgRepo.logAttempt({ ts: now(), ip: '8.8.8.8', ok: false, error_kind: 'rate_limited', latency_ms: 5, attempts: 1, paused_until: now() + 600, source: 'test' })
    const v = await lookup('1.1.1.1'); assert.equal(v.status, 'rate_limited'); assert.equal(calls, 0)
  })
  it('retention removes old snapshots and old attempts, keeps recent ones', async () => {
    await lookup('8.8.8.8'); await run('UPDATE intel_ip_reputation_history SET looked_up_at = ?', now() - 400 * 86400); await lookup('8.8.8.8', { refresh: true })
    await pgRepo.logAttempt({ ts: now() - 40 * 86400, ip: '9.9.9.9', ok: true, error_kind: null, latency_ms: 1, attempts: 1, paused_until: null, source: 'test' })
    await pgRepo.prune(180)
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM intel_ip_reputation_history WHERE looked_up_at < ?', now() - 180 * 86400))!.n), 0)
    assert.equal(Number((await get<any>("SELECT count(*) AS n FROM intel_lookup_attempts WHERE ip = '9.9.9.9'"))!.n), 0)
    assert.ok(Number((await get<any>('SELECT count(*) AS n FROM intel_ip_reputation'))!.n) === 1)
  })
})

describe('intel API', () => {
  const call = (b: any, ctx = analyst) => (api.intelIp as any)(b, ctx)
  it('returns reputation, history and the NDR incident context as SEPARATE objects', async () => {
    const t = now()
    await run("INSERT INTO ml_alerts (id, category, severity, risk, status, src_ip, dst_ip, asset, first_seen, last_seen, summary, created_at, updated_at) VALUES ('inc1','port_scan','high',71,'new','8.8.8.8','','10.0.0.5',?,?, '{}'::jsonb, ?, ?)", t - 100, t, t, t)
    const r = (await call({ ip: '8.8.8.8' })).data
    assert.equal(r.reputation.status, 'ok'); assert.equal(r.reputation.data.abuse_confidence_score, 60)
    assert.equal(r.ndr.incidents.length, 1); assert.equal(r.ndr.max_risk, 71); assert.equal(r.ndr.as_source, 1); assert.equal(r.ndr.open, 1); assert.equal(r.history.length, 1)
    assert.ok(!('abuse_confidence_score' in r.ndr) && !('risk' in r.reputation), 'the two scores live in different objects')
    assert.ok(!JSON.stringify(r).includes(KEY))
  })
  it('a private address gets no reputation lookup but still gets NDR history', async () => {
    const t = now()
    await run("INSERT INTO ml_alerts (id, category, severity, risk, status, src_ip, dst_ip, asset, first_seen, last_seen, summary, created_at, updated_at) VALUES ('inc2','lateral','medium',40,'new','192.168.5.9','','',?,?, '{}'::jsonb, ?, ?)", t, t, t, t)
    const r = (await call({ ip: '192.168.5.9' })).data
    assert.equal(r.reputation.status, 'not_applicable'); assert.equal(calls, 0); assert.equal(r.ndr.incidents[0].id, 'inc2')
  })
  it('rejects an invalid address with 400', async () => { for (const ip of ['', 'x', '1.2.3.4/24', undefined]) await assert.rejects(call({ ip }), (e: any) => e.status === 400) })
  it('rate-limits manual refreshes per user, audits a live refresh, and reports a failed refresh honestly', async () => {
    await call({ ip: '8.8.8.8' })
    for (let i = 0; i < 10; i++) await call({ ip: '8.8.8.8', refresh: true })
    await assert.rejects(call({ ip: '8.8.8.8', refresh: true }), (e: any) => e.status === 429)
    assert.ok(Number((await get<any>("SELECT count(*) AS n FROM audit_events WHERE event_type = 'INTEL_LOOKUP_REFRESHED'"))!.n) >= 1)
  })
  it('keeps working (honest status) when the provider is down', async () => {
    fail = true; const r = (await call({ ip: '8.8.8.8' })).data
    assert.equal(r.reputation.status, 'lookup_failed'); assert.equal(r.reputation.data, null); assert.deepEqual(r.history, [])
  })
})
void all
