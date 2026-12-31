import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (TRUNCATEs the AWS log and alert tables): NDR_TEST_PG=1 plus the PG* variables. Synthetic data only; no network call is made.
if (process.env.NDR_TEST_PG !== '1') { console.log('aws pg tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

const { init, pool, run, all, now } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const { AwsFeedStore, feedConfig, setAwsFeedForTests } = await import('./feed.ts')
const { awsLookup, alertContext, pgLogSink, recordFeedVersion, setLogSinkForTests } = await import('./panel.ts')
const { lookupIp } = await import('./ranges.ts')

const feedJson = {
  syncToken: '1700000000', createDate: '2026-11-30-10-00-00',
  prefixes: [{ ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'EC2', network_border_group: 'us-east-1' }, { ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'AMAZON', network_border_group: 'us-east-1' }, { ip_prefix: '52.95.0.0/16', region: 'GLOBAL', service: 'CLOUDFRONT' }],
  ipv6_prefixes: [{ ipv6_prefix: '2600:1f00::/24', region: 'us-west-2', service: 'AMAZON', network_border_group: 'us-west-2' }],
}
const store = async () => {
  const s = new AwsFeedStore({ ...feedConfig({}), cacheDir: '/nonexistent-ndr-aws' }, { fetch: (async () => new Response(JSON.stringify(feedJson))) as typeof fetch, parse: { minPrefixes: 3 }, writeCache: false, readCache: false })
  await s.refresh(); return s
}
const alert = (id: string, o: { src?: string; dst?: string; first: number; last: number; risk?: number; summary?: object }) =>
  run("INSERT INTO ml_alerts (id, category, severity, risk, status, src_ip, dst_ip, asset, first_seen, last_seen, summary, created_at, updated_at) VALUES (?, 'beaconing', 'high', ?, 'new', ?, ?, '', ?, ?, ?::jsonb, ?, ?)",
    id, o.risk ?? 50, o.src ?? '', o.dst ?? '', o.first, o.last, JSON.stringify(o.summary ?? {}), o.first, o.first)

before(async () => { await init(); await initNotify() })
after(async () => { setLogSinkForTests(null); setAwsFeedForTests(null); await pool.end() })
beforeEach(async () => { await run('TRUNCATE aws_lookup_log, aws_feed_versions, ml_alerts RESTART IDENTITY CASCADE'); setLogSinkForTests(null) })

describe('AWS range check on PostgreSQL', () => {
  it('schema creation is repeatable', async () => { await initNotify(); await initNotify() })

  it('logs the feed version and lookup time for every result served', async () => {
    const s = await store(); setAwsFeedForTests(s)
    const out = (await awsLookup({ ips: ['3.0.5.9', '8.8.8.8', '10.0.0.1', '127.0.0.1', 'nope', '2600:1f00::1'] }, { user: 'analyst', permissions: new Set() })).data as any
    assert.deepEqual(out.results.map((r: any) => r.status), ['aws', 'not_in_aws', 'private', 'reserved', 'invalid', 'aws'])
    const rows = await all<any>('SELECT * FROM aws_lookup_log ORDER BY id')
    assert.equal(rows.length, 6)
    assert.deepEqual(rows.map((r) => r.status), ['aws', 'not_in_aws', 'private', 'reserved', 'invalid', 'aws'])
    assert.deepEqual([rows[0].feed_create_date, rows[0].feed_sync_token, rows[0].service, rows[0].matched_range, rows[0].context, rows[0].requested_by], ['2026-11-30-10-00-00', '1700000000', 'EC2', '3.0.0.0/15', 'lookup', 'analyst'])
    assert.ok(Math.abs(rows[0].looked_up_at - now()) < 5)
    assert.equal(rows[4].ip, 'nope', 'an invalid input is logged as typed')
    assert.equal(rows[4].feed_create_date, '2026-11-30-10-00-00')
  })

  it('a result produced with no feed is logged as unavailable, with no feed version', async () => {
    const s = new AwsFeedStore({ ...feedConfig({}), enabled: false }); setAwsFeedForTests(s)
    await awsLookup({ ips: ['3.0.5.9'] }, { user: 'u', permissions: new Set() })
    const r = (await all<any>('SELECT * FROM aws_lookup_log'))[0]
    assert.deepEqual([r.status, r.feed_create_date, r.feed_stale], ['feed_unavailable', null, false])
  })

  it('a logging failure never blocks the answer', async () => {
    setAwsFeedForTests(await store())
    setLogSinkForTests(async () => { throw new Error('disk full') })
    const out = (await awsLookup({ ips: ['3.0.5.9'] }, { user: 'u', permissions: new Set() })).data as any
    assert.equal(out.results[0].status, 'aws')
  })

  it('bulk logging handles more rows than one batch', async () => {
    const f = (await store()).state()
    const rows = Array.from({ length: 4500 }, (_, i) => lookupIp(`3.0.${(i >> 8) & 255}.${i & 255}`, f, now()))
    await pgLogSink(rows, 'export', 'u')
    assert.equal((await all<any>('SELECT count(*)::int AS n FROM aws_lookup_log'))[0].n, 4500)
  })

  it('records each feed version once and trims old log rows', async () => {
    const s = await store()
    await recordFeedVersion(s, 'first'); await recordFeedVersion(s, 'again')
    const v = await all<any>('SELECT * FROM aws_feed_versions')
    assert.equal(v.length, 1); assert.deepEqual([v[0].create_date, v[0].sync_token, v[0].v4_prefixes, v[0].v6_prefixes], ['2026-11-30-10-00-00', '1700000000', 3, 1])
    await run("INSERT INTO aws_lookup_log (looked_up_at, ip, status, context) VALUES (1000, '1.1.1.1', 'aws', 'lookup')")
    await recordFeedVersion(s, 'trim')
    assert.equal((await all<any>('SELECT count(*)::int AS n FROM aws_lookup_log'))[0].n, 0)
  })

  it('alert context: matches source or destination, limited to the time window, strongest first, hostname and reason from the alert', async () => {
    const t = now()
    await alert('a-dst', { dst: '3.0.5.9', first: t - 500, last: t - 100, risk: 40, summary: { evidence: ['Regular 60 s callbacks'], hostname: 'api.example.test' } })
    await alert('a-src', { src: '3.0.5.9', dst: '10.0.0.1', first: t - 400, last: t - 50, risk: 90, summary: { evidence: ['password=hunter2 seen'] } })
    await alert('a-old', { dst: '3.0.5.9', first: t - 90_000, last: t - 80_000, risk: 99 })
    await alert('a-other', { dst: '8.8.8.8', first: t - 400, last: t - 50 })
    const m = await alertContext(['3.0.5.9', '2600:1f00::1'], t - 3600, t)
    assert.deepEqual(m.get('3.0.5.9')!.map((a) => a.id), ['a-src', 'a-dst'])
    assert.equal(m.get('3.0.5.9')![1].hostname, 'api.example.test')
    assert.equal(m.get('3.0.5.9')![1].why, 'Regular 60 s callbacks')
    assert.doesNotMatch(m.get('3.0.5.9')![0].why, /hunter2/, 'secrets in alert text are masked')
    assert.equal(m.has('8.8.8.8'), false); assert.equal(m.has('2600:1f00::1'), false)
  })
})
