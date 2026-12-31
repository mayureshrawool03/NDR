import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { LABELS, lookupIp, parseCidr, parseCreateDate, parseFeed, parseIp, type AwsFeed } from './ranges.ts'
import { AwsFeedStore, feedConfig, type FeedConfig } from './feed.ts'
import { awsPanel, awsExport, makeGate, MAX_ADDRESSES, applyView, joinRows, reasonOf, toCsv, CSV_HEAD, type Agg, type AlertCtx } from './panel.ts'

const raw = (extra: { v4?: any[]; v6?: any[] } = {}, o: { createDate?: string; syncToken?: string } = {}) => ({
  syncToken: o.syncToken ?? '1700000000', createDate: o.createDate ?? '2026-11-30-10-00-00',
  prefixes: [
    { ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'AMAZON', network_border_group: 'us-east-1' },
    { ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'EC2', network_border_group: 'us-east-1' },
    { ip_prefix: '3.0.5.0/24', region: 'us-east-1', service: 'S3', network_border_group: 'us-east-1' },
    { ip_prefix: '52.95.0.0/16', region: 'GLOBAL', service: 'CLOUDFRONT', network_border_group: 'GLOBAL' },
    { ip_prefix: '54.240.0.0/18', region: 'eu-west-1', service: 'AMAZON' },
    ...(extra.v4 ?? []),
  ],
  ipv6_prefixes: [
    { ipv6_prefix: '2600:1f00::/24', region: 'us-west-2', service: 'AMAZON', network_border_group: 'us-west-2' },
    { ipv6_prefix: '2600:1f18:4000::/36', region: 'us-east-1', service: 'EC2', network_border_group: 'us-east-1' },
    ...(extra.v6 ?? []),
  ],
})
const small = { minPrefixes: 3 }
const feed = (r = raw()): AwsFeed => parseFeed(r, small)
const NOW = 1_800_000_000
const ok = (f: AwsFeed | null = feed(), stale = false) => ({ feed: f, stale })

test('addresses: IPv4, IPv6 (compressed, uppercase, embedded IPv4), mapped, and everything that is not an address', () => {
  assert.equal(parseIp('3.0.5.9')?.family, 4)
  assert.equal(parseIp(' 3.0.5.9 ')?.text, '3.0.5.9')
  assert.equal(parseIp('2600:1F00::1')?.family, 6)
  assert.equal(parseIp('::1')?.value, 1n)
  assert.equal(parseIp('2600:1f00:0:0:0:0:0:1')?.value, parseIp('2600:1f00::1')?.value)
  const m = parseIp('::ffff:3.0.5.9')!
  assert.deepEqual([m.family, m.mapped, m.text], [4, true, '3.0.5.9'])
  assert.equal(parseIp('::ffff:300:509')?.text, '3.0.5.9')
  for (const bad of ['', '   ', 'abc', '256.1.1.1', '1.2.3', '1.2.3.4.5', '01.2.3.4', '1.2.3.4/24', '1.2.3.4:80', 'fe80::1%eth0', '1:2:3:4:5:6:7:8:9', '::1::2', '2600:1f00::g', null, undefined, 42, {}, 'x'.repeat(100)]) assert.equal(parseIp(bad as any), null, `${String(bad)} must be invalid`)
})

test('CIDR: host bits, length and family are validated', () => {
  assert.ok(parseCidr('3.0.0.0/15'))
  assert.equal(parseCidr('3.0.1.0/15'), null, 'host bits set')
  assert.equal(parseCidr('3.0.0.0/33'), null)
  assert.equal(parseCidr('2600:1f00::/129'), null)
  assert.equal(parseCidr('3.0.0.0'), null)
  assert.equal(parseCidr('3.0.0.0/15/2'), null)
  assert.ok(parseCidr('0.0.0.0/0'))
})

test('createDate is read as UTC and impossible dates are refused', () => {
  assert.equal(parseCreateDate('2026-11-30-10-00-00'), Date.UTC(2026, 10, 30, 10) / 1000)
  for (const b of ['2026-11-31-10-00-00', '2026-13-01-00-00-00', '2026-11-30T10:00:00Z', '', null]) assert.equal(parseCreateDate(b as any), null)
})

test('feed validation: malformed, truncated or mostly broken feeds are rejected', () => {
  assert.throws(() => parseFeed(null), /not a JSON object/)
  assert.throws(() => parseFeed({ ...raw(), createDate: 'yesterday' }, small), /createDate/)
  assert.throws(() => parseFeed({ ...raw(), syncToken: '' }, small), /syncToken/)
  assert.throws(() => parseFeed({ syncToken: '1', createDate: '2026-01-01-00-00-00', prefixes: [] }, small), /ipv6_prefixes/)
  assert.throws(() => parseFeed(raw()), /only \d+ valid prefixes/, 'a feed with a handful of prefixes is truncated, not real')
  assert.throws(() => parseFeed(raw({ v4: Array.from({ length: 10 }, () => ({ ip_prefix: 'nope', service: 'EC2' })) }), small), /malformed/)
  const f = parseFeed(raw({ v4: [{ ip_prefix: 'nope', service: 'EC2' }] }), { ...small, maxSkippedShare: 0.2 })
  assert.equal(f.skipped, 1)
})

test('AWS match: range, service, region, border group; the most specific range wins; AMAZON is listed last', () => {
  const r = lookupIp('3.0.5.9', ok(), NOW)
  assert.equal(r.status, 'aws')
  assert.equal(r.label, 'AWS address')
  assert.deepEqual([r.range, r.service, r.region, r.network_border_group], ['3.0.5.0/24', 'S3', 'us-east-1', 'us-east-1'])
  assert.deepEqual(r.services, ['EC2', 'S3', 'AMAZON'])
  assert.deepEqual(r.matches.map((m) => m.prefix), ['3.0.5.0/24', '3.0.0.0/15', '3.0.0.0/15'])
  const broad = lookupIp('3.1.2.3', ok(), NOW)
  assert.deepEqual([broad.range, broad.service, broad.services], ['3.0.0.0/15', 'EC2', ['EC2', 'AMAZON']])
  const noBorder = lookupIp('54.240.1.1', ok(), NOW)
  assert.deepEqual([noBorder.service, noBorder.region, noBorder.network_border_group], ['AMAZON', 'eu-west-1', null], 'a field AWS does not publish is null, not invented')
  assert.equal(lookupIp('52.95.1.1', ok(), NOW).region, 'GLOBAL')
})

test('AWS match: IPv6 and IPv4-mapped IPv6, and range edges', () => {
  assert.equal(lookupIp('2600:1f18:4000::5', ok(), NOW).service, 'EC2')
  assert.equal(lookupIp('2600:1f18:4000::5', ok(), NOW).family, 6)
  assert.deepEqual(lookupIp('2600:1f18:4000::5', ok(), NOW).services, ['EC2', 'AMAZON'], 'the /24 AMAZON range also covers it')
  assert.equal(lookupIp('2600:1f00:ffff::1', ok(), NOW).service, 'AMAZON')
  const mapped = lookupIp('::ffff:3.0.5.9', ok(), NOW)
  assert.deepEqual([mapped.status, mapped.ip, mapped.ipv4_mapped, mapped.family], ['aws', '3.0.5.9', true, 4])
  assert.equal(lookupIp('3.1.255.255', ok(), NOW).status, 'aws', 'last address of 3.0.0.0/15')
  assert.equal(lookupIp('3.2.0.0', ok(), NOW).status, 'not_in_aws', 'first address after it')
  assert.equal(lookupIp('2600:2000::', ok(), NOW).status, 'not_in_aws', 'first address after 2600:1f00::/24')
})

test('not found, private, reserved, invalid and unavailable are five different answers', () => {
  const nf = lookupIp('8.8.8.8', ok(), NOW)
  assert.equal(nf.status, 'not_in_aws'); assert.equal(nf.label, 'Not found in current AWS ranges'); assert.match(nf.note, /does not make it safe/)
  for (const ip of ['10.1.2.3', '172.16.0.1', '192.168.1.1', 'fd00::1']) assert.equal(lookupIp(ip, ok(), NOW).status, 'private', ip)
  for (const ip of ['127.0.0.1', '169.254.169.254', '100.64.0.1', '224.0.0.1', '::1', 'fe80::1', '2001:db8::1', '192.0.2.1']) assert.equal(lookupIp(ip, ok(), NOW).status, 'reserved', ip)
  for (const ip of ['999.1.1.1', 'not-an-ip', '', '1.2.3.4/24']) { const r = lookupIp(ip, ok(), NOW); assert.equal(r.status, 'invalid', ip); assert.equal(r.ip, null) }
  const none = lookupIp('3.0.5.9', ok(null), NOW)
  assert.equal(none.status, 'feed_unavailable'); assert.equal(none.feed, null)
  assert.notEqual(none.label, LABELS.not_in_aws, 'a missing feed is never reported as "not found"')
  assert.equal(lookupIp('10.1.2.3', ok(null), NOW).status, 'private', 'private needs no feed')
  assert.equal(lookupIp('abc', ok(null), NOW).status, 'invalid')
})

test('a private address is never matched even if a feed lists it, and labels never say malicious or legitimate', () => {
  const f = parseFeed(raw({ v4: [{ ip_prefix: '10.0.0.0/8', service: 'EC2', region: 'x' }] }), small)
  assert.equal(lookupIp('10.9.9.9', ok(f), NOW).status, 'private')
  for (const v of Object.values(LABELS)) assert.doesNotMatch(v, /malicious|legitimate|safe|trusted|benign/i)
  const aws = lookupIp('3.0.5.9', ok(), NOW)
  assert.match(aws.note, /not whether the traffic is legitimate or malicious/)
  assert.match(aws.note, /does not allowlist, block or suppress/)
})

test('every result carries the feed version and the lookup time; a stale feed is flagged', () => {
  const r = lookupIp('3.0.5.9', ok(feed(), true), NOW)
  assert.deepEqual(r.feed, { create_date: '2026-11-30-10-00-00', create_epoch: Date.UTC(2026, 10, 30, 10) / 1000, sync_token: '1700000000' })
  assert.equal(r.looked_up_at, NOW); assert.equal(r.feed_stale, true)
  assert.equal(lookupIp('3.0.5.9', ok(), NOW).feed_stale, false)
  assert.equal(lookupIp('8.8.8.8', ok(feed(), true), NOW).feed_stale, true, 'a "not found" from a stale feed says so')
})

// ---------- feed store ----------
const reply = (body: unknown, init: ResponseInit = {}) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status: 200, ...init })
async function store(f: typeof fetch, over: Partial<FeedConfig> = {}, now = { t: NOW }) {
  const dir = await mkdtemp(join(tmpdir(), 'aws-test-'))
  const s = new AwsFeedStore({ ...feedConfig({}), cacheDir: dir, refreshSec: 3600, staleSec: 7200, ...over }, { fetch: f, now: () => now.t, parse: small })
  return { s, dir, now, done: () => rm(dir, { recursive: true, force: true }) }
}

test('feed: fetch, status, createDate retained; a failed refresh keeps the last good feed and reports the error', async () => {
  let mode: 'ok' | 'down' | 'html' | 'old' | 'big' = 'ok'
  const f = (async () => {
    if (mode === 'down') return reply('no', { status: 503 })
    if (mode === 'html') return reply('<html>captive portal</html>')
    if (mode === 'old') return reply(raw({}, { createDate: '2026-01-01-00-00-00', syncToken: '1' }))
    if (mode === 'big') return reply('x', { headers: { 'content-length': String(99 * 1024 * 1024) } })
    return reply(raw())
  }) as typeof fetch
  const t = await store(f)
  try {
    assert.equal(t.s.status().state, 'unavailable')
    assert.equal(lookupIp('3.0.5.9', t.s.state(), NOW).status, 'feed_unavailable')
    let st = await t.s.refresh()
    assert.deepEqual([st.state, st.create_date, st.sync_token, st.loaded_from, st.last_checked_at, st.last_error], ['ok', '2026-11-30-10-00-00', '1700000000', 'network', NOW, null])
    assert.ok(st.v4_prefixes >= 5 && st.v6_prefixes >= 2)
    for (const m of ['down', 'html', 'old', 'big'] as const) {
      mode = m; t.now.t += 60
      st = await t.s.refresh()
      assert.ok(st.last_error, `${m}: error recorded`)
      assert.equal(st.create_date, '2026-11-30-10-00-00', `${m}: the good feed stays`)
      assert.equal(st.last_checked_at, NOW, `${m}: last_checked_at is not advanced by a failure`)
      assert.equal(lookupIp('3.0.5.9', t.s.state(), t.now.t).status, 'aws', `${m}: lookups keep working`)
    }
    assert.match((await (async () => { mode = 'old'; return t.s.refresh() })()).last_error!, /older than the one in use/)
    mode = 'ok'; t.now.t += 60
    st = await t.s.refresh()
    assert.equal(st.last_error, null); assert.equal(st.last_checked_at, t.now.t)
  } finally { await t.done() }
})

test('feed: becomes stale when it cannot be confirmed, answers with the old data, and recovers', async () => {
  let up = true
  const t = await store((async () => (up ? reply(raw()) : reply('x', { status: 500 }))) as typeof fetch, { staleSec: 7200 })
  try {
    await t.s.refresh()
    up = false; t.now.t += 7000; await t.s.refresh()
    assert.equal(t.s.status().state, 'ok')
    t.now.t += 300; await t.s.refresh()
    assert.equal(t.s.status().state, 'stale')
    const r = lookupIp('3.0.5.9', t.s.state(), t.now.t)
    assert.deepEqual([r.status, r.feed_stale], ['aws', true])
    up = true; await t.s.refresh()
    assert.equal(t.s.status().state, 'ok')
  } finally { await t.done() }
})

test('feed: disk cache gives a warm start, keeps its original check time, and a damaged cache is ignored', async () => {
  const t = await store((async () => reply(raw())) as typeof fetch)
  try {
    await t.s.refresh()
    const fresh = new AwsFeedStore(t.s.cfg, { fetch: (async () => { throw new Error('offline') }) as typeof fetch, now: () => NOW + 500, parse: small })
    assert.equal(await fresh.loadCache(), true)
    const st = fresh.status()
    assert.deepEqual([st.state, st.loaded_from, st.last_checked_at, st.create_date], ['ok', 'disk_cache', NOW, '2026-11-30-10-00-00'])
    const old = new AwsFeedStore(t.s.cfg, { now: () => NOW + 999_999, parse: small }); await old.loadCache()
    assert.equal(old.status().state, 'stale', 'a cache that has not been confirmed for a long time is stale, not fresh')
    await writeFile(join(t.dir, 'ip-ranges.json'), '{"checked_at": 1, "feed": {"syncToken": "x"}}')
    assert.equal(await new AwsFeedStore(t.s.cfg, { now: () => NOW, parse: small }).loadCache(), false)
    await writeFile(join(t.dir, 'ip-ranges.json'), 'not json')
    assert.equal(await new AwsFeedStore(t.s.cfg, { now: () => NOW, parse: small }).loadCache(), false)
  } finally { await t.done() }
})

test('feed: concurrent refreshes share one fetch; disabled feed never fetches; config is https only', async () => {
  let calls = 0
  const t = await store((async () => { calls++; await new Promise((r) => setTimeout(r, 20)); return reply(raw()) }) as typeof fetch)
  try {
    await Promise.all([t.s.refresh(), t.s.refresh(), t.s.refresh()])
    assert.equal(calls, 1)
  } finally { await t.done() }
  const off = await store((async () => { calls++; return reply(raw()) }) as typeof fetch, { enabled: false })
  try {
    const st = await off.s.refresh()
    assert.equal(calls, 1); assert.equal(st.state, 'disabled')
    assert.equal(lookupIp('3.0.5.9', off.s.state(), NOW).status, 'feed_unavailable')
  } finally { await off.done() }
  assert.throws(() => feedConfig({ NDR_AWS_RANGES_URL: 'http://ip-ranges.amazonaws.com/ip-ranges.json' }), /https/)
  assert.equal(feedConfig({}).url, 'https://ip-ranges.amazonaws.com/ip-ranges.json')
  assert.equal(feedConfig({ NDR_AWS_RANGES: 'OFF' }).enabled, false)
  assert.equal(feedConfig({ NDR_AWS_RANGES_REFRESH_SEC: '5' }).refreshSec, 21_600, 'an out-of-range value falls back to the default')
})

test('feed: listeners hear about a new version once, not on every unchanged refresh', async () => {
  const t = await store((async () => reply(raw())) as typeof fetch)
  const seen: string[] = []
  t.s.onChange((e) => seen.push(`${e.kind}:${e.status.create_date}`))
  try { await t.s.refresh(); await t.s.refresh(); assert.deepEqual(seen, ['updated:2026-11-30-10-00-00']) } finally { await t.done() }
})

// ---------- panel ----------
const agg = (ip: string, role: Agg['role'], over: Partial<Agg> = {}): Agg => ({ ip, role, events: 10, peers: 2, first_seen: NOW - 100, last_seen: NOW - 10, last_protocol: 'tcp', last_port: 443, last_direction: 'outbound', protocols: ['tcp'], ports: [443], directions: ['outbound'], ...over })
const alert = (over: Partial<AlertCtx> = {}): AlertCtx => ({ id: 'a1', category: 'port_scan', severity: 'high', status: 'new', why: 'Many ports probed', hostname: null, first_seen: NOW - 50, last_seen: NOW - 5, ...over })
const rows = (alerts = new Map<string, AlertCtx[]>(), shown = true) => joinRows([
  agg('3.0.5.9', 'destination', { events: 50 }), agg('3.0.5.9', 'source', { events: 5, last_port: 22, last_direction: 'inbound', directions: ['inbound'] }), agg('8.8.8.8', 'destination', { events: 80 }), agg('54.240.1.1', 'destination', { events: 7, last_seen: NOW }),
  agg('10.1.1.1', 'source'), agg('::1', 'source'), agg('bogus', 'source'),
], { state: ok(), at: NOW, alerts, alertsShown: shown })

test('panel: the default list is AWS matches only; other classes are separate views, never mixed in', () => {
  const r = rows()
  assert.deepEqual(applyView(r, {}).map((x) => `${x.ip}/${x.role}`), ['3.0.5.9/destination', '54.240.1.1/destination', '3.0.5.9/source'])
  assert.deepEqual(applyView(r, { status: 'not_in_aws' }).map((x) => x.ip), ['8.8.8.8'])
  assert.deepEqual(applyView(r, { status: 'all_public' }).map((x) => x.ip), ['8.8.8.8', '3.0.5.9', '54.240.1.1', '3.0.5.9'])
  assert.deepEqual(applyView(r, { status: 'private' }).map((x) => x.ip), ['10.1.1.1'])
  assert.deepEqual(applyView(r, { status: 'reserved' }).map((x) => x.ip), ['::1'])
  assert.deepEqual(applyView(r, { status: 'invalid' }).map((x) => x.ip), ['bogus'])
  assert.deepEqual(applyView(r, { status: 'nonsense' }).map((x) => x.aws.status), ['aws', 'aws', 'aws'], 'an unknown view falls back to the AWS list')
})

test('panel: search, filters and sort', () => {
  const r = rows()
  assert.deepEqual(applyView(r, { q: 's3' }).map((x) => x.ip), ['3.0.5.9', '3.0.5.9'])
  assert.deepEqual(applyView(r, { q: 'EU-WEST-1' }).map((x) => x.ip), ['54.240.1.1'])
  assert.deepEqual(applyView(r, { q: '3.0.5.0/24' }).length, 2)
  assert.deepEqual(applyView(r, { role: 'source' }).map((x) => x.ip), ['3.0.5.9'])
  assert.deepEqual(applyView(r, { service: 'EC2' }).length, 2)
  assert.deepEqual(applyView(r, { direction: 'inbound' }).map((x) => x.role), ['source'])
  assert.deepEqual(applyView(r, { sort: { field: 'last_seen', dir: 'desc' } })[0].ip, '54.240.1.1')
  assert.deepEqual(applyView(r, { sort: { field: 'ip', dir: 'asc' } }).map((x) => x.ip), ['3.0.5.9', '3.0.5.9', '54.240.1.1'])
  const withAlerts = rows(new Map([['54.240.1.1', [alert({ hostname: 'api.example.test' })]]]))
  assert.deepEqual(applyView(withAlerts, { flag: 'alerted' }).map((x) => x.ip), ['54.240.1.1'])
  assert.equal(applyView(withAlerts, { flag: 'unalerted' }).length, 2)
  assert.deepEqual(applyView(withAlerts, { q: 'api.example' }).map((x) => x.ip), ['54.240.1.1'])
  assert.deepEqual(applyView(withAlerts, { q: 'port scan' }).length, 0, 'search matches stored text, not a prettified label')
  assert.deepEqual(applyView(withAlerts, { q: 'port_scan' }).map((x) => x.ip), ['54.240.1.1'])
})

test('panel: the reason NDR flagged an address is the alert, or an honest statement that there is none; SNI is never invented', () => {
  assert.match(reasonOf([], true), /No NDR alert references this address/)
  assert.match(reasonOf([alert(), alert({ id: 'a2' })], true), /^port scan alert \(high, new\): Many ports probed \(\+1 more alert\)$/)
  assert.match(reasonOf([alert()], false), /hidden/)
  const r = rows(new Map([['54.240.1.1', [alert({ hostname: 'api.example.test' })]]]))[3]
  assert.deepEqual([r.hostname, r.sni, r.alert_context], ['api.example.test', null, 'shown'])
  assert.equal(rows(new Map(), false)[0].alert_context, 'hidden')
})

test('CSV: one row per match with event, feed and lookup fields; hostnames cannot become formulas; a column count never drifts', () => {
  const r = rows(new Map([['3.0.5.9', [alert({ hostname: '=HYPERLINK("http://evil")', why: '+cmd|calc' })]]]))
  const csv = toCsv(applyView(r, {}))
  const lines = csv.trim().split('\n')
  assert.equal(lines.length, 4)
  assert.match(lines[0], /"Feed createDate","Feed syncToken","Feed Stale","Lookup Time \(UTC\)"/)
  const cols = (l: string) => l.split('","').length
  for (const l of lines) assert.equal(cols(l), CSV_HEAD.length, 'every row has every column')
  assert.match(csv, /"AWS address"/)
  assert.match(csv, /"'=HYPERLINK\(/, 'formula prefix neutralised')
  assert.match(csv, /"Not available \(not collected\)"/)
  assert.match(csv, /"2026-11-30-10-00-00","1700000000","No","2027-01-15T08:00:00Z"/)
  assert.doesNotMatch(csv, /malicious"|legitimate"/i)
  const nf = toCsv(applyView(r, { status: 'not_in_aws' }))
  assert.match(nf, /"Not found in current AWS ranges"/)
  const none = toCsv(joinRows([agg('3.0.5.9', 'destination')], { state: ok(null), at: NOW, alerts: new Map(), alertsShown: true }).filter((x) => applyView([x], { status: 'all_public' }).length))
  assert.match(none, /"AWS range data unavailable \(not checked\)"/); assert.match(none, /"No feed"/)
})

test('kill switch: NDR_AWS_PANEL=off refuses the panel and the export with 503 before any query is made; the address cap is bounded', async () => {
  process.env.NDR_AWS_PANEL = 'off'
  try {
    const ctx: any = { user: 'u', permissions: new Set(['network.connections.view']) }
    const body = { scope: { from: 1, to: 2 } }
    await assert.rejects(() => awsPanel(body, ctx), (e: any) => e.status === 503 && /NDR_AWS_PANEL=off/.test(e.message))
    await assert.rejects(() => awsExport(body, 'u'), (e: any) => e.status === 503)
  } finally { delete process.env.NDR_AWS_PANEL }
  assert.ok(MAX_ADDRESSES >= 1000 && MAX_ADDRESSES <= 50_000)
})

test('gate: builds run one at a time and later callers wait for their turn instead of failing; only a long queue is refused', async () => {
  const gate = makeGate(3)
  let active = 0, peak = 0
  const job = (v: number, fail = false) => async () => { peak = Math.max(peak, ++active); await new Promise((r) => setTimeout(r, 15)); active--; if (fail) throw new Error('boom'); return v }
  const out = await Promise.allSettled([gate(job(1)), gate(job(2, true)), gate(job(3))])
  assert.deepEqual(out.map((o) => (o.status === 'fulfilled' ? o.value : 'failed')), [1, 'failed', 3], 'a failed build does not block the next one')
  assert.equal(peak, 1)
  const many = await Promise.allSettled([1, 2, 3, 4, 5].map((n) => gate(job(n))))
  assert.deepEqual(many.map((o) => o.status), ['fulfilled', 'fulfilled', 'fulfilled', 'rejected', 'rejected'])
  assert.equal((many[3] as PromiseRejectedResult).reason.status, 429)
  assert.equal(await gate(job(9)), 9, 'the queue drains')
})
