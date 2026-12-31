import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { DnsCache } from './dnsCache.ts'
import { dnsConfig, enrich, resolveIp, type DnsClient, type DnsResult } from './flowDns.ts'

const client = (source: string, ptr: Record<string, string[] | string>): DnsClient & { asked: string[] } => {
  const asked: string[] = []
  const fail = (code: string) => Object.assign(new Error(code), { code })
  return { source, asked, reverse: async (ip) => { asked.push(ip); const v = ptr[ip] ?? 'ENOTFOUND'; if (typeof v === 'string') throw fail(v); return v }, forward: async () => { throw fail('ENOTFOUND') } }
}

test('internal resolver is asked first, the server resolver keeps cluster-only names, public lists never see private addresses', async () => {
  const pub = client('public', {}), internal = client('corp', { '10.0.0.1': ['siem.corp.example'], '10.0.0.3': 'ETIMEOUT' }), own = client('cluster', { '10.0.0.2': ['kube-dns.cluster.local'] })
  const c = { pub, own, internal }
  assert.deepEqual([(await resolveIp('10.0.0.1', c)).source, (await resolveIp('10.0.0.2', c)).source], ['corp', 'cluster'])
  const failed = await resolveIp('10.0.0.3', c)
  assert.equal(failed.status, 'failed', 'a failed first resolver is not reported as "no name"')
  const none = await resolveIp('10.0.0.4', c)
  assert.equal(none.status, 'none')
  assert.equal(none.source, 'corp; cluster')
  await resolveIp('8.8.8.8', c)
  assert.deepEqual(pub.asked, ['8.8.8.8'])
  assert.ok(!internal.asked.includes('8.8.8.8') && !own.asked.includes('8.8.8.8'))
  assert.deepEqual(own.asked, ['10.0.0.2', '10.0.0.3', '10.0.0.4'])
  await enrich(['192.168.1.1'], { enabled: true, publicServers: [], budgetMs: 500 }, { pub, own, internal })
  assert.ok(internal.asked.includes('192.168.1.1'))
  assert.deepEqual(dnsConfig({ NDR_REPORT_DNS_INTERNAL_SERVERS: ' 10.1.1.1, 10.1.1.2 ' }).internalServers, ['10.1.1.1', '10.1.1.2'])
})

const result = (ip: string, at: number, status: DnsResult['status'] = 'none'): DnsResult => ({ ip, status, names: [], forward: '', source: 's', at })

test('cache: results are reused, expire, failures retry sooner, size is bounded', async () => {
  let clock = 0, calls = 0
  const cache = new DnsCache({ resolve: async (ip) => { calls++; return result(ip, clock, ip === 'bad' ? 'failed' : 'none') }, now: () => clock, ttlSec: 100, failTtlSec: 10, max: 3 })
  await cache.now(['a', 'bad'], 100); await cache.now(['a', 'bad'], 100)
  assert.equal(calls, 2)
  clock = 11
  assert.ok(cache.get('a')); assert.equal(cache.get('bad'), undefined)
  clock = 101
  assert.equal(cache.get('a'), undefined)
  await cache.now(['b', 'c', 'd', 'e'], 100)
  assert.equal(['b', 'c', 'd', 'e'].filter((x) => cache.get(x)).length, 3)
})

test('cache: a page does not wait past its budget, duplicates share one lookup, background drains with bounded concurrency', async () => {
  let active = 0, peak = 0, calls = 0
  const cache = new DnsCache({ concurrency: 3, resolve: async (ip) => { calls++; peak = Math.max(peak, ++active); await new Promise((r) => setTimeout(r, 30)); active--; return result(ip, Math.floor(Date.now() / 1000)) } })
  const t0 = Date.now()
  await cache.now(['slow'], 5)
  assert.ok(Date.now() - t0 < 28); assert.equal(cache.get('slow'), undefined)
  await Promise.all([cache.now(['slow'], 200), cache.now(['slow'], 200)])
  assert.equal(calls, 1); assert.ok(cache.get('slow'))
  peak = 0
  cache.background(Array.from({ length: 10 }, (_, i) => `ip${i}`))
  await new Promise((r) => setTimeout(r, 250))
  assert.equal(calls, 11); assert.ok(peak <= 3, `peak ${peak}`)
})

// The real handlers against a stand-in ClickHouse (the module reads CH_URL when first imported).
test('panel API: aggregation, source context, search by IP and DNS name, filters, sorting, paging and CSV', async (t) => {
  const asked: string[] = []
  const dests = [['10.9.9.9', 500, 3], ['93.1.1.1', 300, 2], ['93.1.1.10', 300, 1], ['93.1.1.2', 20, 1]]
  const srv = http.createServer((req, res) => {
    let sql = ''
    req.on('data', (c) => (sql += c)); req.on('end', () => {
      asked.push(sql)
      const data = /LIMIT 5 BY dst_ip/.test(sql)
        ? [{ dst_ip: '10.9.9.9', src_ip: '10.0.0.7', events: 400, first_seen: 100, last_seen: 900 }]
        : dests.map(([dst_ip, events, sources]) => ({ dst_ip, events, sources, first_seen: 100, last_seen: 100 + Number(events) }))
      res.end(JSON.stringify({ meta: [], data, rows: data.length, statistics: { rows_read: 1 } }))
    })
  })
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r))
  t.after(() => srv.close())
  process.env.CH_URL = `http://127.0.0.1:${(srv.address() as { port: number }).port}`
  process.env.NDR_REPORT_DNS = 'off'
  const { dstDns, dstDnsExport, applyView, csvCell, toCsv, toDns, inventoryOf } = await import('./flowDnsPanel.ts')
  const ctx = { user: 'u', permissions: new Set<string>() } as never
  const scope = { from: 1_700_000_000, to: 1_700_003_600, filters: {} }
  const d = (await dstDns({ scope, pageSize: 10 }, ctx)).data as any
  assert.deepEqual(d.rows.map((r: any) => r.dst_ip), ['10.9.9.9', '93.1.1.1', '93.1.1.10', '93.1.1.2'])
  assert.equal(d.rows[0].top_sources[0].src_ip, '10.0.0.7')
  assert.equal(d.rows[0].cls, 'Private')
  assert.deepEqual(d.dns, { enabled: false, looked_up: 0, pending: 0 })
  assert.ok(d.rows.every((r: any) => r.dns.status === 'unavailable' && r.dns.record_type === 'PTR'))
  assert.match(asked.find((s) => /LIMIT 5 BY/.test(s))!, /dst_ip IN \(\{s?\w+:String\}/)
  assert.ok(!asked.some((s) => s.includes('93.1.1.1')), 'addresses are bound parameters, never part of the SQL text')
  assert.equal(((await dstDns({ scope, q: '93.1.1.1', pageSize: 10 }, ctx)).data as any).matched, 2)
  assert.equal(((await dstDns({ scope, cls: 'Private' }, ctx)).data as any).matched, 1)
  assert.equal(((await dstDns({ scope, status: 'found' }, ctx)).data as any).matched, 0)
  const csv = (await dstDnsExport({ format: 'dns', scope, q: '93.' }, 'u')).buffer!.toString()
  assert.equal(csv.trim().split('\n').length, 4)
  assert.match(csv, /DNS lookup unavailable/)

  const rows = d.rows.map(({ top_sources: _t, ...r }: any) => r)
  rows[3].dns = toDns(true, { ip: '93.1.1.2', status: 'found', names: ['mail.example.org'], forward: 'yes', source: 's', at: 5 })
  assert.deepEqual(applyView(rows, { q: 'MAIL.example' }).map((r) => r.dst_ip), ['93.1.1.2'])
  assert.equal(applyView(rows, { sort: { field: 'name', dir: 'desc' } })[0].dst_ip, '93.1.1.2', 'rows without a name go last')
  assert.deepEqual(applyView(rows, { sort: { field: 'dst_ip', dir: 'asc' } }).map((r) => r.dst_ip), ['10.9.9.9', '93.1.1.1', '93.1.1.2', '93.1.1.10'])
  assert.equal(csvCell('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`)
  rows[3].dns.names = ['@evil']
  assert.match(toCsv([rows[3]]), /"'@evil"/)
  assert.equal(toDns(true, undefined).status, 'pending')
})

test('inventory mapping: exact match only, ambiguity flagged, never mixed with DNS names', async () => {
  const { buildIndex } = await import('../inventory/resolve.ts')
  const { applyView, inventoryOf, toCsv, toDns } = await import('./flowDnsPanel.ts')
  const A = (name: string, ips: [string, 'public' | 'private', 'host' | 'shared'][]) => ({ name, hostname: `${name}.example.test`, environment: 'production' as const, role: 'web', criticality: 'high' as const, owner: '', ips: ips.map(([ip, scope, kind]) => ({ ip, scope, kind })), services: [], k8s: null, notes: '' })
  const ix = buildIndex([A('web-a', [['10.1.1.5', 'private', 'host']]), A('lb-x', [['10.1.1.9', 'private', 'shared']]), A('web-b', [['10.1.1.9', 'private', 'shared']])])
  const m = inventoryOf(ix, '10.1.1.5')
  assert.deepEqual([m.status, m.name], ['matched', 'web-a'])
  const near = inventoryOf(ix, '10.1.1.6')
  assert.deepEqual([near.status, near.name], ['none', null], 'a neighbouring address is never guessed')
  assert.equal(inventoryOf(ix, '10.1.1.9').status, 'ambiguous')
  assert.equal(inventoryOf(ix, '10.1.1.9').name, null, 'no name is chosen for an ambiguous address')
  assert.equal(inventoryOf(buildIndex([]), '10.1.1.5').status, 'none')
  const { joinRows, repeatedDenied } = await import('./flowDnsPanel.ts')
  const row = (ip: string) => joinRows([{ dst_ip: ip, cls: 'Private', events: 1, sources: ip === '10.1.1.9' ? 3 : 1, denied: ip === '10.1.1.9' ? 150 : 0, first_seen: 1, last_seen: 2 }],
    { dns: () => toDns(true, { ip, status: 'found', names: ['dns-name.example.org'], forward: 'yes', source: 's', at: 5 }), ix, alerts: new Map([['10.1.1.5', 2]]) })[0]
  const rows = ['10.1.1.5', '10.1.1.6', '10.1.1.9'].map(row)
  assert.deepEqual(applyView(rows, { q: 'WEB-A' }).map((r) => r.dst_ip), ['10.1.1.5'], 'search by inventory name')
  assert.deepEqual(applyView(rows, { q: 'dns-name' }).length, 3, 'search by DNS name still works')
  assert.deepEqual(applyView(rows, { mapping: 'ambiguous' }).map((r) => r.dst_ip), ['10.1.1.9'])
  assert.deepEqual(applyView(rows, { mapping: 'none' }).map((r) => r.dst_ip), ['10.1.1.6'])
  assert.deepEqual(applyView(rows, { flag: 'alerts' }).map((r) => r.dst_ip), ['10.1.1.5'], 'open alerts filter')
  assert.deepEqual(applyView(rows, { flag: 'denied' }).map((r) => r.dst_ip), ['10.1.1.9'], 'repeated denied filter')
  assert.equal(repeatedDenied({ denied: 99, sources: 5 }) || repeatedDenied({ denied: 500, sources: 1 }), false, 'both thresholds are required')
  const csv = toCsv(rows)
  assert.match(csv, /"10.1.1.5","web-a","Matched"/)
  assert.match(csv, /"10.1.1.6","No server inventory match","No server inventory match"/)
  assert.match(csv, /"Ambiguous: /)
})

test('inventory names are withheld from users without assets.view (and say so)', async (t) => {
  const srv = http.createServer((req, res) => { req.resume(); req.on('end', () => { const data = [{ dst_ip: '10.9.9.9', src_ip: '10.0.0.7', events: 5, sources: 1, denied: 0, first_seen: 1, last_seen: 2 }]; res.end(JSON.stringify({ meta: [], data, rows: 1, statistics: { rows_read: 1 } })) }) })
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r)); t.after(() => srv.close())
  process.env.CH_URL = `http://127.0.0.1:${(srv.address() as { port: number }).port}`; process.env.NDR_REPORT_DNS = 'off'
  const { dstDns } = await import('./flowDnsPanel.ts')
  const d = (await dstDns({ scope: { from: 1_700_000_000, to: 1_700_003_600, filters: {} } }, { user: 'u', permissions: new Set<string>() } as never)).data as any
  assert.equal(d.inventory.restricted, true)
  const d2 = (await dstDns({ scope: { from: 1_700_000_000, to: 1_700_003_600, filters: {} } }, { user: 'u', permissions: new Set(['assets.view']) } as never)).data as any
  assert.equal(d2.inventory.restricted, false)
})
