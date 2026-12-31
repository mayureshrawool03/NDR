import test from 'node:test'
import assert from 'node:assert/strict'
import { inflateSync } from 'node:zlib'
import { analyze, ipClass, median, reportDestinations, type Pair } from './flowReport.ts'
import { renderReport, textWidth, wrap, type ReportMeta } from './flowReportPdf.ts'
import { dnsConfig, enrich, lookupOne, type DnsClient, type DnsReport } from './flowDns.ts'
import { parsePairLine } from './flows.ts'

const T = 1_700_000_000
const pair = (src: string, dst: string, events: number, first = T, last = T + 60): Pair => ({ src, dst, events, first, last })
const meta: ReportMeta = { scopeLines: ['Filters: none'], from: T, to: T + 86_400, generated: T + 86_500, table: 'ndr.traffic', filtered: false }
const pages = (pdf: Buffer) => [...pdf.toString('latin1').matchAll(/\/Length (\d+) \/Filter \/FlateDecode >>\nstream\n/g)].map((m) => {
  const start = m.index! + m[0].length
  return inflateSync(pdf.subarray(start, start + Number(m[1]))).toString('latin1')
})

/** One of everything the rules look for, over a background of ordinary public clients. */
const sample = (): Pair[] => [
  pair('10.0.0.1', '203.0.114.10', 5000, T - 0, T + 900),
  pair('10.0.0.1', '8.8.8.8', 3000),
  pair('10.0.0.2', '169.254.169.254', 2),
  ...Array.from({ length: 150 }, (_, i) => pair('10.0.0.3', `93.184.${i}.1`, 1)),
  ...Array.from({ length: 60 }, (_, i) => pair('45.0.0.9', `94.100.${i}.1`, 1)),
  ...Array.from({ length: 200 }, (_, i) => pair(`81.2.${i}.7`, '94.200.0.1', 2)),
]

test('address classes', () => {
  for (const ip of ['10.1.2.3', '172.31.0.1', '192.168.1.1', 'fd00::1']) assert.equal(ipClass(ip), 'Private', ip)
  for (const ip of ['169.254.169.254', '100.100.100.200', '127.0.0.1', '224.0.0.1', 'fe80::1', 'not-an-ip']) assert.equal(ipClass(ip), 'Special', ip)
  for (const ip of ['8.8.8.8', '172.32.0.1', '2606:4700::1111']) assert.equal(ipClass(ip), 'Public', ip)
})

test('totals, rankings and distributions reconcile', () => {
  const p = sample(), a = analyze(p), E = p.reduce((s, r) => s + r.events, 0)
  assert.deepEqual(a.totals, { sources: 204, destinations: new Set(p.map((r) => r.dst)).size, pairs: p.length, events: E })
  assert.equal(a.sources[0].ip, '10.0.0.1')
  assert.equal(a.sources[0].events, 8000)
  assert.equal(a.sourcesByPeers[0].ip, '10.0.0.3')
  assert.equal(a.destinationsByPeers[0].peers, 200)
  for (const b of [a.pairBuckets, a.sourceEventBuckets, a.sourceDestBuckets]) assert.equal(b.reduce((s, x) => s + x.events, 0), E)
  assert.equal(a.pairBuckets.reduce((s, x) => s + x.count, 0), p.length)
  assert.equal(a.sourceDestBuckets.reduce((s, x) => s + x.count, 0), 204)
  assert.equal(a.matrix.reduce((s, x) => s + x.events, 0), E)
  assert.ok(Math.abs(a.cumulative.pairs.at(-1)! - 1) < 1e-9)
  assert.equal(median([3, 1, 2, 10]), 2.5)
})

test('every observation rule triggers on matching data and stays silent otherwise', () => {
  assert.deepEqual(analyze(sample()).observations.map((o) => o.title), [
    'High volume to destinations used by few sources', 'Internal sources with broad destination fan-out', 'Public sources reaching many destinations',
    'Cloud metadata addresses contacted', 'Private sources contacting public resolver addresses', 'Heavy repetition between specific pairs',
    'Destinations reached by a large part of all sources',
  ])
  const flat = Array.from({ length: 500 }, (_, i) => pair(`10.1.${i >> 8}.${i & 255}`, `93.10.${i >> 8}.${i & 255}`, 1))
  assert.deepEqual(analyze(flat).observations, [])
})

test('every destination in a printed table is queued for DNS', () => {
  const a = analyze(sample()), ips = new Set(reportDestinations(a, 1))
  for (const d of [...a.destinations.slice(0, 15), ...a.destinationsByPeers.slice(0, 15)]) assert.ok(ips.has(d.ip))
  for (const p of a.topPairs) assert.ok(ips.has(p.dst))
  assert.ok(ips.has('169.254.169.254'))
})

const client = (ptr: Record<string, string[] | string>, a: Record<string, string[]> = {}): DnsClient & { asked: string[] } => {
  const asked: string[] = []
  const fail = (code: string) => Object.assign(new Error(code), { code })
  return {
    source: 'fake', asked,
    reverse: async (ip) => { asked.push(ip); const v = ptr[ip] ?? 'ENOTFOUND'; if (typeof v === 'string') throw fail(v); return v },
    forward: async (name) => { if (!a[name]) throw fail('ENOTFOUND'); return a[name] },
  }
}

test('DNS: no name, failure and forward confirmation are kept apart', async () => {
  const c = client({ '8.8.8.8': ['dns.google.'], '1.2.3.4': ['x.example'], '5.6.7.8': 'ETIMEOUT' }, { 'dns.google': ['8.8.8.8'], 'x.example': ['9.9.9.9'] })
  assert.deepEqual(await lookupOne('8.8.8.8', c, () => 1), { ip: '8.8.8.8', status: 'found', names: ['dns.google'], forward: 'yes', source: 'fake', at: 1 })
  assert.equal((await lookupOne('1.2.3.4', c)).forward, 'no')
  assert.equal((await lookupOne('5.6.7.8', c)).status, 'failed')
  assert.equal((await lookupOne('4.4.4.4', c)).status, 'none')
})

test('DNS: private addresses never go to the public resolver; disabled and out-of-time are stated', async () => {
  const pub = client({}), own = client({})
  await enrich(['8.8.8.8', '10.0.0.1', '169.254.169.254'], { enabled: true, publicServers: ['x'], budgetMs: 1000 }, { pub, own })
  assert.deepEqual(pub.asked, ['8.8.8.8'])
  assert.deepEqual(own.asked.sort(), ['10.0.0.1', '169.254.169.254'])
  assert.equal((await enrich(['8.8.8.8'], dnsConfig({ NDR_REPORT_DNS: 'off' }))).enabled, false)
  const slow: DnsClient = { source: 'slow', reverse: () => new Promise((r) => setTimeout(() => r(['late.example']), 200)), forward: async () => [] }
  const r = await enrich(['8.8.8.8'], { enabled: true, publicServers: [], budgetMs: 20 }, { pub: slow, own: slow })
  assert.equal(r.results.get('8.8.8.8')!.status, 'not_completed')
  assert.deepEqual(dnsConfig({}).publicServers, [])
})

test('malformed or truncated result lines fail the report', () => {
  assert.deepEqual(parsePairLine('10.0.0.1\t8.8.8.8\t3\t100\t200'), pair('10.0.0.1', '8.8.8.8', 3, 100, 200))
  for (const bad of ['10.0.0.1\t8.8.8.8\t3\t100', 'Code: 241. DB::Exception: Memory limit exceeded', '10.0.0.1\t8.8.8.8\tx\t100\t200', '\t8.8.8.8\t1\t1\t1']) assert.throws(() => parsePairLine(bad), /incomplete or malformed/)
})

test('wrapping keeps every line inside its width and loses no characters', () => {
  const long = 'ec2-13-126-97-201.ap-south-1.compute.amazonaws.com'
  const lines = wrap(long, 'R', 8, 90)
  assert.equal(lines.join(''), long)
  for (const l of lines) assert.ok(textWidth(l, 'R', 8) <= 90)
})

test('report PDF: valid structure, A4 portrait, contents and page numbers, DNS wording', () => {
  const a = analyze(sample())
  const dns: DnsReport = { enabled: true, results: new Map(reportDestinations(a).map((ip) => [ip, { ip, status: 'none' as const, names: [], forward: '' as const, source: 'fake', at: T }])) }
  const pdf = renderReport(a, dns, meta), txt = pdf.toString('latin1'), p = pages(pdf)
  assert.ok(txt.startsWith('%PDF-1.4') && txt.trimEnd().endsWith('%%EOF'))
  assert.equal(Number(/\/Type \/Pages \/Count (\d+)/.exec(txt)![1]), p.length)
  const xs = Number(/startxref\n(\d+)/.exec(txt)![1])
  txt.slice(xs).split('\n').slice(3).filter((r) => / n $/.test(r)).forEach((r, i) => assert.ok(txt.slice(Number(r.slice(0, 10))).startsWith(`${i + 1} 0 obj`), `xref ${i + 1}`))
  assert.match(txt, /\/MediaBox \[0 0 595.28 841.89\]/)
  assert.match(p[0], /NDR Source-to-Destination/)
  assert.match(p[1], /\(Contents\)/)
  assert.match(p.at(-1)!, new RegExp(`\\(Page ${p.length} of ${p.length}\\)`))
  assert.match(p.join(''), /No DNS name found/)
  const off = pages(renderReport(a, { enabled: false, results: new Map() }, meta)).join('')
  assert.match(off, /DNS lookup unavailable/)
  assert.doesNotMatch(off, /No DNS name found/)
})

test('report renders for a minimal selection with nothing to flag', () => {
  const pdf = renderReport(analyze([pair('10.0.0.1', '93.1.1.1', 1)]), { enabled: false, results: new Map() }, meta)
  assert.ok(pages(pdf).length >= 5)
})

test('report PDF: server inventory names are exact-match only and separate from DNS names', () => {
  const a = analyze(sample())
  const ips = reportDestinations(a)
  const inv = (ip: string) => ip === ips[0]
    ? { status: 'matched' as const, name: 'sn-web-5', hostname: null, environment: null, criticality: null, confidence: 'high' as const, candidates: [], reason: null, source: 'Server inventory' as const }
    : { status: 'none' as const, name: null, hostname: null, environment: null, criticality: null, confidence: null, candidates: [], reason: null, source: 'Server inventory' as const }
  const dns: DnsReport = { enabled: true, results: new Map(ips.map((ip) => [ip, { ip, status: 'none' as const, names: [], forward: '' as const, source: 'fake', at: T }])) }
  const txt = pages(renderReport(a, dns, meta, inv)).join('')
  assert.match(txt, /sn-web-5/)
  assert.match(txt, /No server inventory match/)
  assert.match(txt, /Server inventory mapping/)
  assert.match(txt, /No DNS name found/, 'DNS result still shown on its own')
  const withAlerts = pages(renderReport(a, dns, meta, inv, new Map([[ips[0], 3]]))).join('')
  assert.match(withAlerts, /Open alerts/); assert.match(withAlerts, /not confirmation of compromise/)
  assert.match(txt, /Open-alert counts are not included/)
  assert.match(pages(renderReport(a, dns, meta)).join(''), /Server inventory names are not included/)
})
