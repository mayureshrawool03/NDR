import test from 'node:test'
import assert from 'node:assert/strict'
import { parseFeed, lookupIp, type FeedState } from './ranges.ts'
import { buildIndex } from '../inventory/resolve.ts'
import { EXPORT_MAX_FLOWS, MAX_FLOWS, parsePorts, CSV_HEAD, INGRESS_UNKNOWN, MAX_AWS_SET, applyView, awsSetOf, classify, countsSql, directionOf, flowSql, ingressOf, matchesDirection, matchesIngress, modeCounts, parseSearch, publicIpsSql, toCsv, type FlowAgg } from './traffic.ts'

// SYNTHETIC data: a tiny feed, made-up servers. 8.8.4.4 stands for a non-AWS public address (documentation ranges are reserved, so they are not used as public sources).
const feed = parseFeed({
  syncToken: '1700000000', createDate: '2026-11-30-10-00-00',
  prefixes: [{ ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'AMAZON', network_border_group: 'us-east-1' }, { ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'EC2', network_border_group: 'us-east-1' },
    { ip_prefix: '52.95.0.0/16', region: 'eu-west-1', service: 'S3' }],
  ipv6_prefixes: [{ ipv6_prefix: '2600:1f00::/24', region: 'us-west-2', service: 'AMAZON' }],
}, { minPrefixes: 3 })
const AT = 1_800_000_000
const ok: FeedState = { feed, stale: false }, none: FeedState = { feed: null, stale: false }
const IX = buildIndex([{ name: 'web-prod-01', hostname: 'web-prod-01.example.test', environment: 'production', role: 'web', criticality: 'critical', owner: 'platform', ips: [{ ip: '10.0.0.5', scope: 'private', kind: 'host' }, { ip: '203.0.113.10', scope: 'public', kind: 'host' }], services: [], k8s: null, notes: '' } as any])
const flow = (src: string, dst: string, over: Partial<FlowAgg> = {}): FlowAgg => ({ src_ip: src, dst_ip: dst, asset: dst, dst_port: 443, protocol: 'tcp', direction: 'inbound', events: 10, allowed: 9, denied: 1, first_seen: AT - 100, last_seen: AT - 10, last_src_port: 50000, applications: ['ssl'], ...over })
const FLOWS = [
  flow('8.8.4.4', '3.0.5.9', { direction: 'outbound', events: 50 }),                      // to AWS
  flow('3.0.5.9', '8.8.8.8', { direction: 'inbound', events: 40 }),                       // from AWS
  flow('3.0.5.9', '52.95.1.1', { direction: 'outbound', events: 30 }),                    // both
  flow('8.8.4.4', '9.9.9.9', { direction: 'unknown', events: 20 }),                       // neither (public)
  flow('10.1.1.1', '10.0.0.5', { direction: 'east_west', events: 100 }),                  // neither (private)
  flow('3.0.5.9', '10.0.0.5', { asset: '10.0.0.5', direction: 'inbound', events: 5 }),    // AWS -> configured server
  flow('8.8.4.4', '203.0.113.10', { asset: '10.0.0.5', direction: 'inbound', events: 6 }), // non-AWS -> configured server (DNAT)
  flow('10.9.9.9', '203.0.113.10', { asset: '10.0.0.5', direction: 'inbound', events: 7 }), // private source -> configured server
  flow('8.8.4.4', '198.18.0.50', { asset: '172.30.0.1', direction: 'inbound', events: 8 }), // inbound, destination not configured
]
const rows = (st: FeedState = ok, ix = IX) => classify(FLOWS, st, AT, ix)
const ids = (r: ReturnType<typeof rows>) => r.map((x) => `${x.src_ip}>${x.dst_ip}`)

test('search: an address, a CIDR or part of an address goes to the database; anything else is matched on the results', () => {
  assert.deepEqual(parseSearch(''), { kind: 'none' })
  assert.deepEqual(parseSearch(' 3.0.5.9 '), { kind: 'ip', ip: '3.0.5.9' })
  assert.deepEqual(parseSearch('2600:1f00::1'), { kind: 'ip', ip: '2600:1f00::1' })
  assert.deepEqual(parseSearch('3.0.0.0/15'), { kind: 'cidr', cidr: '3.0.0.0/15' })
  assert.deepEqual(parseSearch('2600:1f00::/24'), { kind: 'cidr', cidr: '2600:1f00::/24' })
  assert.deepEqual(parseSearch('10.40.2'), { kind: 'prefix', text: '10.40.2' })
  for (const t of ['ec2', 'us-east-1', 'web-prod-01', 'example.test', 'dead']) assert.deepEqual(parseSearch(t), { kind: 'text', text: t }, t)
  assert.throws(() => parseSearch('3.0.1.0/15'), /not valid/)
  assert.throws(() => parseSearch('3.0.0.0/40'), /not valid/)
})

test('the AWS set holds only AWS addresses, as stored in the logs, busiest first, and is bounded', () => {
  const s = awsSetOf([{ ip: '8.8.8.8', n: 99 }, { ip: '3.0.5.9', n: 50 }, { ip: '::ffff:3.0.5.10', n: 40 }, { ip: '2600:1f00::5', n: 30 }, { ip: '52.95.1.1', n: 20 }], ok, AT)
  assert.deepEqual(s.set, ['3.0.5.9', '::ffff:3.0.5.10', '2600:1f00::5', '52.95.1.1'], 'the mapped form is kept exactly as logged so the database can match it')
  assert.equal(awsSetOf([{ ip: '3.0.5.9', n: 1 }], none, AT).set.length, 0)
  const many = awsSetOf(Array.from({ length: MAX_AWS_SET + 10 }, (_, i) => ({ ip: `3.0.${(i >> 8) & 255}.${i & 255}`, n: 1 })), ok, AT)
  assert.deepEqual([many.set.length, many.total, many.truncated], [MAX_AWS_SET, MAX_AWS_SET + 10, true])
})

test('direction filters follow the endpoints; "To" and "From" include flows where both are AWS', () => {
  const r = rows(), by = (m: any) => ids(r.filter((x) => matchesDirection(m, x.src, x.dst)))
  assert.deepEqual(by('to_aws'), ['8.8.4.4>3.0.5.9', '3.0.5.9>52.95.1.1'])
  assert.deepEqual(by('from_aws'), ['3.0.5.9>8.8.8.8', '3.0.5.9>52.95.1.1', '3.0.5.9>10.0.0.5'])
  assert.deepEqual(by('both'), ['3.0.5.9>52.95.1.1'])
  assert.deepEqual(by('neither'), ['8.8.4.4>9.9.9.9', '10.1.1.1>10.0.0.5', '8.8.4.4>203.0.113.10', '10.9.9.9>203.0.113.10', '8.8.4.4>198.18.0.50'])
  assert.equal(by('all').length, FLOWS.length)
})

test('without AWS range data nothing is called "neither": it is unknown, not a negative', () => {
  const r = rows(none)
  for (const m of ['to_aws', 'from_aws', 'both']) assert.equal(r.filter((x) => matchesDirection(m as any, x.src, x.dst)).length, 0, m)
  assert.deepEqual(ids(r.filter((x) => matchesDirection('neither', x.src, x.dst))), ['10.1.1.1>10.0.0.5', '10.9.9.9>203.0.113.10'], 'only flows whose endpoints are both private/reserved are decidable without a feed')
  assert.equal(directionOf(lookupIp('8.8.8.8', none, AT), lookupIp('9.9.9.9', none, AT)).known, false)
  assert.equal(directionOf(lookupIp('10.0.0.1', none, AT), lookupIp('10.0.0.2', none, AT)).known, true, 'private addresses need no feed')
  assert.equal(r.find((x) => x.src_ip === '3.0.5.9')!.src.status, 'feed_unavailable')
})

test('private, reserved and invalid endpoints are labelled separately and never counted as AWS or "not found"', () => {
  const r = classify([flow('10.1.1.1', '127.0.0.1'), flow('bogus', '2001:db8::1')], ok, AT, IX)
  assert.deepEqual([r[0].src.label, r[0].dst.label].map((x) => x.split(' (')[0]), ['Private address', 'Reserved or special-use address'])
  assert.deepEqual([r[1].src.status, r[1].dst.status], ['invalid', 'reserved'])
})

test('ingress is confirmed only for inbound flows to a configured server; everything else reads "Ingress path unknown"', () => {
  const r = rows(), g = (src: string, dst: string) => r.find((x) => x.src_ip === src && x.dst_ip === dst)!.ingress
  assert.deepEqual([g('3.0.5.9', '10.0.0.5').state, g('3.0.5.9', '10.0.0.5').source_class], ['confirmed', 'aws'])
  assert.deepEqual([g('8.8.4.4', '203.0.113.10').state, g('8.8.4.4', '203.0.113.10').source_class], ['confirmed', 'non_aws'], 'the DNAT target identifies the server')
  assert.equal(g('10.9.9.9', '203.0.113.10').source_class, 'unknown')
  for (const [s, d] of [['8.8.4.4', '198.18.0.50'], ['8.8.4.4', '3.0.5.9'], ['8.8.4.4', '9.9.9.9'], ['10.1.1.1', '10.0.0.5']]) { const i = g(s, d); assert.deepEqual([i.state, i.label, i.source_class], ['unknown', INGRESS_UNKNOWN, null], `${s}>${d}`) }
  assert.match(g('8.8.4.4', '198.18.0.50').reason, /not a configured server/); assert.match(g('8.8.4.4', '9.9.9.9').reason, /do not establish the direction/); assert.match(g('3.0.5.9', '52.95.1.1').reason, /outbound/)
  const noInv = classify(FLOWS, ok, AT, null).find((x) => x.src_ip === '3.0.5.9' && x.dst_ip === '10.0.0.5')!.ingress
  assert.deepEqual([noInv.state, noInv.label], ['unknown', INGRESS_UNKNOWN]); assert.match(noInv.reason, /No server inventory/)
  assert.equal(classify(FLOWS, ok, AT, buildIndex([])).find((x) => x.dst_ip === '10.0.0.5' && x.direction === 'inbound')!.ingress.state, 'unknown', 'an empty inventory confirms nothing')
})

test('ingress source filter: AWS, Non-AWS, Either (AWS or non-AWS) and Unknown apply only to confirmed inbound flows', () => {
  const r = rows(), by = (m: any) => ids(r.filter((x) => matchesIngress(m, x.ingress)))
  assert.deepEqual(by('aws'), ['3.0.5.9>10.0.0.5']); assert.deepEqual(by('non_aws'), ['8.8.4.4>203.0.113.10'])
  assert.deepEqual(by('either'), ['3.0.5.9>10.0.0.5', '8.8.4.4>203.0.113.10']); assert.deepEqual(by('unknown'), ['10.9.9.9>203.0.113.10'])
  assert.equal(by('').length, FLOWS.length)
  assert.deepEqual(by('aws').concat(by('non_aws'), by('unknown')).length, 3, 'the three classes are exclusive')
  const stale = rows(none).filter((x) => matchesIngress('unknown', x.ingress))
  assert.ok(stale.some((x) => x.src_ip === '3.0.5.9'), 'with no feed an inbound source is unknown, not non-AWS')
  assert.equal(rows(none).filter((x) => matchesIngress('non_aws', x.ingress)).length, 0)
})

test('view: direction default, ingress, text search over service, region, range, asset, hostname; sort', () => {
  const r = rows()
  assert.deepEqual(ids(applyView(r, {}, parseSearch(''))), ['8.8.4.4>3.0.5.9', '3.0.5.9>52.95.1.1'], 'the default is "To AWS IPs"')
  assert.equal(applyView(r, { direction: 'all' }, parseSearch('')).length, FLOWS.length)
  assert.deepEqual(ids(applyView(r, { direction: 'all' }, parseSearch('s3'))), ['3.0.5.9>52.95.1.1'])
  assert.deepEqual(ids(applyView(r, { direction: 'all' }, parseSearch('EU-WEST-1'))), ['3.0.5.9>52.95.1.1'])
  assert.equal(applyView(r, { direction: 'all' }, parseSearch('web-prod-01.example')).length, 4, 'the server inventory hostname is searchable: 4 flows reach web-prod-01')
  assert.deepEqual(ids(applyView(r, { direction: 'all', ingress: 'aws' }, parseSearch(''))), ['3.0.5.9>10.0.0.5'])
  assert.deepEqual(applyView(r, { direction: 'all', sort: { field: 'events', dir: 'desc' } }, parseSearch('')).map((x) => x.events).slice(0, 3), [100, 50, 40])
  assert.deepEqual(applyView(r, { direction: 'bogus', ingress: 'bogus' }, parseSearch('')).length, 2, 'unknown filter values fall back to the defaults')
})

test('counts per direction filter come from the endpoint classes, and are blank-safe without a feed', () => {
  const c = modeCounts([{ s: 0, d: 1, events: 5, flows: 2 }, { s: 1, d: 0, events: 7, flows: 3 }, { s: 1, d: 1, events: 2, flows: 1 }, { s: 0, d: 0, events: 100, flows: 40 }], true)
  assert.deepEqual([c.all, c.to_aws, c.from_aws, c.both, c.neither].map((x) => `${x.flows}/${x.events}`), ['46/114', '3/7', '4/9', '1/2', '40/100'])
  const n = modeCounts([{ s: 0, d: 0, events: 100, flows: 40 }], false)
  assert.deepEqual([n.all.flows, n.neither.flows, n.to_aws.flows], [40, 0, 0])
})

test('SQL: the AWS set, ingress and search become bound/validated conditions; an empty set is a constant, never "IN ()"', () => {
  const b = { scope: { from: 1800000000, to: 1800003600 } }
  const q = (o: any = {}) => flowSql(b, { direction: 'to_aws', ingress: '', search: parseSearch(''), aws: ['3.0.5.9'], protectedIps: null, feedOk: true, ...o })
  assert.match(q().sql, /dst_ip IN \('3\.0\.5\.9'\)/)
  assert.match(q({ direction: 'neither' }).sql, /NOT \(src_ip IN \('3\.0\.5\.9'\)\) AND NOT \(dst_ip IN/)
  assert.doesNotMatch(q({ aws: [] }).sql, /IN \(\)/); assert.match(q({ aws: [] }).sql, /AND 0/)
  const ing = q({ ingress: 'non_aws', protectedIps: ['10.0.0.5'] }).sql
  assert.match(ing, /= 'inbound'/); assert.match(ing, /IN \('10\.0\.0\.5'\)/); assert.match(ing, /NOT \(src_ip IN/)
  const s = q({ search: parseSearch('3.0.0.0/15') }); assert.match(s.sql, /isIPAddressInRange\(src_ip, \{s\d+:String\}\)/); assert.ok(Object.values(s.params).includes('3.0.0.0/15'))
  assert.ok(!q({ search: parseSearch('x') }).sql.includes("'x'"))
  assert.doesNotMatch(q({ feedOk: false, direction: 'neither' }).sql, /NOT \(src_ip IN/, 'without a feed no direction condition is sent')
  assert.match(countsSql(b, []).sql, /\(0\) AS s/); assert.match(publicIpsSql(b).sql, /GROUP BY src_ip/); assert.doesNotMatch(publicIpsSql(b).sql, /sum\(n\) AS n\b/, 'an alias must not shadow the inner column')
})


/** Minimal RFC 4180 parser: the export quotes a cell only when it has to. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = []; let row: string[] = [], cell = '', q = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++ } else q = false } else cell += c }
    else if (c === '"') q = true
    else if (c === ',') { row.push(cell); cell = '' }
    else if (c === '\n') { row.push(cell); rows.push(row); row = []; cell = '' }
    else cell += c
  }
  return rows
}
const col = (rows: string[][], name: string) => rows.slice(1).map((r) => r[rows[0].indexOf(name)])

test('CSV: every column, both endpoints, feed version and lookup time, "Ingress path unknown", formulas neutralised', () => {
  const r = rows(); r[0].inventory = { status: 'matched', name: '=cmd|calc', hostname: null, environment: null, criticality: null, confidence: 'high', candidates: [], reason: null, source: 'Server inventory' }
  const csv = toCsv(r), t = parseCsv(csv)
  assert.equal(t.length - 1, FLOWS.length)
  for (const l of t) assert.equal(l.length, CSV_HEAD.length, 'every row has every column')
  assert.ok(col(t, 'Destination Asset (inventory)').includes("'=cmd|calc"), 'formula neutralised')
  assert.ok(col(t, 'Ingress').includes(INGRESS_UNKNOWN))
  assert.ok(t.slice(1).some((x) => x[t[0].indexOf('Ingress')] === 'Inbound to a configured server' && x[t[0].indexOf('Ingress Source')] === 'AWS IP'))
  assert.ok(col(t, 'Ingress Source').includes('Non-AWS IP'))
  assert.deepEqual([...new Set(col(t, 'Feed createDate'))], ['2026-11-30-10-00-00']); assert.deepEqual([...new Set(col(t, 'Feed syncToken'))], ['1700000000'])
  assert.ok(col(t, 'Lookup Time (UTC)').every((x) => x === '2027-01-15T08:00:00Z'))
  assert.ok(t.slice(1).some((x) => x[t[0].indexOf('Destination Result')] === 'AWS address' && x[t[0].indexOf('Destination AWS Range')] === '3.0.0.0/15' && x[t[0].indexOf('Destination AWS Service')] === 'EC2'))
  assert.ok(col(t, 'Source Result').includes('Private address') && !csv.includes('not checked against AWS ranges'), 'short private label')
  assert.doesNotMatch(csv, /malicious|legitimate|genuine request/i)
})
test('CSV is compact: no per-row boilerplate, cells quoted only when needed', () => {
  const csv = toCsv(rows()), t = parseCsv(csv)
  assert.ok(!CSV_HEAD.includes('Note') && !/AWS ownership/.test(csv), 'the guidance sentence is not repeated on every row')
  assert.ok(!/"[^",\n]*"/.test(csv.split('\n').slice(1).join('\n').replace(/"'[^"]*"/g, '')) , 'plain cells are not quoted')
  assert.ok(csv.length / t.length < 330, `rows average ${Math.round(csv.length / t.length)} bytes`)
  const r = rows(); r[0].applications = ['a,b "c"']; const q = parseCsv(toCsv(r)); assert.equal(col(q, 'Application')[0], 'a,b "c"', 'a comma and quotes survive')
})

// ---- Non-AWS traffic views ----
const NF = [
  flow('8.8.4.4', '203.0.113.10', { asset: '10.0.0.5', direction: 'inbound', events: 6 }),     // inbound, non-AWS public source, configured asset -> inbound
  flow('10.9.9.9', '203.0.113.10', { asset: '10.0.0.5', direction: 'inbound', events: 7 }),    // inbound, private source -> inbound, class private
  flow('bogus', '203.0.113.10', { asset: '10.0.0.5', direction: 'inbound', events: 4 }),       // invalid source -> inbound, class invalid
  flow('3.0.5.9', '10.0.0.5', { asset: '10.0.0.5', direction: 'inbound', events: 5 }),         // AWS source -> not listed
  flow('8.8.4.4', '198.18.0.50', { asset: '172.30.0.1', direction: 'inbound', events: 8 }),    // inbound but destination not configured -> unknown
  flow('10.0.0.5', '8.8.8.8', { asset: '8.8.8.8', direction: 'outbound', events: 20 }),        // outbound from configured asset to non-AWS -> outbound
  flow('10.0.0.5', '3.0.5.9', { asset: '3.0.5.9', direction: 'outbound', events: 21 }),        // to AWS -> not listed
  flow('10.7.7.7', '8.8.8.8', { asset: '8.8.8.8', direction: 'outbound', events: 22 }),        // outbound from a non-configured host -> unknown
  flow('8.8.4.4', '9.9.9.9', { direction: 'unknown', events: 9 }),                             // unknown direction -> unknown
  flow('3.0.5.9', '52.95.1.1', { direction: 'unknown', events: 3 }),                           // both AWS -> not listed
  flow('10.1.1.1', '10.0.0.5', { asset: '10.0.0.5', direction: 'east_west', events: 100 }),    // east-west -> not listed
]
const nrows = (st: FeedState = ok, ix: any = IX) => classify(NF, st, AT, ix)
const nview = (m: string, st: FeedState = ok, ix: any = IX) => applyView(nrows(st, ix), { nonaws: m, sort: { field: 'events', dir: 'asc' } }, parseSearch('')).map((x) => `${x.src_ip}>${x.dst_ip}`)

test('non-AWS inbound: inbound by flow records to a configured asset, source not AWS; private/reserved/invalid sources carry their class', () => {
  assert.deepEqual(nview('inbound'), ['bogus>203.0.113.10', '8.8.4.4>203.0.113.10', '10.9.9.9>203.0.113.10'])
  const r = nrows(), g = (s: string) => r.find((x) => x.src_ip === s && x.direction === 'inbound')!.non_aws
  assert.deepEqual([g('8.8.4.4').ip_class, g('10.9.9.9').ip_class, g('bogus').ip_class], ['public', 'private', 'invalid'])
  assert.deepEqual([g('8.8.4.4').endpoint, g('8.8.4.4').asset, g('8.8.4.4').asset_name], ['source', '10.0.0.5', 'web-prod-01'])
})
test('non-AWS outbound: outbound by flow records from a configured asset, destination not AWS', () => {
  assert.deepEqual(nview('outbound'), ['10.0.0.5>8.8.8.8'])
  const o = nrows().find((x) => x.src_ip === '10.0.0.5' && x.dst_ip === '8.8.8.8')!.non_aws
  assert.deepEqual([o.endpoint, o.ip, o.ip_class, o.asset], ['destination', '8.8.8.8', 'public', '10.0.0.5'])
})
test('Unknown holds flows whose direction or configured asset cannot be confirmed, and never feeds the confirmed views', () => {
  assert.deepEqual(nview('unknown'), ['8.8.4.4>198.18.0.50', '8.8.4.4>9.9.9.9', '10.7.7.7>8.8.8.8'])
  const all = [...nview('inbound'), ...nview('outbound'), ...nview('unknown')]
  assert.equal(new Set(all).size, all.length, 'a flow is in at most one view')
  for (const x of nrows().filter((r) => r.non_aws.view === 'unknown')) assert.equal(x.non_aws.asset, null)
  const r = nrows().find((x) => x.dst_ip === '198.18.0.50')!.non_aws; assert.match(r.reason, /not a configured asset/)
})
test('AWS endpoints and east-west flows are not in any non-AWS view', () => {
  const none = nrows().filter((x) => x.non_aws.view === null).map((x) => `${x.src_ip}>${x.dst_ip}`)
  assert.deepEqual(none.sort(), ['10.0.0.5>3.0.5.9', '10.1.1.1>10.0.0.5', '3.0.5.9>10.0.0.5', '3.0.5.9>52.95.1.1'].sort())
})
test('without AWS data a public address is Unknown, not "non-AWS"; private/reserved/invalid are still decidable', () => {
  assert.deepEqual(nview('inbound', none), ['bogus>203.0.113.10', '10.9.9.9>203.0.113.10'])
  assert.ok(nview('unknown', none).includes('8.8.4.4>203.0.113.10'))
  assert.match(nrows(none).find((x) => x.src_ip === '8.8.4.4' && x.dst_ip === '203.0.113.10')!.non_aws.reason, /unavailable/)
})
test('with no inventory nothing is confirmed: every candidate is Unknown', () => {
  assert.deepEqual(nview('inbound', ok, null), []); assert.deepEqual(nview('outbound', ok, buildIndex([])), [])
  assert.ok(nview('unknown', ok, null).includes('8.8.4.4>203.0.113.10'))
})
test('non-AWS SQL: direction, asset boundary and AWS exclusion are conditions; Unknown covers the unconfirmable shapes', () => {
  const b = { scope: { from: 1800000000, to: 1800003600 } }
  const q = (nonAws: any, o: any = {}) => flowSql(b, { direction: 'all', ingress: '', search: parseSearch(''), aws: ['3.0.5.9'], protectedIps: ['10.0.0.5'], feedOk: true, nonAws, ...o }).sql
  const i = q('inbound'); assert.match(i, /= 'inbound' AND \(.*IN \('10\.0\.0\.5'\).*\) AND NOT \(src_ip IN \('3\.0\.5\.9'\)\)/s)
  const o = q('outbound'); assert.match(o, /= 'outbound' AND src_ip IN \('10\.0\.0\.5'\) AND NOT \(dst_ip IN/)
  const u = q('unknown'); assert.match(u, /= 'unknown'/); assert.match(u, /= 'inbound' AND NOT \(/); assert.match(u, /= 'outbound' AND NOT src_ip IN/)
  assert.doesNotMatch(q('unknown', { protectedIps: null }), /NOT \(\(/, 'no asset prefilter without an inventory list')
  assert.doesNotMatch(q('inbound', { feedOk: false }), /NOT \(src_ip IN/)
})
test('non-AWS CSV carries view, endpoint, IP, class, asset; the reason only where it explains an Unknown', () => {
  const t = parseCsv(toCsv(nrows())), by = (name: string) => col(t, name), i = (n: string) => t[0].indexOf(n)
  for (const l of t) assert.equal(l.length, CSV_HEAD.length)
  const row = (view: string, ip: string) => t.slice(1).find((x) => x[i('Non-AWS View')] === view && x[i('Non-AWS IP')] === ip)!
  const inb = row('Inbound', '8.8.4.4'); assert.deepEqual([inb[i('Non-AWS Endpoint')], inb[i('Non-AWS IP Class')], inb[i('Configured Asset')], inb[i('Non-AWS Reason')]], ['source', 'public', '10.0.0.5', ''])
  const out = row('Outbound', '8.8.8.8'); assert.deepEqual([out[i('Non-AWS Endpoint')], out[i('Non-AWS IP Class')], out[i('Configured Asset')]], ['destination', 'public', '10.0.0.5'])
  const unk = row('Unknown', '8.8.4.4'); assert.deepEqual([unk[i('Configured Asset')] === '', unk[i('Non-AWS Reason')].length > 10], [true, true], 'Unknown rows say why')
  assert.ok(by('Non-AWS IP Class').includes('private') && by('Non-AWS IP Class').includes('invalid'))
  assert.doesNotMatch(toCsv(nrows()), /malicious|\bsafe\b|trusted/i)
})

test('port filter: one or several valid ports are bound parameters; bad input is rejected, never ignored', () => {
  assert.deepEqual(parsePorts(''), []); assert.deepEqual(parsePorts(undefined), []); assert.deepEqual(parsePorts(' 443 '), [443])
  assert.deepEqual(parsePorts('443, 8443;443 22'), [443, 8443, 22])
  for (const bad of ['0', '65536', 'abc', '443;drop', '4 43x', '-1', '1.5', '1,2,3,4,5,6,7,8,9,10,11']) assert.throws(() => parsePorts(bad), /port|at most/i, bad)
  const b = { scope: { from: 1800000000, to: 1800003600 } }
  const f = flowSql(b, { direction: 'all', ingress: '', search: parseSearch(''), aws: [], protectedIps: null, feedOk: true, ports: [443, 8443] })
  assert.match(f.sql, /dst_port IN \(\{s\d+:UInt16\}, \{s\d+:UInt16\}\)/); assert.ok(Object.values(f.params).includes(443) && Object.values(f.params).includes(8443))
  assert.doesNotMatch(flowSql(b, { direction: 'all', ingress: '', search: parseSearch(''), aws: [], protectedIps: null, feedOk: true }).sql, /dst_port IN/)
  assert.match(countsSql(b, [], [22]).sql, /dst_port IN/, 'the direction counts honour the port filter too')
})

test('exports use a far larger flow limit than the on-screen table (they stream)', () => {
  const b = { scope: { from: 1800000000, to: 1800003600 } }, base = { direction: 'all' as const, ingress: '' as const, search: parseSearch(''), aws: [], protectedIps: null, feedOk: true }
  assert.ok(EXPORT_MAX_FLOWS >= 100 * MAX_FLOWS)
  assert.match(flowSql(b, base).sql, new RegExp(`LIMIT ${MAX_FLOWS + 1}\\b`))
  assert.match(flowSql(b, { ...base, limit: EXPORT_MAX_FLOWS }).sql, new RegExp(`LIMIT ${EXPORT_MAX_FLOWS + 1}\\b`))
})
