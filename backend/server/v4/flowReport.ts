// Source -> Destination analysis report: the numbers. Pure functions over the grouped (source, destination) pairs, no I/O,
// so every figure in the PDF comes from one pass over one query result and can be tested without ClickHouse.
// Observations are produced by fixed rules (RULES below). They are prompts for review, never verdicts.
import { BlockList, isIP } from 'node:net'

export interface Pair { src: string; dst: string; events: number; first: number; last: number } // times: epoch seconds, UTC
export type IpClass = 'Private' | 'Public' | 'Special'
export interface Agg { ip: string; cls: IpClass; events: number; peers: number; first: number; last: number } // peers: destinations of a source, sources of a destination

const list = (nets: string[]) => {
  const b = new BlockList()
  for (const n of nets) { const [a, bits] = n.split('/'); b.addSubnet(a, Number(bits), a.includes(':') ? 'ipv6' : 'ipv4') }
  return b
}
/** Private and special-use blocks, exported so SQL prefilters and the JS classifier use one list. */
export const PRIVATE_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']
export const SPECIAL_NETS = ['0.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '192.0.0.0/24', '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24',
  '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4', '::/128', '::1/128', 'fe80::/10', 'ff00::/8', '2001:db8::/32']
const PRIVATE = list(PRIVATE_NETS)
const SPECIAL = list(SPECIAL_NETS)
export function ipClass(ip: string): IpClass {
  const v = isIP(ip)
  if (!v) return 'Special'
  const t = v === 6 ? 'ipv6' : 'ipv4'
  return PRIVATE.check(ip, t) ? 'Private' : SPECIAL.check(ip, t) ? 'Special' : 'Public'
}

/** Thresholds of the observation rules. Printed in the report's methodology so a reader knows why something is, or is not, listed. */
export const RULES = {
  narrowMaxSources: 10, narrowTopDestinations: 20, narrowMinShare: 0.01, narrowMinCombinedShare: 0.05,
  fanPrivateMin: 100, fanPrivateTimesMedian: 20,
  fanPublicMin: 50,
  resolverMinShare: 0.01,
  heavyPairShare: 0.01,
  wideDstSourceShare: 0.25, wideDstMinSources: 100,
}
/** Well-known public DNS resolver addresses. Being on this list says nothing about the protocol that was used. */
export const PUBLIC_RESOLVERS = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220', '4.2.2.1', '4.2.2.2']
/** Addresses cloud providers use for instance metadata. */
export const METADATA_IPS = ['169.254.169.254', '100.100.100.200', 'fd00:ec2::254']

const cmpIp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
export const byEvents = (a: Agg, b: Agg) => b.events - a.events || cmpIp(a.ip, b.ip)
export const byPeers = (a: Agg, b: Agg) => b.peers - a.peers || b.events - a.events || cmpIp(a.ip, b.ip)
const byPair = (a: Pair, b: Pair) => b.events - a.events || cmpIp(a.src, b.src) || cmpIp(a.dst, b.dst)
const sum = <T>(a: T[], f: (x: T) => number) => a.reduce((s, x) => s + f(x), 0)
export const median = (v: number[]) => {
  if (!v.length) return 0
  const s = [...v].sort((a, b) => a - b), m = s.length >> 1
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2
}
const spanOf = (rows: { first: number; last: number }[]) => rows.reduce((s, r) => ({ first: Math.min(s.first, r.first), last: Math.max(s.last, r.last) }), { first: Infinity, last: 0 })

export interface Bucket { label: string; count: number; events: number }
function buckets(values: number[], weights: number[], edges: [string, number][]): Bucket[] {
  const out = edges.map(([label]) => ({ label, count: 0, events: 0 }))
  for (let i = 0; i < values.length; i++) {
    const k = edges.findIndex(([, hi]) => values[i] <= hi)
    out[k].count++; out[k].events += weights[i]
  }
  return out
}
const EVENT_EDGES: [string, number][] = [['1', 1], ['2 to 10', 10], ['11 to 100', 100], ['101 to 1,000', 1000], ['1,001 to 10,000', 10_000], ['10,001 to 100,000', 100_000], ['Over 100,000', Infinity]]
const DEST_EDGES: [string, number][] = [['1', 1], ['2', 2], ['3 to 5', 5], ['6 to 19', 19], ['20 to 99', 99], ['100 or more', Infinity]]

// ---------------------------------------------------------------- tables handed to the renderer
/** `{ dns: ip }` cells are filled with the lookup result at render time; `{ ip }` cells are set in the monospaced font. */
export type Cell = string | { ip: string } | { dns: string }
export interface TableSpec { head: string[]; widths: number[]; right?: number[]; rows: Cell[][]; note?: string }
export interface Observation {
  title: string; scale: string; observed: string; span: { first: number; last: number }
  tables: TableSpec[]; why: string; caveats: string; checks: string[]; trace: string[]
}

export const fmtInt = (n: number) => Math.round(n).toLocaleString('en-US')
export const fmtPct = (n: number, of: number) => { const v = of ? (100 * n) / of : 0; return v > 0 && v < 0.05 ? '<0.1%' : `${v.toFixed(1)}%` }
export const fmtUtc = (sec: number) => new Date(sec * 1000).toISOString().replace('T', ' ').slice(0, 19)
export const fmtShort = (sec: number) => fmtUtc(sec).slice(5)
const plural = (n: number, one: string, many = `${one}s`) => `${fmtInt(n)} ${n === 1 ? one : many}`

export interface Analysis {
  totals: { sources: number; destinations: number; pairs: number; events: number }
  span: { first: number; last: number }
  sources: Agg[]; destinations: Agg[]                  // both ordered by events
  sourcesByPeers: Agg[]; destinationsByPeers: Agg[]
  topPairs: Pair[]
  medianDestinations: number; singleDestinationSources: number
  cumulative: { sources: number[]; destinations: number[]; pairs: number[] } // running share (0..1) by rank
  pairBuckets: Bucket[]; sourceEventBuckets: Bucket[]; sourceDestBuckets: Bucket[]
  matrix: { from: IpClass; to: IpClass; sources: number; destinations: number; pairs: number; events: number }[]
  observations: Observation[]
}

const cumulative = (sortedDesc: number[], total: number) => { let s = 0; return sortedDesc.map((v) => (s += v) / total) }

export const TOP_PAIRS = 50

export function analyze(pairs: Pair[]): Analysis {
  if (!pairs.length) throw new Error('analyze() needs at least one pair')
  const cls = new Map<string, IpClass>()
  const classOf = (ip: string) => { let c = cls.get(ip); if (!c) cls.set(ip, (c = ipClass(ip))); return c }
  const S = new Map<string, Agg>(), D = new Map<string, Agg>()
  const bump = (m: Map<string, Agg>, ip: string, r: Pair) => {
    const a = m.get(ip)
    if (!a) return void m.set(ip, { ip, cls: classOf(ip), events: r.events, peers: 1, first: r.first, last: r.last })
    a.events += r.events; a.peers++
    if (r.first < a.first) a.first = r.first
    if (r.last > a.last) a.last = r.last
  }
  const M = new Map<string, { from: IpClass; to: IpClass; s: Set<string>; d: Set<string>; pairs: number; events: number }>()
  let events = 0
  for (const r of pairs) {
    events += r.events
    bump(S, r.src, r); bump(D, r.dst, r)
    const from = classOf(r.src), to = classOf(r.dst), key = `${from}>${to}`
    let m = M.get(key)
    if (!m) M.set(key, (m = { from, to, s: new Set(), d: new Set(), pairs: 0, events: 0 }))
    m.s.add(r.src); m.d.add(r.dst); m.pairs++; m.events += r.events
  }
  const sources = [...S.values()].sort(byEvents), destinations = [...D.values()].sort(byEvents)
  const sortedPairs = [...pairs].sort(byPair)
  const base = {
    totals: { sources: sources.length, destinations: destinations.length, pairs: pairs.length, events },
    span: spanOf(destinations),
    sources, destinations,
    sourcesByPeers: [...sources].sort(byPeers), destinationsByPeers: [...destinations].sort(byPeers),
    topPairs: sortedPairs.slice(0, TOP_PAIRS),
    medianDestinations: median(sources.map((x) => x.peers)),
    singleDestinationSources: sources.filter((x) => x.peers === 1).length,
    cumulative: {
      sources: cumulative(sources.map((x) => x.events), events), destinations: cumulative(destinations.map((x) => x.events), events),
      pairs: cumulative(sortedPairs.map((x) => x.events), events),
    },
    pairBuckets: buckets(sortedPairs.map((x) => x.events), sortedPairs.map((x) => x.events), EVENT_EDGES),
    sourceEventBuckets: buckets(sources.map((x) => x.events), sources.map((x) => x.events), EVENT_EDGES),
    sourceDestBuckets: buckets(sources.map((x) => x.peers), sources.map((x) => x.events), DEST_EDGES),
    matrix: [...M.values()].map((m) => ({ from: m.from, to: m.to, sources: m.s.size, destinations: m.d.size, pairs: m.pairs, events: m.events })).sort((a, b) => b.events - a.events),
  }
  return { ...base, observations: observe(pairs, sortedPairs, base, S) }
}

type Base = Omit<Analysis, 'observations'>
function observe(pairs: Pair[], sortedPairs: Pair[], a: Base, S: Map<string, Agg>): Observation[] {
  const out: Observation[] = []
  const E = a.totals.events
  const pairTable = (rows: Pair[]): TableSpec => ({
    head: ['Source IP', 'Destination IP', 'Inventory / DNS name', 'Events', 'First / last (UTC)'], widths: [31, 31, 64, 22, 28], right: [3],
    rows: rows.map((r) => [{ ip: r.src }, { ip: r.dst }, { dns: r.dst }, fmtInt(r.events), `${fmtShort(r.first)}\n${fmtShort(r.last)}`]),
  })
  const srcTable = (rows: Agg[]): TableSpec => ({
    head: ['Source IP', 'Destinations', 'Events', 'First seen (UTC)', 'Last seen (UTC)'], widths: [52, 28, 28, 34, 34], right: [1, 2],
    rows: rows.map((r) => [{ ip: r.ip }, fmtInt(r.peers), fmtInt(r.events), fmtShort(r.first), fmtShort(r.last)]),
  })
  const traceSrc = (ips: string[]) => [`with the same time range and filters, search the Source -> Destination IPs page or its CSV export for source ${ips.slice(0, 3).join(', ')}.`]

  // 1. a large share of events to destinations that only a few sources use
  const narrow = a.destinations.slice(0, RULES.narrowTopDestinations).filter((d) => d.peers <= RULES.narrowMaxSources && d.events >= RULES.narrowMinShare * E)
  const narrowEv = sum(narrow, (d) => d.events)
  if (narrow.length && narrowEv >= RULES.narrowMinCombinedShare * E) {
    const set = new Set(narrow.map((d) => d.ip))
    const rows = sortedPairs.filter((r) => set.has(r.dst))
    const srcs = new Set(rows.map((r) => r.src))
    out.push({
      title: 'High volume to destinations used by few sources', scale: `${fmtInt(narrowEv)} events; ${plural(narrow.length, 'destination')}`,
      observed: `${plural(narrow.length, 'destination')} that each appear with ${RULES.narrowMaxSources} sources or fewer received ${fmtInt(narrowEv)} events (${fmtPct(narrowEv, E)} of all) from ${plural(srcs.size, 'distinct source')}. The largest pairs are shown.`,
      span: spanOf(rows), tables: [pairTable(rows.slice(0, 10))],
      why: 'Much of the event volume rests on a small number of endpoints. Identifying the application behind them explains a large part of the dataset.',
      caveats: 'Application back ends, telemetry, backup, logging and API clients commonly look like this. Similar counts across several addresses can come from load balancing. Event count is not data volume.',
      checks: ['Identify the owner and role of the main sources.', 'Correlate with DNS query logs, TLS server names or proxy logs to find the requested service.', 'Inspect ports, actions and bytes, and compare with earlier days.'],
      trace: traceSrc([...new Set(rows.map((r) => r.src))]),
    })
  }

  // 2 and 3. fan-out, separately for private and public sources because their normal values differ by orders of magnitude
  const fan = (c: IpClass, min: number, o: Pick<Observation, 'title' | 'why' | 'caveats' | 'checks'>, med: number) => {
    const hit = a.sourcesByPeers.filter((s) => s.cls === c && s.peers >= min)
    if (!hit.length) return
    const set = new Set(hit.map((s) => s.ip))
    const rows = pairs.filter((r) => set.has(r.src))
    out.push({
      ...o, scale: `${plural(hit.length, 'source')}; up to ${fmtInt(hit[0].peers)} destinations`,
      observed: `${plural(hit.length, `${c.toLowerCase()} source`)} reached at least ${fmtInt(min)} unique destinations (median for ${c.toLowerCase()} sources: ${med.toLocaleString('en-US')}). Together they have ${fmtInt(rows.length)} pairs and ${fmtInt(sum(hit, (s) => s.events))} events.${hit.length > 10 ? ' The 10 with the most destinations are shown.' : ''}`,
      span: spanOf(hit), tables: [srcTable(hit.slice(0, 10))], trace: traceSrc(hit.map((s) => s.ip)),
    })
  }
  const privMed = median(a.sources.filter((s) => s.cls === 'Private').map((s) => s.peers))
  fan('Private', Math.max(RULES.fanPrivateMin, Math.ceil(RULES.fanPrivateTimesMedian * privMed)), {
    title: 'Internal sources with broad destination fan-out',
    why: 'Wide fan-out can come from discovery, scanning, crawling or distributed services. Knowing each host\'s role usually settles which.',
    caveats: 'Cloud and content-delivery services rotate across many addresses. Proxies, build hosts, backup hosts and shared servers also show high fan-out. These figures do not show whether connections succeeded.',
    checks: ['Identify each source\'s role and whether the listed hosts run common software or jobs.', 'Group destinations by queried hostname or server name instead of IP.', 'Check ports, actions and event timing.'],
  }, privMed)
  fan('Public', RULES.fanPublicMin, {
    title: 'Public sources reaching many destinations',
    why: 'Reaching far more addresses than a typical public source can be consistent with scanning or enumeration, which firewall and application logs can test.',
    caveats: 'Search crawlers, uptime monitoring, authorised assessment services and shared gateways produce the same shape. Without ports, actions or responses, scanning cannot be established. No reputation lookup was performed.',
    checks: ['Check firewall, WAF and server logs for ports, blocked versus allowed actions and requested paths.', 'Compare with the authorised testing and monitoring provider list.', 'Run the addresses through your approved threat-intelligence process.'],
  }, median(a.sources.filter((s) => s.cls === 'Public').map((s) => s.peers)))

  // 4. metadata endpoints: listed whatever the volume
  const meta = sortedPairs.filter((r) => METADATA_IPS.includes(r.dst))
  if (meta.length) out.push({
    title: 'Cloud metadata addresses contacted', scale: `${plural(meta.length, 'pair')}; ${plural(sum(meta, (r) => r.events), 'event')}`,
    observed: `Sources contacting ${[...new Set(meta.map((r) => r.dst))].join(', ')}: ${fmtInt(new Set(meta.map((r) => r.src)).size)}, totalling ${plural(sum(meta, (r) => r.events), 'event')}.${meta.length > 20 ? ' The 20 largest pairs are shown.' : ''}`,
    span: spanOf(meta), tables: [pairTable(meta.slice(0, 20))],
    why: 'Cloud platforms use these addresses for instance metadata, which on some platforms can return temporary credentials. Confirm that each source is expected to try them. (This association is general knowledge, not a field in the logs.)',
    caveats: 'Cloud agents, SDKs, container tooling and installers often probe these addresses automatically, including on hosts with no such service. An event does not show that a response or any data was received.',
    checks: ['Identify where each source runs and which software it runs.', 'Review endpoint or process telemetry around the timestamps.', 'Check whether these destinations were routed, blocked or answered.'],
    trace: traceSrc([...new Set(meta.map((r) => r.src))]),
  })

  // 5. private sources using well-known public resolvers
  const res = sortedPairs.filter((r) => PUBLIC_RESOLVERS.includes(r.dst) && S.get(r.src)!.cls === 'Private')
  const resEv = sum(res, (r) => r.events)
  if (res.length && resEv >= RULES.resolverMinShare * E) out.push({
    title: 'Private sources contacting public resolver addresses', scale: `${fmtInt(resEv)} events; ${plural(new Set(res.map((r) => r.src)).size, 'source')}`,
    observed: `${plural(new Set(res.map((r) => r.src)).size, 'private source')} sent ${fmtInt(resEv)} events (${fmtPct(resEv, E)} of all) to well-known public DNS resolver addresses. The largest pairs are shown.`,
    span: spanOf(res), tables: [pairTable(res.slice(0, 10))],
    why: 'Organisations often expect clients to use internal resolvers. Direct use of an external resolver may bypass internal DNS logging or filtering.',
    caveats: 'The report has no ports or protocol, so these events are not proven to be DNS queries. Forwarders, firewalls, mail servers and monitoring checks may use these addresses legitimately.',
    checks: ['Confirm which hosts are approved DNS forwarders.', 'Check ports and protocol, then query names, types, volumes and response codes.'],
    trace: traceSrc([...new Set(res.map((r) => r.src))]),
  })

  // 6. individual pairs that are a noticeable share of everything
  const heavy = sortedPairs.filter((r) => r.events >= RULES.heavyPairShare * E).slice(0, 12)
  if (heavy.length) out.push({
    title: 'Heavy repetition between specific pairs', scale: `${plural(heavy.length, 'pair')} shown`,
    observed: `The pairs below each hold at least ${RULES.heavyPairShare * 100}% of all events. Together: ${fmtInt(sum(heavy, (r) => r.events))} events (${fmtPct(sum(heavy, (r) => r.events), E)}).`,
    span: spanOf(heavy), tables: [pairTable(heavy)],
    why: 'Very large counts between fixed endpoints may be an application dependency, a polling loop, a retry storm, a misconfiguration, or something unexpected.',
    caveats: 'Service dependencies, health checks, replication and logging pipelines are commonly repetitive. First and last seen do not show whether activity was continuous or periodic, so beaconing cannot be assessed.',
    checks: ['Match each pair to a documented dependency.', 'Inspect ports, actions, bytes and response status.', 'Plot event-level timestamps to see rate and regularity.'],
    trace: traceSrc([...new Set(heavy.map((r) => r.src))]),
  })

  // 7. destinations that a large part of all sources appear with
  const wide = a.destinationsByPeers.filter((d) => d.peers >= RULES.wideDstMinSources && d.peers >= RULES.wideDstSourceShare * a.totals.sources).slice(0, 10)
  if (wide.length) out.push({
    title: 'Destinations reached by a large part of all sources', scale: `${plural(wide.length, 'destination')}; up to ${fmtInt(wide[0].peers)} sources`,
    observed: `${plural(wide.length, 'destination')} each appear with at least ${RULES.wideDstSourceShare * 100}% of all sources.`,
    span: spanOf(wide), tables: [{
      head: ['Destination IP', 'Inventory / DNS name', 'Sources', 'Share of sources', 'Events'], widths: [36, 74, 22, 22, 22], right: [2, 3, 4],
      rows: wide.map((d) => [{ ip: d.ip }, { dns: d.ip }, fmtInt(d.peers), fmtPct(d.peers, a.totals.sources), fmtInt(d.events)]),
    }],
    why: 'These endpoints dominate the client population. If they are published services, confirm that access volume, exposure and protection match expectations.',
    caveats: 'The data does not establish that these are services you operate, which side opened a connection, or whether traffic was allowed. NAT means one source IP can represent many users.',
    checks: ['Confirm ownership and function in the asset inventory.', 'Review WAF or load-balancer logs for status codes, rates and blocked requests.'],
    trace: [`with the same time range and filters, filter the CSV export for destination ${wide.slice(0, 3).map((d) => d.ip).join(', ')}.`],
  })
  return out
}

/** Every destination the report can print, most important first: what gets a DNS lookup. */
export function reportDestinations(a: Analysis, topN = 100): string[] {
  const ips: string[] = []
  for (const o of a.observations) for (const t of o.tables) for (const row of t.rows) for (const c of row) if (typeof c === 'object' && 'dns' in c) ips.push(c.dns)
  ips.push(...a.destinations.slice(0, 15).map((d) => d.ip), ...a.destinationsByPeers.slice(0, 15).map((d) => d.ip), ...a.topPairs.map((p) => p.dst))
  ips.push(...a.destinations.slice(0, topN).map((d) => d.ip))
  return [...new Set(ips)]
}
