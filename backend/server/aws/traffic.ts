// "AWS traffic": flows in the selected time range with AWS membership checked on BOTH endpoints against the official AWS public ranges.
//   Direction filter (AWS membership of the endpoints; the sets overlap: "To AWS" includes flows whose source is also AWS):
//     to_aws       destination IP is in an AWS range          from_aws    source IP is in an AWS range
//     both         both are                                   neither     neither is (private, reserved and invalid addresses are labelled separately)
//   Firewall ingress source filter: applies only to inbound flows (classified from the flow's zones/address ranges) whose destination is a configured server
//   (Server Inventory). Anything else reads "Ingress path unknown": a flow is never assumed to have reached a firewall or server without that evidence.
// AWS ownership shows where an address is hosted, not whether a request is genuine or authorised. Nothing here allows, blocks or suppresses traffic.
import { ApiError, query, queryRaw } from '../ch.ts'
import { audit } from '../auth/audit.ts'
import { hit } from '../auth/rateLimit.ts'
import { Trace, num, record } from '../v4/common.ts'
import type { H } from '../v4/explore.ts'
import { build, lines_, scopeOf, type Download } from '../v4/flows.ts'
import { csvCell as quoted } from '../v4/flowDnsPanel.ts'
import { Readable, pipeline } from 'node:stream'
import { createGzip } from 'node:zlib'
import { DEFAULT_POLICY, SERVER_ASSET, directionSql } from '../v4/direction.ts'
import { inventoryOf, type PanelInventory } from '../v4/flowInventory.ts'
import { loadIndex } from '../inventory/store.ts'
import { buildIndex, type Index } from '../inventory/resolve.ts'
import { ALLOWED, DENIED, TABLE, clamp } from '../v4/model.ts'
import { awsFeed } from './feed.ts'
import { COND, GUIDANCE, logLookups, makeGate, remember } from './panel.ts'
import { lookupIp, parseCidr, parseIp, type AwsLookup, type FeedState } from './ranges.ts'

type Body = Record<string, any>
export const MAX_FLOWS = clamp(process.env.NDR_AWS_TRAFFIC_MAX_FLOWS, 1_000, 50_000, 10_000)
/** A CSV export streams (each flow is classified and written as it arrives, nothing is held), so its limit is only a safety bound. Past it the download is aborted, never silently cut short. */
export const EXPORT_MAX_FLOWS = clamp(process.env.NDR_AWS_TRAFFIC_EXPORT_MAX_FLOWS, 1_000, 20_000_000, 5_000_000)
const EXPORT_TIMEOUT_SEC = String(clamp(process.env.NDR_EXPORT_TIMEOUT_SEC, 30, 600, 300))
/** Distinct addresses kept to write the lookup log for an export (the log is per address, not per row). */
const EXPORT_LOG_MAX = 20_000
/** Most AWS addresses (by events) sent to ClickHouse as an IN list; the SQL text stays well under the server's query-size limit. */
export const MAX_AWS_SET = 4_000
const MAX_PUBLIC_IPS = 300_000
const MAX_PROTECTED_INLINE = 4_000

export const DIRECTION_MODES = ['all', 'to_aws', 'from_aws', 'both', 'neither'] as const
export type DirectionMode = (typeof DIRECTION_MODES)[number]
export const INGRESS_MODES = ['aws', 'non_aws', 'either', 'unknown'] as const
export type IngressMode = (typeof INGRESS_MODES)[number]

export interface FlowAgg { src_ip: string; dst_ip: string; asset: string; dst_port: number; protocol: string; direction: string; events: number; allowed: number; denied: number; first_seen: number; last_seen: number; last_src_port: number; applications: string[] }
export type SourceClass = 'aws' | 'non_aws' | 'unknown'
export interface Ingress { state: 'confirmed' | 'unknown'; label: string; reason: string; source_class: SourceClass | null }
export type NonAwsView = 'inbound' | 'outbound' | 'unknown'
export const NONAWS_VIEWS: readonly NonAwsView[] = ['inbound', 'outbound', 'unknown']
export type IpClass = 'public' | 'private' | 'reserved' | 'invalid'
/** `view` null: the flow is not part of the non-AWS views (AWS endpoint, or east-west). `asset` is the configured asset on the NDR side of a confirmed flow. */
export interface NonAws { view: NonAwsView | null; endpoint: 'source' | 'destination' | null; ip: string | null; ip_class: IpClass | null; asset: string | null; asset_name: string | null; reason: string }
export interface TrafficRow extends FlowAgg { src: AwsLookup; dst: AwsLookup; inventory: PanelInventory | null; ingress: Ingress; non_aws: NonAws }

export const INGRESS_UNKNOWN = 'Ingress path unknown'

// ---------- search ----------
export type Search = { kind: 'none' } | { kind: 'ip'; ip: string } | { kind: 'cidr'; cidr: string } | { kind: 'prefix'; text: string } | { kind: 'text'; text: string }
/** An address, a CIDR or part of an address is matched in ClickHouse on either endpoint; anything else (service, region, hostname, asset) is matched on the result. */
export function parseSearch(raw: unknown): Search {
  const q = String(raw ?? '').trim().slice(0, 253)
  if (!q) return { kind: 'none' }
  if (q.includes('/') && /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(q)) {
    const c = parseCidr(q)
    if (!c) throw new ApiError('invalid_filter', 'That CIDR is not valid: use the network address, for example 3.0.0.0/15 (no host bits).', 400)
    return { kind: 'cidr', cidr: q }
  }
  if (/^[0-9a-fA-F:.]+$/.test(q) && /[.:]/.test(q)) { const ip = parseIp(q); return ip ? { kind: 'ip', ip: q } : { kind: 'prefix', text: q } }
  return { kind: 'text', text: q }
}

// ---------- port filter ----------
export const MAX_PORTS = 10
/** "443" or "443, 8443": destination ports, 1..65535, at most MAX_PORTS. Empty means no port filter. Anything else is a clear 400, never ignored. */
export function parsePorts(raw: unknown): number[] {
  const t = String(raw ?? '').trim()
  if (!t) return []
  const parts = t.split(/[\s,;]+/).filter(Boolean)
  if (parts.length > MAX_PORTS) throw new ApiError('invalid_filter', `Enter at most ${MAX_PORTS} ports.`, 400)
  const out = parts.map((x) => { if (!/^\d{1,5}$/.test(x) || Number(x) < 1 || Number(x) > 65535) throw new ApiError('invalid_filter', `"${x.slice(0, 20)}" is not a valid port: use numbers from 1 to 65535, for example 443 or 443, 8443.`, 400); return Number(x) })
  return [...new Set(out)]
}
const portCond = (p: { add(t: string, v: string | number): string }, ports: number[]) => (ports.length ? [`dst_port IN (${ports.map((n) => p.add('UInt16', n)).join(', ')})`] : [])

// ---------- SQL ----------
const setCond = (col: string, set: string[]) => (set.length ? `${col} IN (${set.map((x) => `'${x}'`).join(',')})` : '0')
/** Only strings that parsed as IP addresses ever reach the SQL text. */
const safeIps = (l: string[]) => l.filter((x) => !!parseIp(x) && /^[0-9a-fA-F:.]+$/.test(x))

export function publicIpsSql(b: Body) {
  const x = build(b)
  const sql = `SELECT ip, sum(n) AS total FROM (
      SELECT src_ip AS ip, count() AS n FROM ${TABLE.traffic} ${x.where} GROUP BY src_ip
      UNION ALL
      SELECT dst_ip AS ip, count() AS n FROM ${TABLE.traffic} ${x.where} GROUP BY dst_ip
    ) WHERE ${COND.public('ip')} GROUP BY ip ORDER BY total DESC, ip LIMIT ${MAX_PUBLIC_IPS + 1}`
  return { sql, params: x.params, impossible: x.impossible }
}

export function countsSql(b: Body, aws: string[], ports: number[] = []) {
  const x = build(b, (p) => portCond(p, ports))
  const sql = `SELECT (${setCond('src_ip', aws)}) AS s, (${setCond('dst_ip', aws)}) AS d, count() AS events, uniqExact((src_ip, dst_ip, dst_port, protocol)) AS flows FROM ${TABLE.traffic} ${x.where} GROUP BY s, d`
  return { sql, params: x.params, impossible: x.impossible }
}

export interface FlowQuery { direction: DirectionMode; ingress: IngressMode | ''; search: Search; aws: string[]; protectedIps: string[] | null; feedOk: boolean; nonAws?: NonAwsView | ''; ports?: number[]; limit?: number }
export function flowSql(b: Body, f: FlowQuery) {
  const x = build(b, (p) => {
    const c: string[] = []
    const s = setCond('src_ip', f.aws), d = setCond('dst_ip', f.aws)
    if (f.feedOk) { if (f.direction === 'to_aws') c.push(d); else if (f.direction === 'from_aws') c.push(s); else if (f.direction === 'both') c.push(`${s} AND ${d}`); else if (f.direction === 'neither') c.push(`NOT (${s}) AND NOT (${d})`) }
    if (f.ingress) {
      c.push(`${directionSql(DEFAULT_POLICY)} = 'inbound'`)
      if (f.protectedIps) c.push(`(${setCond(SERVER_ASSET, f.protectedIps)} OR ${setCond('dst_ip', f.protectedIps)})`)
      if (f.feedOk) { if (f.ingress === 'aws') c.push(s); else if (f.ingress === 'non_aws') c.push(`${COND.public('src_ip')} AND NOT (${s})`); else if (f.ingress === 'either') c.push(COND.public('src_ip')); else c.push(`NOT ${COND.public('src_ip')}`) }
    }
    if (f.nonAws) {
      const s = setCond('src_ip', f.aws), d = setCond('dst_ip', f.aws), P = f.protectedIps
      const inProt = P ? `(${setCond(SERVER_ASSET, P)} OR ${setCond('dst_ip', P)})` : '1', outProt = P ? setCond('src_ip', P) : '1'
      const dir = directionSql(DEFAULT_POLICY)
      // without AWS data a public endpoint cannot be called non-AWS: only private/reserved/invalid ones are decided in SQL, the rest is Unknown in the classifier
      const nonSrc = f.feedOk ? `NOT (${s})` : `NOT ${COND.public('src_ip')}`, nonDst = f.feedOk ? `NOT (${d})` : `NOT ${COND.public('dst_ip')}`
      if (f.nonAws === 'inbound') c.push(`${dir} = 'inbound' AND ${inProt} AND ${nonSrc}`)
      else if (f.nonAws === 'outbound') c.push(`${dir} = 'outbound' AND ${outProt} AND ${nonDst}`)
      else {
        const unk = [`${dir} = 'unknown' AND (${f.feedOk ? `NOT (${s}) OR NOT (${d})` : '1'})`]
        unk.push(`${dir} = 'inbound' AND ${P ? `NOT ${inProt} AND ` : ''}${f.feedOk ? `NOT (${s})` : '1'}`)
        unk.push(`${dir} = 'outbound' AND ${P ? `NOT ${outProt} AND ` : ''}${f.feedOk ? `NOT (${d})` : '1'}`)
        if (P) { unk.push(`${dir} IN ('inbound','outbound') AND ${f.feedOk ? '0' : '1'}`) } // public endpoints of confirmed-shape flows are Unknown only when AWS data is missing
        c.push(`(${unk.join(' OR ')})`)
      }
    }
    c.push(...portCond(p, f.ports ?? []))
    const q = f.search
    if (q.kind === 'ip') { const k = p.str(q.ip); c.push(`(src_ip = ${k} OR dst_ip = ${k})`) }
    else if (q.kind === 'cidr') { const k = p.str(q.cidr); c.push(`(isIPAddressInRange(src_ip, ${k}) OR isIPAddressInRange(dst_ip, ${k}))`) }
    else if (q.kind === 'prefix') { const k = p.str(q.text.toLowerCase()); c.push(`(position(lower(src_ip), ${k}) > 0 OR position(lower(dst_ip), ${k}) > 0)`) }
    return c
  })
  const dir = directionSql(DEFAULT_POLICY)
  const sql = `
    SELECT src_ip, dst_ip, asset, dst_port, protocol, dir AS direction, count() AS events, countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, argMax(src_port, event_time) AS last_src_port, topK(3)(application) AS applications
    FROM (SELECT src_ip, dst_ip, ${SERVER_ASSET} AS asset, dst_port, src_port, protocol, ${dir} AS dir, action, event_time, application FROM ${TABLE.traffic} ${x.where})
    GROUP BY src_ip, dst_ip, asset, dst_port, protocol, dir ORDER BY events DESC, src_ip, dst_ip LIMIT ${(f.limit ?? MAX_FLOWS) + 1}`
  return { sql, params: x.params, impossible: x.impossible }
}

// ---------- pure logic ----------
/** The AWS addresses among the public addresses seen, busiest first, as the exact strings stored in the logs. */
export function awsSetOf(ips: { ip: string; n: number }[], st: FeedState, at: number): { set: string[]; total: number; truncated: boolean } {
  if (!st.feed) return { set: [], total: 0, truncated: false }
  const hits = ips.filter((x) => lookupIp(x.ip, st, at).status === 'aws').map((x) => x.ip)
  const safe = safeIps(hits)
  return { set: safe.slice(0, MAX_AWS_SET), total: safe.length, truncated: safe.length > MAX_AWS_SET }
}

export const isAws = (l: AwsLookup) => l.status === 'aws'
export function directionOf(src: AwsLookup, dst: AwsLookup): { to: boolean; from: boolean; both: boolean; neither: boolean; known: boolean } {
  const known = src.status !== 'feed_unavailable' && dst.status !== 'feed_unavailable'
  const to = isAws(dst), from = isAws(src)
  return { to, from, both: to && from, neither: known && !to && !from, known }
}
export const matchesDirection = (m: DirectionMode, src: AwsLookup, dst: AwsLookup) => { const d = directionOf(src, dst); return m === 'all' || (m === 'to_aws' ? d.to : m === 'from_aws' ? d.from : m === 'both' ? d.both : d.neither) }

/**
 * Ingress is confirmed only with evidence from the flow record AND the configuration: the flow is inbound by its zones/address ranges and the destination is a server in the
 * Server Inventory. The source is then AWS, non-AWS (a public address outside the AWS ranges), or unknown (private, reserved, invalid, or AWS range data unavailable).
 */
export function ingressOf(f: { direction: string }, src: AwsLookup, inv: PanelInventory | null, inventoryAvailable: boolean): Ingress {
  const unknown = (reason: string): Ingress => ({ state: 'unknown', label: INGRESS_UNKNOWN, reason, source_class: null })
  if (f.direction === 'unknown') return unknown('The flow records do not establish the direction.')
  if (f.direction !== 'inbound') return unknown(`The flow is ${f.direction.replace('_', '-')}, not inbound.`)
  if (!inventoryAvailable) return unknown('No server inventory is available to say whether the destination is a configured server.')
  if (!inv || inv.status === 'none') return unknown('The destination is not a configured server (not in the server inventory).')
  const source_class: SourceClass = src.status === 'aws' ? 'aws' : src.status === 'not_in_aws' ? 'non_aws' : 'unknown'
  return { state: 'confirmed', label: 'Inbound to a configured server', reason: inv.status === 'ambiguous' ? 'The destination address is shared by several servers in the inventory.' : 'Inbound by zones/address ranges to a server in the inventory.', source_class }
}
export const matchesIngress = (m: IngressMode | '', i: Ingress) => !m || (i.state === 'confirmed' && (m === 'either' ? i.source_class !== 'unknown' : i.source_class === (m === 'aws' ? 'aws' : m === 'non_aws' ? 'non_aws' : 'unknown')))

const ipClassOf = (l: AwsLookup): IpClass | 'aws' | 'unchecked' => (l.status === 'not_in_aws' ? 'public' : l.status === 'aws' ? 'aws' : l.status === 'feed_unavailable' ? 'unchecked' : l.status as IpClass)
/**
 * Confirmed inbound: the flow records say inbound AND the destination is a configured asset, and the source is not AWS.
 * Confirmed outbound: the flow records say outbound AND the source is a configured asset, and the destination is not AWS.
 * Unknown: direction unknown, the configured-asset side cannot be confirmed, or AWS data is unavailable for a public address. Unknown flows are never counted as inbound/outbound.
 * "Non-AWS" says only that the address is not in the AWS ranges (or is private, reserved or invalid): it is not a verdict on the traffic.
 */
export function nonAwsOf(f: FlowAgg, src: AwsLookup, dst: AwsLookup, destInv: PanelInventory | null, srcInv: PanelInventory | null, invAvailable: boolean): NonAws {
  const none = (reason: string): NonAws => ({ view: null, endpoint: null, ip: null, ip_class: null, asset: null, asset_name: null, reason })
  const configured = (v: PanelInventory | null) => invAvailable && !!v && v.status !== 'none'
  const unknown = (reason: string, endpoint: 'source' | 'destination' | null = null, l: AwsLookup | null = null): NonAws => ({ view: 'unknown', endpoint, ip: l?.ip ?? null, ip_class: l ? (ipClassOf(l) as IpClass) : null, asset: null, asset_name: null, reason })
  if (f.direction === 'east_west') return none('East-west flow.')
  if (f.direction === 'unknown') return isAws(src) && isAws(dst) ? none('Both endpoints are AWS.') : unknown('The flow records do not establish the direction.')
  const inbound = f.direction === 'inbound'
  if (!inbound && f.direction !== 'outbound') return none('Not an inbound or outbound flow.')
  const other = inbound ? src : dst, endpoint = inbound ? 'source' as const : 'destination' as const
  if (isAws(other)) return none(`The ${endpoint} is an AWS address.`)
  const assetIp = inbound ? f.asset : f.src_ip, inv = inbound ? destInv : srcInv
  if (!configured(inv)) return unknown(!invAvailable ? 'No server inventory is available to say whether the flow reached or left a configured asset.' : inbound ? 'The destination is not a configured asset, so it is not confirmed that the flow reached one.' : 'The source is not a configured asset, so it is not confirmed that the flow left one.', endpoint, other)
  if (other.status === 'feed_unavailable') return unknown('AWS range data is unavailable, so a public address cannot be called non-AWS.', endpoint, other)
  return { view: inbound ? 'inbound' : 'outbound', endpoint, ip: other.ip, ip_class: ipClassOf(other) as IpClass, asset: assetIp, asset_name: inv!.name, reason: inbound ? 'Inbound by the flow records to a configured asset; the source is not in the AWS ranges.' : 'Outbound by the flow records from a configured asset; the destination is not in the AWS ranges.' }
}

/** One flow at a time, so a stream can classify without holding rows. The per-address caches are cleared when they grow large. */
export function makeClassifier(st: FeedState, at: number, ix: Index | null): (f: FlowAgg) => TrafficRow {
  const cache = new Map<string, AwsLookup>(), inv = new Map<string, PanelInventory>()
  const look = (ip: string) => { let l = cache.get(ip); if (!l) { if (cache.size > 50_000) cache.clear(); cache.set(ip, (l = lookupIp(ip, st, at))) } return l }
  return (f) => {
    const src = look(f.src_ip), dst = look(f.dst_ip)
    let v: PanelInventory | null = null
    if (ix) { v = inv.get(f.asset) ?? null; if (!v) inv.set(f.asset, (v = inventoryOf(ix, f.asset))) }
    let sv: PanelInventory | null = null
    if (ix && f.direction === 'outbound') { sv = inv.get(f.src_ip) ?? null; if (!sv) inv.set(f.src_ip, (sv = inventoryOf(ix, f.src_ip))) }
    if (inv.size > 50_000) inv.clear()
    return { ...f, src, dst, inventory: v, ingress: ingressOf(f, src, v, !!ix && ix.size > 0), non_aws: nonAwsOf(f, src, dst, v, sv, !!ix && ix.size > 0) }
  }
}
export function classify(agg: FlowAgg[], st: FeedState, at: number, ix: Index | null): TrafficRow[] { return agg.map(makeClassifier(st, at, ix)) }

export const toAgg = (d: any): FlowAgg => ({ src_ip: String(d.src_ip), dst_ip: String(d.dst_ip), asset: String(d.asset), dst_port: num(d.dst_port), protocol: String(d.protocol ?? ''), direction: String(d.direction),
  events: num(d.events), allowed: num(d.allowed), denied: num(d.denied), first_seen: num(d.first_seen), last_seen: num(d.last_seen), last_src_port: num(d.last_src_port), applications: (d.applications ?? []).map(String).filter(Boolean) })

export interface View { direction?: string; ingress?: string; nonaws?: string; q?: string; sort?: { field?: string; dir?: string } }
const ipKey = (ip: string) => (ip.includes(':') ? `6${ip}` : `4${ip.split('.').map((x) => x.padStart(3, '0')).join('.')}`)
/** The row-level part of a view (direction / ingress / non-AWS view and text search), shared by the paged list and the streamed export. */
export function rowFilter(v: View, search: Search): (r: TrafficRow) => boolean {
  const dm = (DIRECTION_MODES as readonly string[]).includes(v.direction ?? '') ? (v.direction as DirectionMode) : 'to_aws'
  const im = (INGRESS_MODES as readonly string[]).includes(v.ingress ?? '') ? (v.ingress as IngressMode) : ''
  const text = search.kind === 'text' ? search.text.toLowerCase() : ''
  const hay = (r: TrafficRow) => [r.asset, r.inventory?.name, r.inventory?.hostname, r.protocol, String(r.dst_port), ...[r.src, r.dst].flatMap((l) => [l.range, l.region, l.network_border_group, ...l.services]), ...r.applications].filter(Boolean).join('\n').toLowerCase()
  const na = (NONAWS_VIEWS as readonly string[]).includes(v.nonaws ?? '') ? (v.nonaws as NonAwsView) : ''
  return (r) => (na ? r.non_aws.view === na : matchesDirection(dm, r.src, r.dst) && matchesIngress(im, r.ingress)) && (!text || hay(r).includes(text))
}
export function applyView(rows: TrafficRow[], v: View, search: Search): TrafficRow[] {
  const out = rows.filter(rowFilter(v, search))
  const field = String(v.sort?.field ?? 'events'), dir = v.sort?.dir === 'asc' ? 1 : -1
  const key: (r: TrafficRow) => string | number = field === 'src_ip' ? (r) => ipKey(r.src_ip) : field === 'dst_ip' ? (r) => ipKey(r.dst_ip) : field === 'asset' ? (r) => ipKey(r.asset) : field === 'dst_port' ? (r) => r.dst_port : field === 'last_seen' ? (r) => r.last_seen : (r) => r.events
  return out.sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -dir : x > y ? dir : 0) || b.events - a.events || (ipKey(a.src_ip) + ipKey(a.dst_ip) < ipKey(b.src_ip) + ipKey(b.dst_ip) ? -1 : 1) })
}

// ---------- handlers ----------
const nowSec = () => Math.floor(Date.now() / 1000)
const gate = makeGate(8)
const panelOn = () => (process.env.NDR_AWS_PANEL ?? 'on').trim().toLowerCase() !== 'off'
const off = () => new ApiError('internal', 'The AWS panels are turned off on this server (NDR_AWS_PANEL=off).', 503)
const feedView = (s: ReturnType<AwsFeedLike['status']>) => ({ ...s, label: s.state === 'ok' ? 'Current' : s.state === 'stale' ? 'Stale: could not be refreshed recently' : s.state === 'disabled' ? 'Disabled (NDR_AWS_RANGES=off)' : 'Unavailable: no feed loaded' })
type AwsFeedLike = ReturnType<typeof awsFeed>
const modeOf = (b: Body): DirectionMode => ((DIRECTION_MODES as readonly string[]).includes(b.direction) ? b.direction : 'to_aws')
const ingressModeOf = (b: Body): IngressMode | '' => ((INGRESS_MODES as readonly string[]).includes(b.ingress) ? b.ingress : '')

export interface ClassCount { events: number; flows: number }
export interface ModeCounts { all: ClassCount; to_aws: ClassCount; from_aws: ClassCount; both: ClassCount; neither: ClassCount }
export function modeCounts(r: { s: number; d: number; events: number; flows: number }[], feedOk: boolean): ModeCounts {
  const z = (): ClassCount => ({ events: 0, flows: 0 }), c: ModeCounts = { all: z(), to_aws: z(), from_aws: z(), both: z(), neither: z() }
  for (const x of r) {
    const add = (k: keyof ModeCounts) => { c[k].events += x.events; c[k].flows += x.flows }
    add('all')
    if (!feedOk) continue
    if (x.d) add('to_aws'); if (x.s) add('from_aws'); if (x.s && x.d) add('both'); if (!x.s && !x.d) add('neither')
  }
  return c
}

type Run = (label: string, q: { sql: string; params: Record<string, string | number> }) => Promise<any[]>
/** Everything a flow query needs that is cheap and bounded: the feed, the AWS address set of the window, the server inventory, the filters. */
async function prelude(run: Run, b: Body, canInventory: boolean) {
  const f = awsFeed(), state = f.state(), at = nowSec(), feedOk = !!state.feed
  const search = parseSearch(b.q), ports = parsePorts(b.port)
  let ix: Index | null = null
  if (canInventory) { try { ix = await loadIndex() } catch { ix = buildIndex([]) } }
  const protectedAll = ix ? [...ix.byIp.keys()] : []
  const protectedIps = ix && protectedAll.length && protectedAll.length <= MAX_PROTECTED_INLINE ? safeIps(protectedAll) : null
  const na = nonAwsModeOf(b)
  const base = { direction: na ? 'all' as DirectionMode : modeOf(b), ingress: na ? '' as const : ingressModeOf(b), search, feedOk, nonAws: na, ports }
  const p1 = publicIpsSql(b)
  const aws = p1.impossible ? { set: [] as string[], total: 0, truncated: false } : awsSetOf((await run('public addresses in the window', p1)).map((r: any) => ({ ip: String(r.ip), n: num(r.total) })), state, at)
  return { f, state, at, feedOk, search, ports, ix, protectedIps, na, base, aws, impossible: p1.impossible }
}

async function analyse(tr: Trace | null, b: Body, canInventory: boolean) {
  if (!panelOn()) throw off()
  return gate(async () => {
    const run: Run = (label, q) => remember(JSON.stringify([q.sql, q.params]), async () => (tr ? await tr.q(label, q.sql, q.params, { heavy: true }) : await query(q.sql, q.params, { heavy: true })).rows)
    const c = await prelude(run, b, canInventory)
    const { f, state, at, feedOk, search, ports, ix, protectedIps, na, base, aws } = c
    if (c.impossible) return { rows: [] as TrafficRow[], truncated: false, awsSet: { total: 0, truncated: false }, counts: modeCounts([], feedOk), feed: f.status(), at, ix, state, search, protectedServers: ix?.size ?? 0 }
    const counts = na ? modeCounts([], feedOk) : modeCounts((await run('endpoint classes', countsSql(b, aws.set, ports))).map((r: any) => ({ s: num(r.s), d: num(r.d), events: num(r.events), flows: num(r.flows) })), feedOk)
    const raw = await run('flows', flowSql(b, { ...base, aws: aws.set, protectedIps }))
    return { rows: classify(raw.slice(0, MAX_FLOWS).map(toAgg), state, at, ix), truncated: raw.length > MAX_FLOWS, awsSet: { total: aws.total, truncated: aws.truncated }, counts, feed: f.status(), at, ix, state, search, protectedServers: ix?.size ?? 0 }
  })
}

const nonAwsModeOf = (b: Body): NonAwsView | '' => ((NONAWS_VIEWS as readonly string[]).includes(b.nonaws) ? b.nonaws : '')
const viewOf = (b: Body): View => ({ direction: b.direction, ingress: b.ingress, nonaws: b.nonaws, q: b.q, sort: b.sort })

export const trafficAnalysis: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const pageSize = clamp(b.pageSize, 10, 100, 25), page = clamp(b.page, 0, 10_000, 0)
  const canInv = ctx.permissions.has('assets.view')
  const a = await analyse(tr, b, canInv)
  const matched = applyView(a.rows, viewOf(b), a.search), shown = matched.slice(page * pageSize, (page + 1) * pageSize)
  const seen = new Set<string>()
  void logLookups(shown.flatMap((r) => [r.src, r.dst]).filter((l) => l.ip && !seen.has(l.ip) && seen.add(l.ip)), 'traffic', ctx.user)
  return tr.reply({
    rows: shown, matched: matched.length, page, pageSize, truncated: a.truncated, max_flows: MAX_FLOWS,
    counts: a.counts, aws_addresses: a.awsSet, direction: modeOf(b), ingress: ingressModeOf(b), nonaws: nonAwsModeOf(b) || null, ports: parsePorts(b.port),
    feed: feedView(a.feed), looked_up_at: a.at, guidance: GUIDANCE,
    inventory: { restricted: !canInv, servers: a.protectedServers },
  })
}

// ---------- CSV ----------
/** Same formula-neutralising escape as every other export, but a cell is quoted only when it has to be (comma, quote, line break): quoting all ~35 columns of every row was ~15% of the file. */
const csvCell = (v: unknown): string => { const q = quoted(v), inner = q.slice(1, -1); return /[",\r\n]/.test(inner) ? q : inner }
const iso = (sec: number | null) => (sec ? new Date(sec * 1000).toISOString().slice(0, 19) + 'Z' : '')
/** Private and reserved read as the short category; the "not checked against AWS ranges" explanation is in the docs and on screen, not repeated on every row. */
const csvLabel = (l: AwsLookup) => (l.status === 'private' ? 'Private address' : l.status === 'reserved' ? 'Reserved address' : l.label)
const ep = (l: AwsLookup) => [csvLabel(l), l.range ?? '', l.service ?? '', l.services.join(';'), l.region ?? '', l.network_border_group ?? '']
export const CSV_HEAD = ['Source IP', 'Source Result', 'Source AWS Range', 'Source AWS Service', 'Source All AWS Services', 'Source Region', 'Source Network Border Group',
  'Destination IP', 'Destination Result', 'Destination AWS Range', 'Destination AWS Service', 'Destination All AWS Services', 'Destination Region', 'Destination Network Border Group',
  'Destination Asset (inventory)', 'Origin Address', 'Destination Port', 'Protocol', 'Direction (flow records)', 'Ingress', 'Ingress Source', 'Events', 'Allowed', 'Denied', 'First Seen (UTC)', 'Last Seen (UTC)', 'Application',
  'Non-AWS View', 'Non-AWS Endpoint', 'Non-AWS IP', 'Non-AWS IP Class', 'Configured Asset', 'Non-AWS Reason',
  'Feed createDate', 'Feed syncToken', 'Feed Stale', 'Lookup Time (UTC)']
export const csvLine = (r: TrafficRow): string => [r.src_ip, ...ep(r.src), r.dst_ip, ...ep(r.dst), r.inventory?.name ?? '', r.asset, r.dst_port, r.protocol, r.direction,
  r.ingress.state === 'confirmed' ? r.ingress.label : INGRESS_UNKNOWN, r.ingress.source_class === 'aws' ? 'AWS IP' : r.ingress.source_class === 'non_aws' ? 'Non-AWS IP' : r.ingress.source_class === 'unknown' ? 'Unknown' : '',
  r.events, r.allowed, r.denied, iso(r.first_seen), iso(r.last_seen), r.applications.join(';'),
  r.non_aws.view ? (r.non_aws.view === 'unknown' ? 'Unknown' : r.non_aws.view === 'inbound' ? 'Inbound' : 'Outbound') : '', r.non_aws.endpoint ?? '', r.non_aws.ip ?? '', r.non_aws.ip_class ?? '', r.non_aws.asset ?? '', r.non_aws.view === 'unknown' ? r.non_aws.reason : '',
  r.src.feed?.create_date ?? 'No feed', r.src.feed?.sync_token ?? '', r.src.feed_stale ? 'Yes' : '', iso(r.src.looked_up_at)].map(csvCell).join(',')
export const csvHead = () => CSV_HEAD.map(csvCell).join(',')
export function toCsv(rows: TrafficRow[]): string { return [csvHead(), ...rows.map(csvLine)].join('\n') + '\n' }

/**
 * CSV export. Streams: ClickHouse sends the flows (busiest first), each is classified and filtered as it arrives and written straight out, so memory does not grow with the selection.
 * The view's sort order is not applied (rows are by events, descending). Past EXPORT_MAX_FLOWS the download is aborted so a partial file is never mistaken for a complete one.
 */
export async function trafficExport(b: Body, user: string, canInventory = false): Promise<Download> {
  if (!panelOn()) throw off()
  const g = hit(`v4xf:${user}`, 10, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many exports. Try again in ${g.retryAfter} s.`, 429)
  const t0 = Date.now(), route = 'POST /api/v4/flows/export (awstraffic)'
  try {
    const s = scopeOf(b)
    const c = await gate(() => prelude((label, q) => query(q.sql, q.params, { heavy: true }).then((r) => r.rows), b, canInventory))
    const stamp = new Date(s.from * 1000).toISOString().slice(0, 10) + '_' + new Date(s.to * 1000).toISOString().slice(0, 10)
    const filename = `${nonAwsModeOf(b) ? `non-aws-${nonAwsModeOf(b)}` : 'aws-traffic'}_${stamp}.csv`
    const meta = { kind: 'aws_traffic_csv', from: s.from, to: s.to, direction: modeOf(b), ingress: ingressModeOf(b) || 'none', non_aws: nonAwsModeOf(b) || 'none', ports: c.ports.join(',') || 'any', feed_create_date: c.f.status().create_date, feed_state: c.f.status().state }
    const enc = (t: string) => Buffer.from(t, 'utf8')
    if (c.impossible) { record(route, Date.now() - t0, undefined, user); return { type: 'text/csv; charset=utf-8', filename, buffer: enc(csvHead() + '\n') } }
    const q = flowSql(b, { ...c.base, aws: c.aws.set, protectedIps: c.protectedIps, limit: EXPORT_MAX_FLOWS })
    const res = await queryRaw(q.sql, q.params, 'JSONEachRow', { max_result_rows: '0', max_execution_time: EXPORT_TIMEOUT_SEC, result_overflow_mode: 'throw' })
    const classifyRow = makeClassifier(c.state, c.at, c.ix), keep = rowFilter(viewOf(b), c.search)
    const body = (ReadableStream as any).from((async function* () {
      let scanned = 0, written = 0, buf: string[] = []
      const seen = new Map<string, AwsLookup>()
      try {
        yield enc(csvHead() + '\n')
        for await (const line of lines_(res.body)) {
          if (!line) continue
          if (++scanned > EXPORT_MAX_FLOWS) throw new ApiError('bad_request', `The export grew past ${EXPORT_MAX_FLOWS.toLocaleString('en-US')} flows and was stopped. Add a port or search filter, or narrow the time range.`, 413)
          let d: any
          try { d = JSON.parse(line) } catch { throw new ApiError('internal', `ClickHouse stopped part-way through the export: ${line.slice(0, 200)}`, 502) }
          const r = classifyRow(toAgg(d))
          if (!keep(r)) continue
          written++
          buf.push(csvLine(r) + '\n')
          for (const l of [r.src, r.dst]) if (l.ip && seen.size < EXPORT_LOG_MAX && !seen.has(l.ip)) seen.set(l.ip, l)
          if (buf.length >= 500) { yield enc(buf.join('')); buf = [] }
        }
        if (buf.length) yield enc(buf.join(''))
        await logLookups([...seen.values()], 'traffic', user)
        audit({ type: 'DATA_EXPORTED', loginId: user, meta: { ...meta, rows: written, flows_scanned: scanned, addresses_logged: seen.size } }).catch((e) => console.warn('audit failed:', (e as Error).message))
        record(route, Date.now() - t0, undefined, user)
      } catch (e) {
        record(route, Date.now() - t0, { kind: e instanceof ApiError ? e.kind : 'stream', message: (e as Error).message }, user)
        throw e // aborts the download so a half-written file is never mistaken for a complete one
      }
    })()) as ReadableStream<Uint8Array>
    if (b.gzip === true) {
      // the same stream, compressed on the way out (a CSV of this shape shrinks about ten-fold); an error part-way still aborts the download
      const gz = createGzip({ level: 6 })
      pipeline(Readable.fromWeb(body as any), gz, () => { /* the error, if any, destroys gz and so fails the download */ })
      return { type: 'application/gzip', filename: `${filename}.gz`, body: Readable.toWeb(gz) as unknown as ReadableStream<Uint8Array> }
    }
    return { type: 'text/csv; charset=utf-8', filename, body }
  } catch (e) {
    record(route, Date.now() - t0, { kind: e instanceof ApiError ? e.kind : 'internal', message: (e as Error).message }, user)
    throw e
  }
}
