// Detection engine for the CSIRT-Fin module. READ-ONLY on ClickHouse (the existing readonly API client), writes only to PostgreSQL ti_* tables. It never changes a firewall.
//
// Two kinds of passes:
//   * indicator scans use an INGEST-time watermark, so every row is looked at exactly once (a late-arriving row is not missed, and nothing is counted twice);
//   * behavioural rules re-evaluate a short event-time window and REPLACE their finding, so running them twice changes nothing.
// Telemetry is whatever the Palo Alto traffic and threat logs carry. A rule that needs more (domains, headers, fingerprints, endpoints) is listed as unsupported, never simulated.
import { query } from '../ch.ts'
import { tiConfig } from './config.ts'
import { all, now } from '../auth/db.ts'
import { loadIndex } from '../inventory/store.ts'
import type { Index } from '../inventory/resolve.ts'
import { TABLE } from '../v4/model.ts'
import { SERVER_ASSET, directionSql } from '../v4/direction.ts'
import { normalizeIp } from '../inventory/model.ts'
import { sevRank, type Severity } from '../notify/policy.ts'
import { activeIocs, type ActiveIoc } from './iocStore.ts'
import { cidrContainsIp, parseCidr, type Cidr } from './ioc.ts'
import { apiRateVerdict, beaconVerdict, correlate, iocMatchSeverity, num, regularity, volumeVerdict, type Direction } from './analysis.ts'
import { RULE, defaultsFor, validateParams, type Params } from './rules.ts'
import { dayKey, loadRuleSettings, type DetectionInput } from './detStore.ts'

export const TRAFFIC = TABLE.traffic
export const THREAT = TABLE.threat
const DIR = directionSql()
const ALLOW = `action = 'allow'`

// ---------------------------------------------------------------- safe SQL literals (only validated addresses are ever inlined; the IOC set can be larger than a URL parameter allows)
const lit = (ip: string): string => { const n = normalizeIp(ip); if (!n || !/^[0-9a-f:.]+$/.test(n)) throw new Error(`refusing to inline "${ip.slice(0, 40)}" into SQL`); return `'${n}'` }
export const ipList = (ips: string[]) => `(${ips.map(lit).join(',')})`
const cidrLit = (c: string): string => { const p = parseCidr(c); if (!p.ok) throw new Error(`refusing to inline network "${c.slice(0, 40)}" into SQL`); return `'${p.cidr.base}/${p.cidr.prefix}'` }
/** True when the address column falls inside any listed network. multiIf keeps isIPAddressInRange from ever seeing a non-address string. */
export const inCidrs = (col: string, cidrs: string[]) => (cidrs.length ? `multiIf(isIPv4String(${col}) OR isIPv6String(${col}), arrayExists(c -> isIPAddressInRange(${col}, c), [${cidrs.map(cidrLit).join(',')}]), 0)` : '0')
const pairList = (pairs: [string, string][]) => `(${pairs.map(([a, b]) => `(${lit(a)},${lit(b)})`).join(',')})`
const tupleList = (pairs: [string, number][]) => `(${pairs.map(([a, b]) => `(${lit(a)},${Math.floor(b)})`).join(',')})`
const portList = (p: number[]) => `(${p.map((x) => Math.floor(x)).join(',')})`
const reEsc = (d: string) => d.replace(/[.]/g, '\\\\.')

const parsed = new Map<string, Cidr>()
export function inAny(cidrs: string[], ip: string | null): boolean {
  if (!ip || !cidrs.length) return false
  return cidrs.some((c) => { let p = parsed.get(c); if (!p) { const r = parseCidr(c); if (!r.ok) return false; p = r.cidr; parsed.set(c, p) } return cidrContainsIp(p, ip) })
}

// ---------------------------------------------------------------- rule state and context
export interface RuleState { id: string; enabled: boolean; params: Params }
export async function effectiveRules(): Promise<Map<string, RuleState>> {
  const stored = await loadRuleSettings()
  const out = new Map<string, RuleState>()
  for (const id of Object.keys(RULE)) {
    const s = stored.get(id)
    let params = defaultsFor(RULE[id])
    if (s) { try { params = validateParams(RULE[id], s.params, params) } catch { /* a stored value that no longer validates falls back to the defaults */ } }
    out.set(id, { id, enabled: s ? s.enabled : true, params })
  }
  return out
}

export interface HostInfo { name: string | null; env: string | null; criticality: string | null }
export function hostInfoFor(ix: Index, ip: string | null): HostInfo {
  const a = ip ? ix.byIp.get(ip)?.find((x) => x.kind === 'host')?.asset : undefined
  return a ? { name: a.name, env: a.environment, criticality: a.criticality } : { name: null, env: null, criticality: null }
}

export type RuleStatus = 'ok' | 'disabled' | 'not_configured' | 'insufficient_baseline' | 'no_indicators' | 'error'
export interface RuleRun { rule: string; status: RuleStatus; detail: string; found: number; ms: number }

export interface Telemetry { traffic_newest: number | null; traffic_age_sec: number | null; oldest: number | null; span_hours: number | null; fresh: boolean; note: string }
let spanCache: { at: number; v: Telemetry } | null = null
/** What the platform actually has: newest event, oldest retained event, and whether the feed looks alive. "No findings" is only meaningful when this says the feed is fresh. */
export async function telemetryStatus(nowSec = now(), staleSec = 900): Promise<Telemetry> {
  if (spanCache && nowSec - spanCache.at < 120) return spanCache.v
  const r = await query<{ newest: number; oldest: number }>(`SELECT toUnixTimestamp(max(max_time)) AS newest, toUnixTimestamp(min(min_time)) AS oldest FROM system.parts WHERE database = {d:String} AND table = {t:String} AND active`, { d: dbOf(TRAFFIC), t: tableOf(TRAFFIC) })
  let newest = num(r.rows[0]?.newest) || null, oldest = num(r.rows[0]?.oldest) || null
  if (!newest) { const m = await query<{ newest: number }>(`SELECT toUnixTimestamp(max(event_time)) AS newest FROM ${TRAFFIC}`); newest = num(m.rows[0]?.newest) || null }
  const age = newest ? nowSec - newest : null
  const v: Telemetry = { traffic_newest: newest, traffic_age_sec: age, oldest, span_hours: newest && oldest ? Math.round(((newest - oldest) / 3600) * 10) / 10 : null, fresh: age != null && age <= staleSec,
    note: age == null ? 'No traffic events were found: nothing can be concluded.' : age > staleSec ? `The newest traffic event is ${Math.round(age / 60)} min old: the feed may be stalled, so an absence of findings is NOT evidence of safety.` : 'Traffic telemetry is current.' }
  spanCache = { at: nowSec, v }
  return v
}
export const resetTelemetryCache = () => { spanCache = null }
const dbOf = (t: string) => t.split('.')[0].replace(/`/g, '')
const tableOf = (t: string) => t.split('.')[1].replace(/`/g, '')

// ---------------------------------------------------------------- 1. indicator scans
export type Window = { kind: 'ingest'; loMs: number; hiMs: number } | { kind: 'event'; from: number; to: number }
const winSql = (w: Window): { where: string; params: Record<string, number> } => w.kind === 'ingest'
  ? { where: `event_time >= toDateTime({evf:UInt32}, 'UTC') AND ingest_time > fromUnixTimestamp64Milli({lo:Int64}, 'UTC') AND ingest_time <= fromUnixTimestamp64Milli({hi:Int64}, 'UTC')`, params: { evf: Math.max(0, Math.floor(w.loMs / 1000) - tiConfig().eventMarginSec), lo: Math.floor(w.loMs), hi: Math.floor(w.hiMs) } }
  : { where: `event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC')`, params: { from: w.from, to: w.to } }

export interface IocSets { ips: Map<string, ActiveIoc[]>; cidrs: { c: Cidr; ioc: ActiveIoc; text: string }[]; domains: ActiveIoc[]; files: ActiveIoc[] }
export async function loadIocSets(): Promise<IocSets> {
  const rows = await activeIocs(['ip', 'cidr', 'domain', 'file_name'])
  const s: IocSets = { ips: new Map(), cidrs: [], domains: [], files: [] }
  for (const r of rows) {
    if (r.type === 'ip') { const l = s.ips.get(r.normalized) ?? []; l.push(r); s.ips.set(r.normalized, l) }
    else if (r.type === 'cidr') { const p = parseCidr(r.normalized); if (p.ok) s.cidrs.push({ c: p.cidr, ioc: r, text: r.normalized }) }
    else if (r.type === 'domain') s.domains.push(r)
    else if (r.type === 'file_name') s.files.push(r)
  }
  return s
}
export const iocFor = (s: IocSets, ip: string): ActiveIoc | null => s.ips.get(ip)?.[0] ?? s.cidrs.find((x) => cidrContainsIp(x.c, ip))?.ioc ?? null

export interface IocIpRow {
  ioc_ip: string; host_ip: string; dir: Direction; act: 'allowed' | 'denied'; events: number; sessions: number; bytes_sent: number; bytes_recv: number
  first_seen: number; last_seen: number; port_count: number; ports: number[]; proto: string; rules: string[]; apps: string[]; firewalls: string[]
}
/** Sessions where either end is a listed address. `host_ip` is the OTHER end: for inbound traffic the translated (real) server address when the firewall logged one. */
export async function queryIocIpRows(s: IocSets, w: Window, extraWhere = ''): Promise<{ rows: IocIpRow[]; sql: string }> {
  const ips = [...s.ips.keys()]
  const cidrs = s.cidrs.map((x) => x.text)
  const hit = (col: string) => [ips.length ? `${col} IN ${ipList(ips)}` : '0', cidrs.length ? inCidrs(col, cidrs) : '0'].join(' OR ')
  if (!ips.length && !cidrs.length) return { rows: [], sql: '' }
  const ww = winSql(w)
  const sql = `SELECT
      if(${hit('dst_ip')}, 'dst', 'src') AS m_side,
      if(m_side = 'dst', dst_ip, src_ip) AS ioc_ip,
      if(m_side = 'dst', src_ip, ${SERVER_ASSET}) AS host_ip,
      ${DIR} AS d_dir, if(${ALLOW}, 'allowed', 'denied') AS act,
      count() AS events, uniqExact(session_id) AS sessions, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_recv,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen,
      uniqExact(dst_port) AS port_count, topK(5)(dst_port) AS ports, topK(1)(protocol)[1] AS proto, topK(3)(rule_name) AS rules, topK(3)(application) AS apps, topK(3)(firewall_host) AS firewalls
    FROM ${TRAFFIC}
    WHERE ${ww.where} AND (${hit('src_ip')} OR ${hit('dst_ip')}) ${extraWhere}
    GROUP BY m_side, ioc_ip, host_ip, d_dir, act ORDER BY events DESC LIMIT 5000`
  const r = await query<any>(sql, ww.params, { heavy: true })
  return { sql, rows: r.rows.map((x) => ({ ...x, dir: x.d_dir, events: num(x.events), sessions: num(x.sessions), bytes_sent: num(x.bytes_sent), bytes_recv: num(x.bytes_recv), first_seen: num(x.first_seen), last_seen: num(x.last_seen), port_count: num(x.port_count), ports: (x.ports ?? []).map(Number) })) as IocIpRow[] }
}

/** Threat-log events involving listed addresses: attached to detections as the firewall's own opinion of the same traffic. */
export async function queryThreatForIps(ips: string[], w: Window): Promise<Map<string, { count: number; names: string[]; severities: string[]; last: number }>> {
  const out = new Map<string, { count: number; names: string[]; severities: string[]; last: number }>()
  if (!ips.length) return out
  const ww = winSql(w)
  const r = await query<any>(`SELECT if(dst_ip IN ${ipList(ips)}, dst_ip, src_ip) AS ioc_ip, count() AS n, topK(5)(threat_name) AS names, groupUniqArray(4)(severity) AS sev, toUnixTimestamp(max(event_time)) AS last
    FROM ${THREAT} WHERE ${ww.where} AND (src_ip IN ${ipList(ips)} OR dst_ip IN ${ipList(ips)}) GROUP BY ioc_ip LIMIT 2000`, ww.params, { heavy: true })
  for (const x of r.rows) out.set(x.ioc_ip, { count: num(x.n), names: (x.names ?? []).filter(Boolean), severities: x.sev ?? [], last: num(x.last) })
  return out
}

const LIMITS_NOTE = 'The NDR does not know who owns this address. A listed address can belong to shared infrastructure (cloud, CDN, hosting): a match is evidence to investigate, not proof about the traffic.'

export function iocIpDetections(rows: IocIpRow[], s: IocSets, ix: Index, params: Params, threat: Map<string, { count: number; names: string[]; severities: string[]; last: number }>, mode: 'add' | 'set' = 'add'): DetectionInput[] {
  const ignore = (params.ignore_hosts as string[]) ?? []
  const groups = new Map<string, IocIpRow[]>()
  for (const r of rows) {
    if (inAny(ignore, r.host_ip)) continue
    const k = `${r.ioc_ip}|${r.host_ip}|${r.dir}`
    const l = groups.get(k) ?? []; l.push(r); groups.set(k, l)
  }
  const out: DetectionInput[] = []
  for (const [, g] of groups) {
    const ioc = iocFor(s, g[0].ioc_ip)
    if (!ioc) continue
    const allowed = g.filter((x) => x.act === 'allowed').reduce((a, x) => a + x.events, 0), denied = g.filter((x) => x.act === 'denied').reduce((a, x) => a + x.events, 0)
    const host = hostInfoFor(ix, g[0].host_ip), dir = g[0].dir
    const sev = iocMatchSeverity({ direction: dir, allowed, denied, criticality: host.criticality ?? undefined, environment: host.env ?? undefined }, { critical_repeat: num(params.critical_repeat), repeat_denied_high: num(params.repeat_denied_high) })
    const first = Math.min(...g.map((x) => x.first_seen)), last = Math.max(...g.map((x) => x.last_seen))
    const ports = [...new Set(g.flatMap((x) => x.ports))].slice(0, 10)
    const th = threat.get(g[0].ioc_ip)
    out.push({
      dedupe_key: `ioc_ip_match|${g[0].host_ip}|${g[0].ioc_ip}|${dir}|${dayKey(last)}`, rule: 'ioc_ip_match', category: 'ioc_match', severity: sev.severity, confidence: 'exact_indicator',
      host_ip: g[0].host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality, peer_ip: g[0].ioc_ip, dst_port: g.flatMap((x) => x.ports)[0] ?? null, protocol: g[0].proto || null, direction: dir,
      action: allowed && denied ? 'mixed' : allowed ? 'allowed' : 'denied', ioc_id: ioc.id, indicator: ioc.normalized, advisories: ioc.sources, first_seen: first, last_seen: last, events: allowed + denied, bytes: g.reduce((a, x) => a + x.bytes_sent + x.bytes_recv, 0), window_sec: null,
      evidence: {
        observed: { allowed_sessions: allowed, denied_sessions: denied, ports, port_count: Math.max(...g.map((x) => x.port_count)), protocols: [...new Set(g.map((x) => x.proto).filter(Boolean))], rules: [...new Set(g.flatMap((x) => x.rules))].slice(0, 6), applications: [...new Set(g.flatMap((x) => x.apps))].slice(0, 6), firewalls: [...new Set(g.flatMap((x) => x.firewalls))].slice(0, 4),
          bytes_sent: g.reduce((a, x) => a + x.bytes_sent, 0), bytes_received: g.reduce((a, x) => a + x.bytes_recv, 0), direction: dir, firewall_threat_events: th ? { count: th.count, names: th.names, severities: th.severities } : null },
        indicator: { id: ioc.id, value: ioc.normalized, classification: ioc.classification, advisories: ioc.sources, review_status: ioc.review_status, expires_at: ioc.expires_at },
        severity_basis: sev.why, limitations: [LIMITS_NOTE, 'Firewall logs show the session, not its content.'], telemetry: 'traffic_logs',
      }, mode,
    })
  }
  return out
}

// ---- URL / domain / file-name matches in threat events
export interface UrlRow { src_ip: string; dst_ip: string; host_ip: string; dir: Direction; act: 'allowed' | 'denied'; match: string; events: number; first_seen: number; last_seen: number; names: string[]; urls: string[]; dst_port: number; severities: string[] }
export async function queryUrlRows(domains: string[], w: Window): Promise<UrlRow[]> {
  if (!domains.length) return []
  const ww = winSql(w)
  const re = `(?:^|[/@.])(${domains.map((d) => reEsc(d.toLowerCase())).join('|')})(?::[0-9]+)?(?:[/?#]|$)`
  const reLit = `'${re.replace(/'/g, "\\'")}'`
  const r = await query<any>(`SELECT src_ip, dst_ip, if(${DIR} = 'inbound', ${SERVER_ASSET}, src_ip) AS host_ip, ${DIR} AS d_dir, if(action IN ('alert','allow'), 'allowed', 'denied') AS act, extract(lower(url_or_filename), ${reLit}) AS m,
      count() AS events, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(3)(threat_name) AS names, topK(2)(url_or_filename) AS urls, topK(1)(dst_port)[1] AS dport, groupUniqArray(3)(severity) AS sev
    FROM ${THREAT} WHERE ${ww.where} AND url_or_filename != '' AND match(lower(url_or_filename), ${reLit}) GROUP BY src_ip, dst_ip, host_ip, d_dir, act, m ORDER BY events DESC LIMIT 2000`, ww.params, { heavy: true })
  return r.rows.map((x: any) => ({ src_ip: x.src_ip, dst_ip: x.dst_ip, host_ip: x.host_ip, dir: x.d_dir, act: x.act, match: x.m, events: num(x.events), first_seen: num(x.first_seen), last_seen: num(x.last_seen), names: x.names ?? [], urls: (x.urls ?? []).map((u: string) => u.slice(0, 200)), dst_port: num(x.dport), severities: x.sev ?? [] }))
}
export async function queryFileRows(names: string[], w: Window): Promise<UrlRow[]> {
  if (!names.length) return []
  const ww = winSql(w)
  const set = `(${names.map((n) => `'${n.toLowerCase().replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`).join(',')})`
  const r = await query<any>(`SELECT src_ip, dst_ip, if(${DIR} = 'inbound', ${SERVER_ASSET}, src_ip) AS host_ip, ${DIR} AS d_dir, if(action IN ('alert','allow'), 'allowed', 'denied') AS act, lower(extract(url_or_filename, '[^/\\\\\\\\]+$')) AS m,
      count() AS events, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(3)(threat_name) AS names, topK(2)(url_or_filename) AS urls, topK(1)(dst_port)[1] AS dport, groupUniqArray(3)(severity) AS sev
    FROM ${THREAT} WHERE ${ww.where} AND url_or_filename != '' AND lower(extract(url_or_filename, '[^/\\\\\\\\]+$')) IN ${set} GROUP BY src_ip, dst_ip, host_ip, d_dir, act, m ORDER BY events DESC LIMIT 2000`, ww.params, { heavy: true })
  return r.rows.map((x: any) => ({ src_ip: x.src_ip, dst_ip: x.dst_ip, host_ip: x.host_ip, dir: x.d_dir, act: x.act, match: x.m, events: num(x.events), first_seen: num(x.first_seen), last_seen: num(x.last_seen), names: x.names ?? [], urls: (x.urls ?? []).map((u: string) => u.slice(0, 200)), dst_port: num(x.dport), severities: x.sev ?? [] }))
}

export function urlDetections(rows: UrlRow[], iocs: ActiveIoc[], kind: 'domain' | 'file', ix: Index, params: Params, mode: 'add' | 'set' = 'add'): DetectionInput[] {
  const by = new Map(iocs.map((i) => [i.normalized, i]))
  const ignore = (params.ignore_hosts as string[]) ?? []
  const out: DetectionInput[] = []
  for (const r of rows) {
    const ioc = by.get(kind === 'domain' ? r.match.replace(/^www\./, '') : r.match) ?? by.get(r.match)
    if (!ioc || inAny(ignore, r.host_ip)) continue
    const host = hostInfoFor(ix, r.host_ip)
    const rule = kind === 'domain' ? 'ioc_url_match' : 'ioc_filename_match'
    const severity: Severity = kind === 'file' ? 'low' : r.act === 'allowed' ? 'high' : 'medium'
    out.push({
      dedupe_key: `${rule}|${r.host_ip}|${ioc.normalized}|${r.dir}|${dayKey(r.last_seen)}`, rule, category: 'ioc_match', severity, confidence: kind === 'file' ? 'weak' : 'exact_indicator',
      host_ip: r.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality, peer_ip: r.dst_ip, dst_port: r.dst_port || null, protocol: null, direction: r.dir, action: r.act,
      ioc_id: ioc.id, indicator: ioc.normalized, advisories: ioc.sources, first_seen: r.first_seen, last_seen: r.last_seen, events: r.events, bytes: null, window_sec: null,
      evidence: { observed: { matched_text: r.match, urls: r.urls, threat_names: r.names, firewall_severities: r.severities, action: r.act }, indicator: { id: ioc.id, value: ioc.normalized, classification: ioc.classification, advisories: ioc.sources, review_status: ioc.review_status },
        limitations: kind === 'file' ? ['A file name alone is a weak indicator; it needs a hash or endpoint evidence to mean anything.', 'The threat log is the only place a name appears.'] : ['Only URLs the firewall itself logged in a threat event are visible: this is partial coverage, there is no DNS or SNI telemetry.', LIMITS_NOTE],
        telemetry: 'threat_logs.url_or_filename' }, mode,
    })
  }
  return out
}

// ---------------------------------------------------------------- 2. behavioural rules (event-time windows, REPLACE semantics)
const OUTBOUND = `(${DIR}) = 'outbound'`

async function pairDaysBaseline(pairs: [string, string][], ports: number[] | null, w: { from: number; to: number }, minPerDay: number): Promise<Map<string, number>> {
  const out = new Map<string, number>()
  if (!pairs.length) return out
  for (let i = 0; i < pairs.length; i += 200) {
    const part = pairs.slice(i, i + 200)
    const r = await query<any>(`SELECT src_ip, dst_ip, countIf(n >= {minpd:UInt32}) AS days FROM (
        SELECT src_ip, dst_ip, toDate(event_time, 'UTC') AS d, count() AS n FROM ${TRAFFIC}
        WHERE event_time >= toDateTime({bf:UInt32}, 'UTC') AND event_time < toDateTime({bt:UInt32}, 'UTC') AND (src_ip, dst_ip) IN ${pairList(part)} ${ports ? `AND dst_port IN ${portList(ports)}` : ''} AND ${OUTBOUND}
        GROUP BY src_ip, dst_ip, d) GROUP BY src_ip, dst_ip`, { bf: w.from, bt: w.to, minpd: Math.max(1, minPerDay) }, { heavy: true })
    for (const x of r.rows) out.set(`${x.src_ip}|${x.dst_ip}`, num(x.days))
  }
  return out
}

export interface BehaviorCtx { nowSec: number; ix: Index; telemetry: Telemetry; rules: Map<string, RuleState> }
type RuleFn = (st: RuleState, c: BehaviorCtx) => Promise<{ status: RuleStatus; detail: string; out: DetectionInput[] }>

const baseline = (st: RuleState, c: BehaviorCtx, days = num(st.params.baseline_days)) => ({ from: c.nowSec - days * 86400, spanHours: c.telemetry.span_hours ?? 0 })

/** Advisory 5.1 beaconing logic on firewall flow data. */
export const ruleBeacon: RuleFn = async (st, c) => {
  const P = st.params, ports = P.ports as number[], bucket = num(P.bucket_sec)
  const from = Math.floor((c.nowSec - bucket * 2) / bucket) * bucket, to = c.nowSec + 1
  const ignoreD = P.ignore_destinations as string[], ignoreH = P.ignore_hosts as string[]
  const r = await query<any>(`SELECT src_ip AS host_ip, toUnixTimestamp(toStartOfInterval(event_time, INTERVAL {b:UInt32} SECOND, 'UTC')) AS bucket, count() AS conns, uniqExact(dst_ip) AS targets, countIf(${ALLOW}) AS allowed, countIf(NOT (${ALLOW})) AS denied,
      groupUniqArray(6)(dst_ip) AS dsts, topK(3)(dst_port) AS ports, sum(bytes_sent) AS bs, sum(bytes_received) AS br, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(2)(rule_name) AS rules
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND dst_port IN ${portList(ports)} AND ${OUTBOUND}
    GROUP BY host_ip, bucket HAVING conns >= {minc:UInt32} AND targets <= {maxt:UInt32} ORDER BY conns DESC LIMIT 500`, { b: bucket, from, to, minc: num(P.min_count), maxt: num(P.max_targets) }, { heavy: true })
  const cands = r.rows.filter((x: any) => !inAny(ignoreH, x.host_ip) && !(x.dsts as string[]).every((d) => inAny(ignoreD, d)))
  if (!cands.length) return { status: 'ok', detail: 'no host reached the beaconing thresholds in the window', out: [] }
  const pairs: [string, string][] = cands.flatMap((x: any) => (x.dsts as string[]).map((d) => [x.host_ip, d] as [string, string]))
  const days = await pairDaysBaseline(pairs, ports, { from: c.nowSec - num(P.baseline_days) * 86400, to: from }, Math.max(3, Math.floor(num(P.min_count) / 2)))
  // regularity for the single-destination groups (bounded: ten largest)
  const reg = new Map<string, ReturnType<typeof regularity>>()
  for (const x of cands.filter((y: any) => y.targets === 1).slice(0, 10)) {
    const t = await query<any>(`SELECT groupArray(toUnixTimestamp(start_time)) AS ts FROM (SELECT start_time FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND src_ip = {h:String} AND dst_ip = {d:String} AND dst_port IN ${portList(ports)} ORDER BY start_time LIMIT 1000)`,
      { from: num(x.bucket), to: num(x.bucket) + bucket, h: x.host_ip, d: x.dsts[0] }, { heavy: true })
    reg.set(`${x.host_ip}|${num(x.bucket)}`, regularity((t.rows[0]?.ts ?? []).map(Number), num(P.regularity_max_cv)))
  }
  const out: DetectionInput[] = []
  for (const x of cands) {
    const est = Math.max(0, ...(x.dsts as string[]).map((d) => days.get(`${x.host_ip}|${d}`) ?? 0))
    const v = beaconVerdict({ count: num(x.conns), targets: num(x.targets), allowed: num(x.allowed), denied: num(x.denied), establishedDays: est }, { min_count: num(P.min_count), max_targets: num(P.max_targets), critical_count: num(P.critical_count), established_days: num(P.established_days) })
    if (!v.severity) continue
    const host = hostInfoFor(c.ix, x.host_ip), rg = reg.get(`${x.host_ip}|${num(x.bucket)}`) ?? null
    out.push({
      dedupe_key: `c2_beacon_port|${x.host_ip}|${(x.dsts as string[]).slice().sort().join(',')}|${num(x.bucket)}`, rule: 'c2_beacon_port', category: 'c2', severity: v.severity, confidence: 'behavioral',
      host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality, peer_ip: x.dsts[0] ?? null, dst_port: num(x.ports?.[0]) || null, protocol: null, direction: 'outbound', action: num(x.allowed) && num(x.denied) ? 'mixed' : num(x.allowed) ? 'allowed' : 'denied',
      ioc_id: null, indicator: null, advisories: ['CSIRT-FIN-261830103401-ADD1'], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.conns), bytes: num(x.bs) + num(x.br), window_sec: bucket,
      evidence: { observed: { connections: num(x.conns), distinct_destinations: num(x.targets), destinations: x.dsts, ports: x.ports, allowed: num(x.allowed), denied: num(x.denied), window_start: num(x.bucket), window_sec: bucket, rules: x.rules, bytes_sent: num(x.bs), bytes_received: num(x.br), periodicity: rg },
        established_days: est, verdict: v.why, thresholds: { min_count: P.min_count, max_targets: P.max_targets, critical_count: P.critical_count },
        limitations: ['Firewall flow data only: no HTTP headers, URIs, payload markers or TLS fingerprints, so this shows a connection pattern, not the implant.', 'Legitimate development or administrative services also use these ports; check the destination before acting.', 'Address ownership (cloud, CDN) was not used.'], telemetry: 'traffic_logs' }, mode: 'set',
    })
  }
  return { status: 'ok', detail: `${cands.length} candidate window(s), ${out.length} above the advisory thresholds`, out }
}

export const ruleRepeated: RuleFn = async (st, c) => {
  const P = st.params, bucket = num(P.bucket_sec)
  // ports the beaconing rule already watches are its job: the same traffic must not be reported twice as if it were two signals
  const beacon = c.rules.get('c2_beacon_port')
  const common = [...new Set([...(P.common_ports as number[]), ...(beacon?.enabled ? (beacon.params.ports as number[]) : [])])]
  if ((c.telemetry.span_hours ?? 0) < 12) return { status: 'insufficient_baseline', detail: `only ${c.telemetry.span_hours ?? 0} h of traffic history exists; 12 h are needed to know what is established`, out: [] }
  const from = Math.floor((c.nowSec - bucket * 2) / bucket) * bucket
  const r = await query<any>(`SELECT src_ip AS host_ip, dst_ip, dst_port, toUnixTimestamp(toStartOfInterval(event_time, INTERVAL {b:UInt32} SECOND, 'UTC')) AS bucket, count() AS n, countIf(${ALLOW}) AS allowed, sum(bytes_sent) AS bs, sum(bytes_received) AS br,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(1)(protocol)[1] AS proto
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND ${OUTBOUND} ${common.length ? `AND dst_port NOT IN ${portList(common)}` : ''}
    GROUP BY host_ip, dst_ip, dst_port, bucket HAVING n >= {minc:UInt32} ORDER BY n DESC LIMIT 300`, { b: bucket, from, to: c.nowSec + 1, minc: num(P.min_count) }, { heavy: true })
  const ignoreD = P.ignore_destinations as string[], ignoreH = P.ignore_hosts as string[]
  const cands = r.rows.filter((x: any) => !inAny(ignoreH, x.host_ip) && !inAny(ignoreD, x.dst_ip))
  if (!cands.length) return { status: 'ok', detail: 'no repeated pattern in the window', out: [] }
  const days = await pairDaysBaseline(cands.map((x: any) => [x.host_ip, x.dst_ip] as [string, string]), null, { from: c.nowSec - num(P.baseline_days) * 86400, to: from }, Math.max(3, Math.floor(num(P.min_count) / 2)))
  const out: DetectionInput[] = []
  for (const x of cands) {
    const est = days.get(`${x.host_ip}|${x.dst_ip}`) ?? 0
    if (est >= num(P.established_days)) continue
    const host = hostInfoFor(c.ix, x.host_ip)
    const sev: Severity = num(x.allowed) === 0 ? 'low' : host.criticality === 'critical' || host.env === 'production' ? 'high' : 'medium'
    out.push({
      dedupe_key: `outbound_repeated|${x.host_ip}|${x.dst_ip}|${x.dst_port}|${num(x.bucket)}`, rule: 'outbound_repeated', category: 'outbound', severity: sev, confidence: 'behavioral',
      host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality, peer_ip: x.dst_ip, dst_port: num(x.dst_port), protocol: x.proto || null, direction: 'outbound', action: num(x.allowed) === num(x.n) ? 'allowed' : num(x.allowed) ? 'mixed' : 'denied',
      ioc_id: null, indicator: null, advisories: [], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: num(x.bs) + num(x.br), window_sec: bucket,
      evidence: { observed: { sessions: num(x.n), allowed: num(x.allowed), port: num(x.dst_port), window_start: num(x.bucket), window_sec: bucket, earlier_days_at_this_scale: est }, verdict: `${num(x.n)} sessions to one destination and port in ${bucket} s; the pair was not established on ${num(P.established_days)}+ earlier days`,
        limitations: ['A new legitimate integration looks the same: confirm with the server owner.', 'Address ownership was not used.'], telemetry: 'traffic_logs' }, mode: 'set',
    })
  }
  return { status: 'ok', detail: `${cands.length} candidate(s), ${out.length} not established`, out }
}

export const ruleUnusualPort: RuleFn = async (st, c) => {
  const P = st.params, look = num(P.lookback_sec), common = P.common_ports as number[]
  const b = baseline(st, c)
  if (b.spanHours < 24) return { status: 'insufficient_baseline', detail: `only ${b.spanHours} h of history; 24 h are needed to know which ports a host normally uses`, out: [] }
  const from = Math.floor((c.nowSec - look) / 300) * 300
  const r = await query<any>(`SELECT src_ip AS host_ip, dst_port, count() AS n, uniqExact(dst_ip) AS dsts, groupUniqArray(4)(dst_ip) AS dlist, sum(bytes_sent) AS bs, sum(bytes_received) AS br, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(1)(protocol)[1] AS proto
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND ${OUTBOUND} AND ${ALLOW} AND dst_port <= {maxp:UInt32} ${common.length ? `AND dst_port NOT IN ${portList(common)}` : ''}
    GROUP BY host_ip, dst_port HAVING n >= {mins:UInt32} ORDER BY n DESC LIMIT 400`, { from, to: c.nowSec + 1, maxp: num(P.max_port), mins: num(P.min_sessions) }, { heavy: true })
  const ignoreD = P.ignore_destinations as string[], ignoreH = P.ignore_hosts as string[]
  const cands = r.rows.filter((x: any) => !inAny(ignoreH, x.host_ip) && !(x.dlist as string[]).every((d) => inAny(ignoreD, d)))
  if (!cands.length) return { status: 'ok', detail: 'no host used an unusual port in the window', out: [] }
  const seen = new Set<string>()
  for (let i = 0; i < cands.length; i += 200) {
    const part: [string, number][] = cands.slice(i, i + 200).map((x: any) => [x.host_ip, num(x.dst_port)])
    const q2 = await query<any>(`SELECT DISTINCT src_ip, dst_port FROM ${TRAFFIC} WHERE event_time >= toDateTime({bf:UInt32}, 'UTC') AND event_time < toDateTime({bt:UInt32}, 'UTC') AND (src_ip, dst_port) IN ${tupleList(part)} AND ${OUTBOUND} AND ${ALLOW}`, { bf: b.from, bt: from }, { heavy: true })
    for (const x of q2.rows) seen.add(`${x.src_ip}|${x.dst_port}`)
  }
  const out: DetectionInput[] = []
  for (const x of cands) {
    if (seen.has(`${x.host_ip}|${num(x.dst_port)}`)) continue
    const host = hostInfoFor(c.ix, x.host_ip)
    const sev: Severity = host.criticality === 'critical' || host.criticality === 'high' || host.env === 'production' ? 'medium' : 'low'
    out.push({
      dedupe_key: `unusual_port_outbound|${x.host_ip}|${num(x.dst_port)}|${dayKey(num(x.last_seen))}`, rule: 'unusual_port_outbound', category: 'outbound', severity: sev, confidence: 'behavioral',
      host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality, peer_ip: x.dlist[0] ?? null, dst_port: num(x.dst_port), protocol: x.proto || null, direction: 'outbound', action: 'allowed',
      ioc_id: null, indicator: null, advisories: [], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: num(x.bs) + num(x.br), window_sec: look,
      evidence: { observed: { sessions: num(x.n), port: num(x.dst_port), distinct_destinations: num(x.dsts), destinations: x.dlist, baseline_hours: b.spanHours }, verdict: `the host sent ${num(x.n)} allowed session(s) to external port ${num(x.dst_port)}, which it did not use in the ${num(P.baseline_days)}-day baseline`,
        limitations: ['The baseline is only as long as the retained firewall history.', 'Address ownership was not used.'], telemetry: 'traffic_logs' }, mode: 'set',
    })
  }
  return { status: 'ok', detail: `${cands.length} candidate(s), ${out.length} on a port the host did not use before`, out }
}

export const ruleNewDestination: RuleFn = async (st, c) => {
  const P = st.params
  const hosts = [...c.ix.byIp.entries()].filter(([ip, l]) => !ip.includes(':') && l.some((x) => x.kind === 'host' && (x.asset.environment === 'production' || x.asset.criticality === 'critical' || x.asset.criticality === 'high'))).map(([ip]) => ip)
  if (!c.ix.size || !hosts.length) return { status: 'not_configured', detail: 'the server inventory has no production or high-criticality servers with addresses; import it on the Servers page', out: [] }
  const b = baseline(st, c)
  if (b.spanHours < 24) return { status: 'insufficient_baseline', detail: `only ${b.spanHours} h of history; 24 h are needed`, out: [] }
  const look = num(P.lookback_sec), from = Math.floor((c.nowSec - look) / 300) * 300
  const r = await query<any>(`SELECT src_ip AS host_ip, dst_ip, count() AS n, topK(3)(dst_port) AS ports, sum(bytes_sent) AS bs, sum(bytes_received) AS br, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(1)(protocol)[1] AS proto
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND src_ip IN ${ipList(hosts)} AND ${OUTBOUND} AND ${ALLOW}
    GROUP BY host_ip, dst_ip HAVING n >= {mins:UInt32} ORDER BY n DESC LIMIT 400`, { from, to: c.nowSec + 1, mins: num(P.min_sessions) }, { heavy: true })
  const ignoreD = P.ignore_destinations as string[], ignoreH = P.ignore_hosts as string[]
  const cands = r.rows.filter((x: any) => !inAny(ignoreH, x.host_ip) && !inAny(ignoreD, x.dst_ip))
  if (!cands.length) return { status: 'ok', detail: 'no new external destination in the window', out: [] }
  const seen = new Set<string>()
  for (let i = 0; i < cands.length; i += 200) {
    const part: [string, string][] = cands.slice(i, i + 200).map((x: any) => [x.host_ip, x.dst_ip])
    const q2 = await query<any>(`SELECT DISTINCT src_ip, dst_ip FROM ${TRAFFIC} WHERE event_time >= toDateTime({bf:UInt32}, 'UTC') AND event_time < toDateTime({bt:UInt32}, 'UTC') AND (src_ip, dst_ip) IN ${pairList(part)} AND ${OUTBOUND} AND ${ALLOW}`, { bf: b.from, bt: from }, { heavy: true })
    for (const x of q2.rows) seen.add(`${x.src_ip}|${x.dst_ip}`)
  }
  const fresh = cands.filter((x: any) => !seen.has(`${x.host_ip}|${x.dst_ip}`)).slice(0, num(P.max_per_run))
  const out: DetectionInput[] = fresh.map((x: any) => {
    const host = hostInfoFor(c.ix, x.host_ip)
    return {
      dedupe_key: `new_destination_server|${x.host_ip}|${x.dst_ip}|${dayKey(num(x.last_seen))}`, rule: 'new_destination_server', category: 'outbound', severity: 'low' as Severity, confidence: 'behavioral' as const,
      host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality, peer_ip: x.dst_ip, dst_port: num(x.ports?.[0]) || null, protocol: x.proto || null, direction: 'outbound', action: 'allowed',
      ioc_id: null, indicator: null, advisories: [], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: num(x.bs) + num(x.br), window_sec: look,
      evidence: { observed: { sessions: num(x.n), ports: x.ports, baseline_hours: b.spanHours }, verdict: `${host.name ?? x.host_ip} (${host.env ?? 'unknown environment'}, criticality ${host.criticality ?? 'unknown'}) contacted an external address it had not contacted in the baseline`,
        limitations: ['Software updates, licence checks and new integrations also create new destinations.', 'Address ownership was not used.'], telemetry: 'traffic_logs + server inventory' }, mode: 'set' as const,
    }
  })
  return { status: 'ok', detail: `${cands.length} candidate(s), ${out.length} never seen in the baseline`, out }
}

export const ruleVolume: RuleFn = async (st, c) => {
  const P = st.params
  const b = baseline(st, c)
  const hourFrom = c.nowSec - 3600
  const r = await query<any>(`SELECT src_ip AS host_ip, sum(bytes_sent) AS bs, count() AS n, uniqExact(dst_ip) AS dsts, topK(3)(dst_ip) AS top FROM ${TRAFFIC}
    WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND ${OUTBOUND} GROUP BY host_ip HAVING bs >= {minb:UInt64} ORDER BY bs DESC LIMIT 100`, { from: hourFrom, to: c.nowSec + 1, minb: num(P.min_bytes) }, { heavy: true })
  const ignoreH = P.ignore_hosts as string[]
  const cands = r.rows.filter((x: any) => !inAny(ignoreH, x.host_ip))
  if (!cands.length) return { status: 'ok', detail: `no host sent ${num(P.min_bytes)} bytes outbound in the last hour`, out: [] }
  const hist = new Map<string, number[]>()
  const q2 = await query<any>(`SELECT src_ip AS host_ip, toStartOfHour(event_time, 'UTC') AS h, sum(bytes_sent) AS bs FROM ${TRAFFIC} WHERE event_time >= toDateTime({bf:UInt32}, 'UTC') AND event_time < toDateTime({bt:UInt32}, 'UTC') AND src_ip IN ${ipList(cands.map((x: any) => x.host_ip))} AND ${OUTBOUND} GROUP BY host_ip, h`, { bf: b.from, bt: hourFrom }, { heavy: true })
  for (const x of q2.rows) { const l = hist.get(x.host_ip) ?? []; l.push(num(x.bs)); hist.set(x.host_ip, l) }
  const out: DetectionInput[] = []
  let insufficient = 0
  for (const x of cands) {
    const v = volumeVerdict(num(x.bs), hist.get(x.host_ip) ?? [], { min_bytes: num(P.min_bytes), factor: num(P.factor), min_baseline_hours: num(P.min_baseline_hours) })
    if (v.status === 'insufficient_baseline') insufficient++
    if (!v.anomaly || !v.severity) continue
    const host = hostInfoFor(c.ix, x.host_ip)
    out.push({
      dedupe_key: `outbound_volume_spike|${x.host_ip}|${dayKey(c.nowSec)}|${Math.floor(c.nowSec / 3600)}`, rule: 'outbound_volume_spike', category: 'behavior', severity: v.severity, confidence: 'behavioral',
      host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality, peer_ip: x.top?.[0] ?? null, dst_port: null, protocol: null, direction: 'outbound', action: null,
      ioc_id: null, indicator: null, advisories: [], first_seen: hourFrom, last_seen: c.nowSec, events: num(x.n), bytes: num(x.bs), window_sec: 3600,
      evidence: { observed: { bytes_sent_last_hour: num(x.bs), sessions: num(x.n), distinct_destinations: num(x.dsts), top_destinations: x.top, baseline_median_bytes_per_hour: v.baseline_median, baseline_hours: v.baseline_hours, ratio: v.ratio }, verdict: v.why,
        limitations: ['Backups, deployments and software distribution also create large transfers: this is a volume fact, not proof of exfiltration.', 'Firewall logs do not show what was sent.'], telemetry: 'traffic_logs' }, mode: 'set',
    })
  }
  return { status: insufficient && !out.length && insufficient === cands.length ? 'insufficient_baseline' : 'ok', detail: `${cands.length} host(s) above the minimum, ${out.length} anomalous${insufficient ? `, ${insufficient} without enough baseline` : ''}`, out }
}

export const ruleDenied: RuleFn = async (st, c) => {
  const P = st.params, bucket = num(P.bucket_sec)
  const from = Math.floor((c.nowSec - bucket * 2) / bucket) * bucket
  const out: DetectionInput[] = []
  const ob = await query<any>(`SELECT src_ip AS host_ip, dst_ip, toUnixTimestamp(toStartOfInterval(event_time, INTERVAL {b:UInt32} SECOND, 'UTC')) AS bucket, count() AS n, topK(3)(dst_port) AS ports, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(2)(rule_name) AS rules
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND ${OUTBOUND} AND NOT (${ALLOW}) ${(P.ignore_ports as number[]).length ? `AND dst_port NOT IN ${portList(P.ignore_ports as number[])}` : ''} GROUP BY host_ip, dst_ip, bucket HAVING n >= {minc:UInt32} ORDER BY n DESC LIMIT 200`, { b: bucket, from, to: c.nowSec + 1, minc: num(P.outbound_min) }, { heavy: true })
  const ignoreD = P.ignore_destinations as string[], ignoreH = P.ignore_hosts as string[]
  for (const x of ob.rows.filter((y: any) => !inAny(ignoreH, y.host_ip) && !inAny(ignoreD, y.dst_ip))) {
    const host = hostInfoFor(c.ix, x.host_ip)
    out.push({ dedupe_key: `repeated_denied|out|${x.host_ip}|${x.dst_ip}|${num(x.bucket)}`, rule: 'repeated_denied', category: 'outbound', severity: 'medium', confidence: 'behavioral', host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality,
      peer_ip: x.dst_ip, dst_port: num(x.ports?.[0]) || null, protocol: null, direction: 'outbound', action: 'denied', ioc_id: null, indicator: null, advisories: [], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: null, window_sec: bucket,
      evidence: { observed: { denied_sessions: num(x.n), ports: x.ports, rules: x.rules, window_start: num(x.bucket) }, verdict: `${num(x.n)} outbound sessions to one destination were refused by the firewall in ${bucket} s: the host keeps trying`, limitations: ['A refused session was blocked: this shows an attempt, not a compromise.'], telemetry: 'traffic_logs' }, mode: 'set' })
  }
  const ib = await query<any>(`SELECT src_ip AS peer_ip, toUnixTimestamp(toStartOfInterval(event_time, INTERVAL {b:UInt32} SECOND, 'UTC')) AS bucket, count() AS n, uniqExact(${SERVER_ASSET}) AS targets, topK(1)(${SERVER_ASSET})[1] AS top_host, topK(5)(dst_port) AS ports, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND (${DIR}) = 'inbound' AND NOT (${ALLOW}) GROUP BY peer_ip, bucket HAVING n >= {minc:UInt32} ORDER BY n DESC LIMIT 200`, { b: bucket, from, to: c.nowSec + 1, minc: num(P.inbound_min) }, { heavy: true })
  for (const x of ib.rows) {
    const host = num(x.targets) === 1 ? hostInfoFor(c.ix, x.top_host) : { name: null, env: null, criticality: null }
    out.push({ dedupe_key: `repeated_denied|in|${x.peer_ip}|${num(x.bucket)}`, rule: 'repeated_denied', category: 'outbound', severity: 'low', confidence: 'behavioral', host_ip: num(x.targets) === 1 ? x.top_host : null, host_name: host.name, host_env: host.env, host_criticality: host.criticality,
      peer_ip: x.peer_ip, dst_port: num(x.ports?.[0]) || null, protocol: null, direction: 'inbound', action: 'denied', ioc_id: null, indicator: null, advisories: [], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: null, window_sec: bucket,
      evidence: { observed: { denied_sessions: num(x.n), targets: num(x.targets), ports: x.ports, window_start: num(x.bucket) }, verdict: `${num(x.n)} inbound sessions from one external source were refused in ${bucket} s (${num(x.targets)} internal target(s)): scanning or brute forcing that the firewall stopped`, limitations: ['Refused traffic was blocked. This is background pressure, not a compromise.'], telemetry: 'traffic_logs' }, mode: 'set' })
  }
  return { status: 'ok', detail: `${ob.rows.length} outbound and ${ib.rows.length} inbound denied groups above threshold`, out }
}

let p99Cache: { at: number; key: string; v: number | null } | null = null
export const ruleApiRate: RuleFn = async (st, c) => {
  const P = st.params, bucket = num(P.bucket_sec), svc = P.ports as number[], ignore = P.ignore_sources as string[]
  const from = Math.floor((c.nowSec - bucket * 2) / bucket) * bucket
  const r = await query<any>(`SELECT src_ip AS peer_ip, toUnixTimestamp(toStartOfInterval(event_time, INTERVAL {b:UInt32} SECOND, 'UTC')) AS bucket, count() AS n, uniqExact(${SERVER_ASSET}) AS targets, topK(1)(${SERVER_ASSET})[1] AS top_host, topK(3)(dst_port) AS ports, uniqExact(src_port) AS src_ports, sum(bytes_sent) AS bs, sum(bytes_received) AS br, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND (${DIR}) = 'inbound' AND ${ALLOW} AND dst_port IN ${portList(svc)} GROUP BY peer_ip, bucket HAVING n >= {mins:UInt32} ORDER BY n DESC LIMIT 100`, { b: bucket, from, to: c.nowSec + 1, mins: num(P.min_sessions) }, { heavy: true })
  const cands = r.rows.filter((x: any) => !inAny(ignore, x.peer_ip))
  if (!cands.length) return { status: 'ok', detail: 'no external source reached the absolute session floor', out: [] }
  const key = `${bucket}|${svc.join(',')}|${num(P.baseline_days)}`
  let p99: number | null = null
  if (p99Cache && p99Cache.key === key && c.nowSec - p99Cache.at < 1800) p99 = p99Cache.v
  else {
    const b = baseline(st, c)
    if (b.spanHours >= 12) {
      const q = await query<any>(`SELECT quantile(0.99)(n) AS p99 FROM (SELECT src_ip, toStartOfInterval(event_time, INTERVAL {b:UInt32} SECOND, 'UTC') AS bk, count() AS n FROM ${TRAFFIC}
        WHERE event_time >= toDateTime({bf:UInt32}, 'UTC') AND event_time < toDateTime({bt:UInt32}, 'UTC') AND (${DIR}) = 'inbound' AND ${ALLOW} AND dst_port IN ${portList(svc)} GROUP BY src_ip, bk)`, { b: bucket, bf: b.from, bt: from }, { heavy: true })
      p99 = q.rows[0]?.p99 != null && Number.isFinite(Number(q.rows[0].p99)) ? Number(q.rows[0].p99) : null
    }
    p99Cache = { at: c.nowSec, key, v: p99 }
  }
  const out: DetectionInput[] = []
  for (const x of cands) {
    const v = apiRateVerdict(num(x.n), p99, { min_sessions: num(P.min_sessions), factor: num(P.factor) })
    if (!v.anomaly) continue
    const host = num(x.targets) === 1 ? hostInfoFor(c.ix, x.top_host) : { name: null, env: null, criticality: null }
    // one busy source is often a shared address (mobile-carrier or office NAT): medium unless it is far beyond both the absolute floor and the busiest ordinary source
    const severe = num(x.n) >= 3 * num(P.min_sessions) && (p99 == null || num(x.n) >= 2 * num(P.factor) * p99)
    out.push({ dedupe_key: `api_abuse_rate|${x.peer_ip}|${num(x.bucket)}`, rule: 'api_abuse_rate', category: 'api_abuse', severity: severe ? 'high' : 'medium', confidence: 'behavioral', host_ip: num(x.targets) === 1 ? x.top_host : null, host_name: host.name, host_env: host.env, host_criticality: host.criticality,
      peer_ip: x.peer_ip, dst_port: num(x.ports?.[0]) || null, protocol: null, direction: 'inbound', action: 'allowed', ioc_id: null, indicator: null, advisories: ['CSIRT-FIN-261830103401'], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: num(x.bs) + num(x.br), window_sec: bucket,
      evidence: { observed: { sessions: num(x.n), targets: num(x.targets), service_ports: x.ports, distinct_source_ports: num(x.src_ports), baseline_p99_per_source: p99, window_start: num(x.bucket) }, verdict: v.why,
        limitations: ['Network-level proxy only: the firewall does not log endpoints, tokens, payloads or transactions, so this cannot say what was called or whether a transaction was fraudulent.', 'Partner gateways, monitoring and CDN egress can send many sessions: add them to the ignore list after checking.'], telemetry: 'traffic_logs' }, mode: 'set' })
  }
  return { status: 'ok', detail: `${cands.length} source(s) above the floor, ${out.length} abnormal against the baseline${p99 == null ? ' (no baseline of per-source counts yet)' : ''}`, out }
}

export const rulePaymentEgress: RuleFn = async (st, c) => {
  const P = st.params, watch = P.watch_hosts as string[], allowed = P.allowed_destinations as string[]
  if (!watch.length || !allowed.length) return { status: 'not_configured', detail: 'both the payment/application host list and the allowed-destination list must be set; the platform cannot guess which endpoints your servers should reach', out: [] }
  const look = num(P.lookback_sec), from = Math.floor((c.nowSec - look) / 300) * 300
  const r = await query<any>(`SELECT src_ip AS host_ip, dst_ip, count() AS n, topK(3)(dst_port) AS ports, sum(bytes_sent) AS bs, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(1)(protocol)[1] AS proto
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND ${OUTBOUND} AND ${ALLOW} AND ${inCidrs('src_ip', watch)} AND NOT (${inCidrs('dst_ip', allowed)})
    GROUP BY host_ip, dst_ip HAVING n >= {mins:UInt32} ORDER BY n DESC LIMIT 200`, { from, to: c.nowSec + 1, mins: num(P.min_sessions) }, { heavy: true })
  const out: DetectionInput[] = r.rows.map((x: any) => {
    const host = hostInfoFor(c.ix, x.host_ip)
    return { dedupe_key: `payment_egress|${x.host_ip}|${x.dst_ip}|${dayKey(num(x.last_seen))}`, rule: 'payment_egress', category: 'api_abuse', severity: 'high' as Severity, confidence: 'policy' as const, host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality,
      peer_ip: x.dst_ip, dst_port: num(x.ports?.[0]) || null, protocol: x.proto || null, direction: 'outbound', action: 'allowed', ioc_id: null, indicator: null, advisories: ['CSIRT-FIN-261830103401'], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: num(x.bs), window_sec: look,
      evidence: { observed: { sessions: num(x.n), ports: x.ports }, verdict: `a configured payment/application host reached an external address that is not on the allowed list`, limitations: ['Only as accurate as the lists you configured.'], telemetry: 'traffic_logs' }, mode: 'set' as const }
  })
  return { status: 'ok', detail: `${out.length} off-list destination(s)`, out }
}

export const rulePaymentEndpoint: RuleFn = async (st, c) => {
  const P = st.params, ends = P.payment_endpoints as string[], srcs = P.allowed_sources as string[]
  if (!ends.length || !srcs.length) return { status: 'not_configured', detail: 'both the payment endpoint list and the allowed-source list must be set', out: [] }
  const look = num(P.lookback_sec), from = Math.floor((c.nowSec - look) / 300) * 300
  const r = await query<any>(`SELECT src_ip AS host_ip, dst_ip, count() AS n, topK(3)(dst_port) AS ports, countIf(${ALLOW}) AS allowed, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, topK(1)(protocol)[1] AS proto
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC') AND ${OUTBOUND} AND ${inCidrs('dst_ip', ends)} AND NOT (${inCidrs('src_ip', srcs)}) GROUP BY host_ip, dst_ip ORDER BY n DESC LIMIT 200`, { from, to: c.nowSec + 1 }, { heavy: true })
  const out: DetectionInput[] = r.rows.map((x: any) => {
    const host = hostInfoFor(c.ix, x.host_ip)
    return { dedupe_key: `payment_endpoint_access|${x.host_ip}|${x.dst_ip}|${dayKey(num(x.last_seen))}`, rule: 'payment_endpoint_access', category: 'api_abuse', severity: num(x.allowed) ? 'high' as Severity : 'medium' as Severity, confidence: 'policy' as const, host_ip: x.host_ip, host_name: host.name, host_env: host.env, host_criticality: host.criticality,
      peer_ip: x.dst_ip, dst_port: num(x.ports?.[0]) || null, protocol: x.proto || null, direction: 'outbound', action: num(x.allowed) ? 'allowed' : 'denied', ioc_id: null, indicator: null, advisories: ['CSIRT-FIN-261830103401'], first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.n), bytes: null, window_sec: look,
      evidence: { observed: { sessions: num(x.n), allowed_sessions: num(x.allowed), ports: x.ports }, verdict: 'a host that is not on the allowed-source list contacted a configured payment endpoint', limitations: ['Only as accurate as the lists you configured. The firewall cannot show what was requested.'], telemetry: 'traffic_logs' }, mode: 'set' as const }
  })
  return { status: 'ok', detail: `${out.length} unexpected caller(s)`, out }
}

export const BEHAVIOR_RULES: Record<string, RuleFn> = {
  c2_beacon_port: ruleBeacon, outbound_repeated: ruleRepeated, unusual_port_outbound: ruleUnusualPort, new_destination_server: ruleNewDestination,
  outbound_volume_spike: ruleVolume, repeated_denied: ruleDenied, api_abuse_rate: ruleApiRate, payment_egress: rulePaymentEgress, payment_endpoint_access: rulePaymentEndpoint,
}

// ---------------------------------------------------------------- 3. correlation (PostgreSQL only)
export async function correlationFindings(st: RuleState, ix: Index, nowSec: number): Promise<DetectionInput[]> {
  const P = st.params, from = nowSec - num(P.window_hours) * 3600
  const rows = await all<any>(`SELECT id, rule, severity, confidence, peer_ip, indicator, category, status, host_ip, host_name, host_env, host_criticality, first_seen, last_seen FROM ti_detections
    WHERE host_ip IS NOT NULL AND category <> 'correlation' AND status IN ('open','reviewing') AND severity <> 'informational' AND last_seen >= ? ORDER BY host_ip`, from)
  const byHost = new Map<string, any[]>()
  for (const r of rows) { const l = byHost.get(r.host_ip) ?? []; l.push(r); byHost.set(r.host_ip, l) }
  const out: DetectionInput[] = []
  for (const [host, list] of byHost) {
    const v = correlate(list, { min_kinds: num(P.min_kinds), min_iocs: num(P.min_iocs) })
    if (!v.correlated) continue
    const worst = list.reduce((m, x) => (sevRank(x.severity) > sevRank(m) ? x.severity : m), 'low') as Severity
    const info = hostInfoFor(ix, host)
    out.push({ dedupe_key: `multi_indicator_host|${host}|${dayKey(nowSec)}`, rule: 'multi_indicator_host', category: 'correlation', severity: worst === 'critical' ? 'critical' : 'high', confidence: 'behavioral', host_ip: host, host_name: info.name ?? list[0].host_name, host_env: info.env ?? list[0].host_env, host_criticality: info.criticality ?? list[0].host_criticality,
      peer_ip: null, dst_port: null, protocol: null, direction: null, action: null, ioc_id: null, indicator: null, advisories: [...new Set(list.flatMap((x: any) => x.advisories ?? []))], first_seen: Math.min(...list.map((x) => x.first_seen)), last_seen: Math.max(...list.map((x) => x.last_seen)), events: list.length, bytes: null, window_sec: num(P.window_hours) * 3600,
      evidence: { observed: { independent_rules: v.independent, distinct_indicators: v.indicators, finding_ids: list.map((x) => x.id).slice(0, 50) }, verdict: v.why, limitations: ['Correlation is of THIS module\'s findings. It shows several signals on one host, not a confirmed compromise: that needs an analyst verdict.'], telemetry: 'ti_detections' }, mode: 'set' })
  }
  return out
}

