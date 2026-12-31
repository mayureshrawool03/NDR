// Historical threat hunting over the telemetry ClickHouse ACTUALLY holds. The addendum asks for a 90-day retrospective search; this platform keeps only a few days of firewall flow
// data, so every hunt measures what exists first and reports the range really searched. A search that covered 3 days says 3 days, never "90 days: no matches".
// Queries run in event-time chunks (so ClickHouse prunes day partitions), under a time budget; a hunt that runs out of budget is reported as PARTIAL with the exact range it finished.
import { all, get, now, run } from '../auth/db.ts'
import { ApiError, query } from '../ch.ts'
import { loadIndex } from '../inventory/store.ts'
import { directionSql, SERVER_ASSET } from '../v4/direction.ts'
import { sevRank } from '../notify/policy.ts'
import { tiConfig } from './config.ts'
import { THREAT, TRAFFIC, hostInfoFor, iocFor, ipList, iocIpDetections, loadIocSets, queryFileRows, queryIocIpRows, queryUrlRows, urlDetections, type IocIpRow, type IocSets, type UrlRow } from './detect.ts'
import { beaconVerdict, median, num } from './analysis.ts'
import { upsertDetection } from './detStore.ts'
import { RULE, defaultsFor, validateParams } from './rules.ts'

export const HUNT_KINDS = ['ioc_ip', 'ioc_domain', 'ioc_filename', 'beaconing', 'unusual_ports', 'repeated_connections', 'volume'] as const
export type HuntKind = (typeof HUNT_KINDS)[number]
export const HUNT_INFO: Record<HuntKind, { label: string; telemetry: string; note: string }> = {
  ioc_ip: { label: 'Listed IP addresses and networks', telemetry: 'traffic_logs', note: 'Every active IP/network indicator against source and destination addresses.' },
  ioc_domain: { label: 'Listed domains in logged URLs', telemetry: 'threat_logs.url_or_filename', note: 'Partial: there is no DNS or SNI telemetry. Only URLs the firewall logged in a threat event can be searched.' },
  ioc_filename: { label: 'Listed file names in threat events', telemetry: 'threat_logs.url_or_filename', note: 'Weak indicator: a name alone proves nothing.' },
  beaconing: { label: 'Outbound beaconing (addendum thresholds)', telemetry: 'traffic_logs', note: '20+ connections to at most 2 destinations on the configured port within 10 minutes.' },
  unusual_ports: { label: 'Rare outbound ports', telemetry: 'traffic_logs', note: 'Allowed outbound sessions to registered ports that a host used on at most one day of the searched range.' },
  repeated_connections: { label: 'Repeated outbound connections', telemetry: 'traffic_logs', note: 'Many sessions to one external destination and port within 10 minutes, ordinary web ports excluded.' },
  volume: { label: 'Outbound volume spikes', telemetry: 'traffic_logs', note: 'Hours where a host sent far more than its own median hour over the searched range.' },
}
export const isHuntKind = (k: unknown): k is HuntKind => typeof k === 'string' && (HUNT_KINDS as readonly string[]).includes(k)

export interface Coverage { requested_days: number; requested_from: number; requested_to: number; oldest: number | null; newest: number | null; available_days: number | null; searched_from: number | null; searched_to: number | null; searched_days: number | null; complete: boolean; message: string }

/** What ClickHouse holds right now, from the part metadata (no table scan). */
export async function availableRange(): Promise<{ oldest: number | null; newest: number | null }> {
  const d = TRAFFIC.split('.')[0].replace(/`/g, ''), t = TRAFFIC.split('.')[1].replace(/`/g, '')
  const r = await query<any>(`SELECT toUnixTimestamp(min(min_time)) AS oldest, toUnixTimestamp(max(max_time)) AS newest FROM system.parts WHERE database = {d:String} AND table = {t:String} AND active`, { d, t })
  const o = num(r.rows[0]?.oldest) || null, n = num(r.rows[0]?.newest) || null
  return { oldest: o, newest: n }
}

export function planCoverage(days: number, nowSec: number, avail: { oldest: number | null; newest: number | null }): Coverage {
  const rf = nowSec - days * 86400, rt = nowSec
  if (!avail.oldest || !avail.newest) return { requested_days: days, requested_from: rf, requested_to: rt, oldest: null, newest: null, available_days: null, searched_from: null, searched_to: null, searched_days: null, complete: false, message: 'ClickHouse holds no traffic data, so nothing could be searched.' }
  const sf = Math.max(rf, avail.oldest), st = Math.min(rt, avail.newest + 1)
  const searchedDays = Math.max(0, (st - sf) / 86400), avDays = (avail.newest - avail.oldest) / 86400
  const complete = avail.oldest <= rf + 3600
  return { requested_days: days, requested_from: rf, requested_to: rt, oldest: avail.oldest, newest: avail.newest, available_days: Math.round(avDays * 100) / 100, searched_from: sf, searched_to: st, searched_days: Math.round(searchedDays * 100) / 100, complete,
    message: complete ? `The full ${days}-day range is available and was searched.` : `${days} days were requested but ClickHouse holds only ${Math.round(avDays * 10) / 10} day(s) of traffic (${new Date(avail.oldest * 1000).toISOString().slice(0, 16)}Z to ${new Date(avail.newest * 1000).toISOString().slice(0, 16)}Z). Only that range was searched: "no matches" applies to it alone, not to the ${days} days requested.` }
}

export const chunks = (from: number, to: number, size: number): [number, number][] => { const o: [number, number][] = []; for (let t = from; t < to; t += size) o.push([t, Math.min(to, t + size)]); return o }

export interface Group { key: string; label: string; events: number; hosts: string[]; peers: string[]; first_seen: number; last_seen: number; detail: Record<string, unknown> }
export interface KindResult { kind: HuntKind; label: string; status: 'completed' | 'partial' | 'skipped' | 'unsupported' | 'failed'; events: number; hosts: number; first_seen: number | null; last_seen: number | null; groups: Group[]; truncated: boolean; note: string; indicators_searched?: number; searched_to: number | null; ms: number }

const merge = <T extends { events: number; first_seen: number; last_seen: number }>(m: Map<string, T>, key: string, add: T, extra?: (cur: T, add: T) => void) => {
  const cur = m.get(key)
  if (!cur) { m.set(key, { ...add }); return }
  cur.events += add.events; cur.first_seen = Math.min(cur.first_seen, add.first_seen); cur.last_seen = Math.max(cur.last_seen, add.last_seen); extra?.(cur, add)
}

interface Budget { deadline: number; exhausted: boolean }
const over = (b: Budget) => { if (Date.now() > b.deadline) b.exhausted = true; return b.exhausted }

async function huntIocIp(cov: Coverage, sets: IocSets, size: number, b: Budget): Promise<Omit<KindResult, 'kind' | 'label' | 'ms'>> {
  if (!sets.ips.size && !sets.cidrs.length) return { status: 'skipped', events: 0, hosts: 0, first_seen: null, last_seen: null, groups: [], truncated: false, note: 'No active IP or network indicators are imported.', searched_to: null }
  const m = new Map<string, IocIpRow>()
  let doneTo = cov.searched_from!
  for (const [a, z] of chunks(cov.searched_from!, cov.searched_to!, size)) {
    if (over(b)) break
    const { rows } = await queryIocIpRows(sets, { kind: 'event', from: a, to: z })
    for (const r of rows) merge(m, `${r.ioc_ip}|${r.host_ip}|${r.dir}|${r.act}`, r, (c, x) => { c.bytes_sent += x.bytes_sent; c.bytes_recv += x.bytes_recv; c.sessions += x.sessions; c.ports = [...new Set([...c.ports, ...x.ports])].slice(0, 10) })
    doneTo = z
  }
  const agg = new Map<string, Group>()
  for (const r of m.values()) {
    const ioc = iocFor(sets, r.ioc_ip)
    const k = `${r.ioc_ip}|${r.host_ip}|${r.dir}`
    merge(agg, k, { key: k, label: `${r.ioc_ip} <-> ${r.host_ip}`, events: r.events, hosts: [r.host_ip], peers: [r.ioc_ip], first_seen: r.first_seen, last_seen: r.last_seen, detail: { indicator_id: ioc?.id, advisories: ioc?.sources ?? [], direction: r.dir, allowed: r.act === 'allowed' ? r.events : 0, denied: r.act === 'denied' ? r.events : 0, ports: r.ports, bytes_sent: r.bytes_sent, bytes_received: r.bytes_recv } },
      (c, x) => { (c.detail.allowed as number) += x.detail.allowed as number; (c.detail.denied as number) += x.detail.denied as number })
  }
  const groups = [...agg.values()].sort((a, c) => c.events - a.events)
  return finish(groups, doneTo, cov, b, sets.ips.size + sets.cidrs.length)
}

async function huntUrls(kind: 'domain' | 'file', cov: Coverage, sets: IocSets, size: number, b: Budget): Promise<Omit<KindResult, 'kind' | 'label' | 'ms'>> {
  const list = kind === 'domain' ? sets.domains : sets.files
  if (!list.length) return { status: 'skipped', events: 0, hosts: 0, first_seen: null, last_seen: null, groups: [], truncated: false, note: `No active ${kind === 'domain' ? 'domain' : 'file-name'} indicators are imported.`, searched_to: null }
  const m = new Map<string, UrlRow>()
  let doneTo = cov.searched_from!
  for (const [a, z] of chunks(cov.searched_from!, cov.searched_to!, size * 4)) {
    if (over(b)) break
    const rows = await (kind === 'domain' ? queryUrlRows : queryFileRows)(list.map((x) => x.normalized), { kind: 'event', from: a, to: z })
    for (const r of rows) merge(m, `${r.match}|${r.host_ip}|${r.dir}|${r.act}`, r)
    doneTo = z
  }
  const groups = [...m.values()].map((r): Group => ({ key: `${r.match}|${r.host_ip}|${r.dir}|${r.act}`, label: `${r.match} <- ${r.host_ip}`, events: r.events, hosts: [r.host_ip], peers: [r.dst_ip], first_seen: r.first_seen, last_seen: r.last_seen, detail: { indicator: r.match, action: r.act, direction: r.dir, urls: r.urls, threat_names: r.names } })).sort((a, c) => c.events - a.events)
  return finish(groups, doneTo, cov, b, list.length)
}

const OUTBOUND = `(${directionSql()}) = 'outbound'`
const portSet = (p: number[]) => `(${p.map((x) => Math.floor(x)).join(',')})`

async function huntBeaconing(cov: Coverage, params: Record<string, any>, size: number, b: Budget): Promise<Omit<KindResult, 'kind' | 'label' | 'ms'>> {
  const P = { ...defaultsFor(RULE.c2_beacon_port), ...params }
  const groups: Group[] = []
  let doneTo = cov.searched_from!
  for (const [a, z] of chunks(Math.floor(cov.searched_from! / 600) * 600, cov.searched_to!, size)) {
    if (over(b)) break
    const r = await query<any>(`SELECT src_ip AS host_ip, toUnixTimestamp(toStartOfInterval(event_time, INTERVAL 600 SECOND, 'UTC')) AS bk, count() AS conns, uniqExact(dst_ip) AS targets, countIf(action = 'allow') AS allowed, groupUniqArray(4)(dst_ip) AS dsts, topK(2)(dst_port) AS ports
      FROM ${TRAFFIC} WHERE event_time >= toDateTime({a:UInt32}, 'UTC') AND event_time < toDateTime({z:UInt32}, 'UTC') AND dst_port IN ${portSet(P.ports as number[])} AND ${OUTBOUND} GROUP BY host_ip, bk HAVING conns >= {minc:UInt32} AND targets <= {maxt:UInt32} ORDER BY conns DESC LIMIT 300`,
    { a, z, minc: num(P.min_count), maxt: num(P.max_targets) }, { heavy: true })
    for (const x of r.rows) {
      const v = beaconVerdict({ count: num(x.conns), targets: num(x.targets), allowed: num(x.allowed), denied: num(x.conns) - num(x.allowed), establishedDays: 0 }, { min_count: num(P.min_count), max_targets: num(P.max_targets), critical_count: num(P.critical_count), established_days: 99 })
      if (!v.severity) continue
      groups.push({ key: `${x.host_ip}|${num(x.bk)}`, label: `${x.host_ip} -> ${(x.dsts as string[]).join(', ')}:${x.ports?.[0]}`, events: num(x.conns), hosts: [x.host_ip], peers: x.dsts, first_seen: num(x.bk), last_seen: num(x.bk) + 600, detail: { level: v.level, why: v.why, destinations: num(x.targets), allowed: num(x.allowed) } })
    }
    doneTo = z
  }
  groups.sort((a, c) => c.events - a.events)
  return finish(groups, doneTo, cov, b, null)
}

async function huntRepeated(cov: Coverage, params: Record<string, any>, size: number, b: Budget): Promise<Omit<KindResult, 'kind' | 'label' | 'ms'>> {
  const P = { ...defaultsFor(RULE.outbound_repeated), ...params }
  const m = new Map<string, Group>()
  let doneTo = cov.searched_from!
  for (const [a, z] of chunks(Math.floor(cov.searched_from! / 600) * 600, cov.searched_to!, size)) {
    if (over(b)) break
    const common = (P.common_ports as number[])
    const r = await query<any>(`SELECT src_ip AS host_ip, dst_ip, dst_port, count() AS n, uniqExact(toStartOfInterval(event_time, INTERVAL 600 SECOND, 'UTC')) AS windows, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${TRAFFIC} WHERE event_time >= toDateTime({a:UInt32}, 'UTC') AND event_time < toDateTime({z:UInt32}, 'UTC') AND ${OUTBOUND} ${common.length ? `AND dst_port NOT IN ${portSet(common)}` : ''} GROUP BY host_ip, dst_ip, dst_port, toStartOfInterval(event_time, INTERVAL 600 SECOND, 'UTC')
      HAVING n >= {minc:UInt32} ORDER BY n DESC LIMIT 500`, { a, z, minc: num(P.min_count) }, { heavy: true })
    for (const x of r.rows) merge(m, `${x.host_ip}|${x.dst_ip}|${x.dst_port}`, { key: `${x.host_ip}|${x.dst_ip}|${x.dst_port}`, label: `${x.host_ip} -> ${x.dst_ip}:${x.dst_port}`, events: num(x.n), hosts: [x.host_ip], peers: [x.dst_ip], first_seen: num(x.first_seen), last_seen: num(x.last_seen), detail: { port: num(x.dst_port), busy_windows: 1 } }, (c) => { (c.detail.busy_windows as number)++ })
    doneTo = z
  }
  return finish([...m.values()].sort((a, c) => c.events - a.events), doneTo, cov, b, null)
}

async function huntUnusualPorts(cov: Coverage, params: Record<string, any>, b: Budget): Promise<Omit<KindResult, 'kind' | 'label' | 'ms'>> {
  const P = { ...defaultsFor(RULE.unusual_port_outbound), ...params }
  const common = P.common_ports as number[]
  if (over(b)) return { status: 'partial', events: 0, hosts: 0, first_seen: null, last_seen: null, groups: [], truncated: false, note: 'time budget exhausted before this search started', searched_to: null }
  const r = await query<any>(`SELECT src_ip AS host_ip, dst_port, count() AS n, uniqExact(toDate(event_time, 'UTC')) AS days, uniqExact(dst_ip) AS dsts, groupUniqArray(3)(dst_ip) AS dlist, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TRAFFIC} WHERE event_time >= toDateTime({a:UInt32}, 'UTC') AND event_time < toDateTime({z:UInt32}, 'UTC') AND ${OUTBOUND} AND action = 'allow' AND dst_port <= {maxp:UInt32} ${common.length ? `AND dst_port NOT IN ${portSet(common)}` : ''}
    GROUP BY host_ip, dst_port HAVING n >= {mins:UInt32} AND days <= 1 ORDER BY n DESC LIMIT 300`, { a: cov.searched_from!, z: cov.searched_to!, maxp: num(P.max_port), mins: num(P.min_sessions) }, { heavy: true })
  const groups = r.rows.map((x: any): Group => ({ key: `${x.host_ip}|${x.dst_port}`, label: `${x.host_ip} -> port ${x.dst_port}`, events: num(x.n), hosts: [x.host_ip], peers: x.dlist, first_seen: num(x.first_seen), last_seen: num(x.last_seen), detail: { port: num(x.dst_port), distinct_destinations: num(x.dsts), days_used: num(x.days) } }))
  return finish(groups, cov.searched_to!, cov, b, null)
}

async function huntVolume(cov: Coverage, params: Record<string, any>, b: Budget): Promise<Omit<KindResult, 'kind' | 'label' | 'ms'>> {
  const P = { ...defaultsFor(RULE.outbound_volume_spike), ...params }
  if (over(b)) return { status: 'partial', events: 0, hosts: 0, first_seen: null, last_seen: null, groups: [], truncated: false, note: 'time budget exhausted before this search started', searched_to: null }
  const W = `event_time >= toDateTime({a:UInt32}, 'UTC') AND event_time < toDateTime({z:UInt32}, 'UTC')`
  const hot = await query<any>(`SELECT src_ip AS host_ip, toUnixTimestamp(toStartOfHour(event_time, 'UTC')) AS h, sum(bytes_sent) AS bs, count() AS n FROM ${TRAFFIC} WHERE ${W} AND ${OUTBOUND} GROUP BY host_ip, h HAVING bs >= {minb:UInt64} ORDER BY bs DESC LIMIT 400`, { a: cov.searched_from!, z: cov.searched_to!, minb: num(P.min_bytes) }, { heavy: true })
  const hosts = [...new Set(hot.rows.map((x: any) => x.host_ip))].slice(0, 100)
  const med = new Map<string, { median: number; hours: number }>()
  if (hosts.length) {
    const r = await query<any>(`SELECT host_ip, quantileExact(0.5)(bs) AS med, count() AS hours FROM (SELECT src_ip AS host_ip, toStartOfHour(event_time, 'UTC') AS h, sum(bytes_sent) AS bs FROM ${TRAFFIC} WHERE ${W} AND src_ip IN ${ipList(hosts as string[])} AND ${OUTBOUND} GROUP BY host_ip, h) GROUP BY host_ip`, { a: cov.searched_from!, z: cov.searched_to! }, { heavy: true })
    for (const x of r.rows) med.set(x.host_ip, { median: num(x.med), hours: num(x.hours) })
  }
  const groups: Group[] = []
  for (const x of hot.rows) {
    const m = med.get(x.host_ip); if (!m || m.hours < num(P.min_baseline_hours)) continue
    const ratio = num(x.bs) / Math.max(m.median, 1)
    if (ratio < num(P.factor)) continue
    groups.push({ key: `${x.host_ip}|${num(x.h)}`, label: `${x.host_ip} at ${new Date(num(x.h) * 1000).toISOString().slice(0, 13)}:00Z`, events: num(x.n), hosts: [x.host_ip], peers: [], first_seen: num(x.h), last_seen: num(x.h) + 3600, detail: { bytes_sent: num(x.bs), host_median_bytes_per_hour: m.median, ratio: Math.round(ratio * 10) / 10, measured_hours: m.hours } })
  }
  groups.sort((a, c) => (c.detail.ratio as number) - (a.detail.ratio as number))
  const out = finish(groups, cov.searched_to!, cov, b, null)
  if (!groups.length && hosts.length) out.note = `${hot.rows.length} host-hour(s) exceeded ${num(P.min_bytes)} bytes, none was ${num(P.factor)}x that host's own median over the searched range (or the host had fewer than ${num(P.min_baseline_hours)} measured hours).`
  return out
}

function finish(groups: Group[], doneTo: number, cov: Coverage, b: Budget, searched?: number | null): Omit<KindResult, 'kind' | 'label' | 'ms'> {
  const hosts = new Set(groups.flatMap((g) => g.hosts))
  const partial = doneTo < cov.searched_to! - 1
  return {
    status: partial ? 'partial' : 'completed', events: groups.reduce((a, g) => a + g.events, 0), hosts: hosts.size, first_seen: groups.length ? Math.min(...groups.map((g) => g.first_seen)) : null, last_seen: groups.length ? Math.max(...groups.map((g) => g.last_seen)) : null,
    groups: groups.slice(0, 100), truncated: groups.length > 100, note: partial ? `The time budget ended the search at ${new Date(doneTo * 1000).toISOString().slice(0, 16)}Z; later data was not searched.` : '', searched_to: doneTo, indicators_searched: searched ?? undefined,
  }
}

/** Optional per-search thresholds, validated against the same bounds as the scheduled rules: `{ beaconing: { min_count: 30 }, volume: { factor: 8 } }`. */
export type HuntParams = Partial<Record<'beaconing' | 'repeated_connections' | 'unusual_ports' | 'volume', Record<string, unknown>>>
export interface HuntRequest { days: number; kinds: HuntKind[]; params?: HuntParams }
const PARAM_RULE = { beaconing: 'c2_beacon_port', repeated_connections: 'outbound_repeated', unusual_ports: 'unusual_port_outbound', volume: 'outbound_volume_spike' } as const
export interface HuntResult { id: number; status: 'completed' | 'partial' | 'no_data' | 'failed'; coverage: Coverage; kinds: KindResult[]; events: number; hosts: string[]; first_seen: number | null; last_seen: number | null; related_incidents: any[]; duration_ms: number; params: any; indicators: { ips: number; cidrs: number; domains: number; files: number }; telemetry_gaps: string[] }

export async function runHunt(req: HuntRequest, actor: string, nowSec = now()): Promise<HuntResult> {
  const cfg = tiConfig(), t0 = Date.now()
  const days = Math.floor(req.days)
  if (!(days >= 1 && days <= cfg.huntMaxDays)) throw new ApiError('bad_request', `days must be between 1 and ${cfg.huntMaxDays}`, 400)
  const kinds = [...new Set(req.kinds.filter(isHuntKind))]
  if (!kinds.length) throw new ApiError('bad_request', 'choose at least one search', 400)
  const checked: Record<string, any> = {}
  for (const [k, v] of Object.entries(req.params ?? {})) {
    const rule = (PARAM_RULE as Record<string, string>)[k]
    if (!rule) throw new ApiError('bad_request', `parameters for "${k.slice(0, 30)}" are not supported`, 400)
    try { checked[k] = validateParams(RULE[rule], v) } catch (e) { throw new ApiError('bad_request', (e as Error).message, 400) }
  }
  const avail = await availableRange()
  const cov = planCoverage(days, nowSec, avail)
  const sets = await loadIocSets()
  const ins = await get<{ id: number }>('INSERT INTO ti_hunts (ts, actor, kinds, requested_days, requested_from, requested_to, searched_from, searched_to, status, params) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb) RETURNING id',
    nowSec, actor, kinds, days, cov.requested_from, cov.requested_to, cov.searched_from, cov.searched_to, 'running', JSON.stringify({ kinds, params: checked }))
  const id = ins!.id
  const results: KindResult[] = []
  let status: HuntResult['status'] = 'completed', error: string | null = null
  const gaps = ['DNS queries and TLS server names (domain indicators can only be matched in URLs the firewall logged in threat events).', 'HTTP headers, request paths, response bodies and TLS fingerprints (advisory network signatures cannot be evaluated).', 'Endpoint events (file hashes, processes, persistence).']
  try {
    if (cov.searched_from == null) status = 'no_data'
    else {
      const budget: Budget = { deadline: Date.now() + cfg.huntBudgetSec * 1000, exhausted: false }
      for (const kind of kinds) {
        const k0 = Date.now()
        try {
          let r: Omit<KindResult, 'kind' | 'label' | 'ms'>
          if (kind === 'ioc_ip') r = await huntIocIp(cov, sets, cfg.huntChunkSec, budget)
          else if (kind === 'ioc_domain') r = await huntUrls('domain', cov, sets, cfg.huntChunkSec, budget)
          else if (kind === 'ioc_filename') r = await huntUrls('file', cov, sets, cfg.huntChunkSec, budget)
          else if (kind === 'beaconing') r = await huntBeaconing(cov, checked.beaconing ?? {}, cfg.huntChunkSec, budget)
          else if (kind === 'repeated_connections') r = await huntRepeated(cov, checked.repeated_connections ?? {}, cfg.huntChunkSec, budget)
          else if (kind === 'unusual_ports') r = await huntUnusualPorts(cov, checked.unusual_ports ?? {}, budget)
          else r = await huntVolume(cov, checked.volume ?? {}, budget)
          results.push({ kind, label: HUNT_INFO[kind].label, ...r, note: [HUNT_INFO[kind].note, r.note].filter(Boolean).join(' '), ms: Date.now() - k0 })
        } catch (e) { results.push({ kind, label: HUNT_INFO[kind].label, status: 'failed', events: 0, hosts: 0, first_seen: null, last_seen: null, groups: [], truncated: false, note: (e as Error).message.slice(0, 300), searched_to: null, ms: Date.now() - k0 }) }
      }
      if (results.some((r) => r.status === 'partial')) status = 'partial'
      if (results.length && results.every((r) => r.status === 'failed')) status = 'failed'
    }
  } catch (e) { status = 'failed'; error = (e as Error).message.slice(0, 400) }
  const hosts = [...new Set(results.flatMap((r) => r.groups.flatMap((g) => g.hosts)))]
  const events = results.reduce((a, r) => a + r.events, 0)
  const firsts = results.map((r) => r.first_seen).filter((x): x is number => x != null), lasts = results.map((r) => r.last_seen).filter((x): x is number => x != null)
  const peers = [...new Set(results.flatMap((r) => r.groups.flatMap((g) => g.peers)))].slice(0, 200)
  const related = (hosts.length || peers.length) ? await all<any>('SELECT id, category, severity, risk, status, src_ip, dst_ip, asset, first_seen, last_seen FROM ml_alerts WHERE (src_ip = ANY(?) OR dst_ip = ANY(?) OR asset = ANY(?)) ORDER BY last_seen DESC LIMIT 30', `{${[...hosts, ...peers].join(',')}}`, `{${[...hosts, ...peers].join(',')}}`, `{${hosts.join(',')}}`) : []
  const duration = Date.now() - t0
  const out: HuntResult = { id, status, coverage: cov, kinds: results, events, hosts, first_seen: firsts.length ? Math.min(...firsts) : null, last_seen: lasts.length ? Math.max(...lasts) : null, related_incidents: related, duration_ms: duration, params: { kinds, params: checked }, indicators: { ips: sets.ips.size, cidrs: sets.cidrs.length, domains: sets.domains.length, files: sets.files.length }, telemetry_gaps: gaps }
  await run('UPDATE ti_hunts SET status = ?, events = ?, hosts = ?, first_seen = ?, last_seen = ?, result = ?::jsonb, duration_ms = ?, error = ?, searched_to = ? WHERE id = ?', status, events, hosts.length, out.first_seen, out.last_seen, JSON.stringify(out), duration, error, results.length ? Math.max(0, ...results.map((r) => r.searched_to ?? 0)) || cov.searched_to : cov.searched_to, id)
  return out
}

export const listHunts = (limit = 30) => all<any>('SELECT id, ts, actor, kinds, requested_days, searched_from, searched_to, status, events, hosts, first_seen, last_seen, duration_ms, error FROM ti_hunts ORDER BY id DESC LIMIT ?', Math.min(100, Math.max(1, limit)))
export async function getHunt(id: number) { const r = await get<any>('SELECT * FROM ti_hunts WHERE id = ?', id); return r ? { ...r.result, id: r.id, status: r.status, ts: r.ts, actor: r.actor, error: r.error } : null }

/** Turns a hunt's indicator hits into findings (same severity logic as the live scan), so they appear on the host pages and in correlation. An explicit analyst step. */
export async function promoteHunt(id: number): Promise<{ created: number }> {
  const h = await getHunt(id)
  if (!h) throw new ApiError('bad_request', 'hunt not found', 404)
  const ix = await loadIndex(), sets = await loadIocSets(), rule = defaultsFor(RULE.ioc_ip_match)
  let created = 0
  const k = (h.kinds as KindResult[]).find((x) => x.kind === 'ioc_ip')
  if (k) {
    const rows: IocIpRow[] = []
    for (const g of k.groups) {
      const d = g.detail as any
      const [ioc_ip, host_ip, dir] = g.key.split('|')
      if (d.allowed) rows.push({ ioc_ip, host_ip, dir: dir as any, act: 'allowed', events: d.allowed, sessions: d.allowed, bytes_sent: d.bytes_sent ?? 0, bytes_recv: d.bytes_received ?? 0, first_seen: g.first_seen, last_seen: g.last_seen, port_count: (d.ports ?? []).length, ports: d.ports ?? [], proto: '', rules: [], apps: [], firewalls: [] })
      if (d.denied) rows.push({ ioc_ip, host_ip, dir: dir as any, act: 'denied', events: d.denied, sessions: d.denied, bytes_sent: 0, bytes_recv: 0, first_seen: g.first_seen, last_seen: g.last_seen, port_count: (d.ports ?? []).length, ports: d.ports ?? [], proto: '', rules: [], apps: [], firewalls: [] })
    }
    for (const det of iocIpDetections(rows, sets, ix, rule, new Map(), 'set')) {
      det.dedupe_key = `hunt${id}|${det.dedupe_key}`; (det.evidence as any).source = `historical hunt #${id}`
      await upsertDetection(det); created++
    }
  }
  return { created }
}
