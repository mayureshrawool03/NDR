// Alerts and incidents, built on the server from REAL sources only:
//   1. threat_logs        - threats the firewall itself detected (signature, severity, action)
//   2. derived detections - SQL patterns over traffic_logs (detections.ts)
// Analyst state (status, assignee, comments, manually created incidents) lives in PostgreSQL (ndr_workflow). No data is simulated.
import { all, get, now, run } from './auth/db.ts'
import { ApiError, query } from './ch.ts'
import { T } from './config.ts'
import { runDetections } from './detections.ts'
import { TH, recordEngineRun } from './ndr.ts'
import { Params, compileScope } from './sql.ts'
import type { Handler } from './routes.ts'
import type { Scope } from '../shared/filters.ts'
import { SEV_RANK, alertRisk, hash32, modelOf, panModel, panSeverity, severityFor, type Category, type Mitre, type Severity } from './threatModel.ts'

type AlertStatus = 'new' | 'acknowledged' | 'investigating' | 'escalated' | 'suppressed' | 'false_positive' | 'closed'
type IncidentStatus = 'new' | 'investigating' | 'contained' | 'resolved' | 'closed'
export interface Alert {
  id: string; time: number; severity: Severity; title: string; category: Category; ruleId: string; ruleName: string; ruleUuid: string
  srcIp?: string; dstIp?: string; asset?: string; user?: string; application?: string; threat?: string; port?: number; action?: string
  risk: number; status: AlertStatus; assignee?: string; incidentId?: string; sessionId?: number; serialNumber?: string; bytes?: number; sessions?: number
  mitre: Mitre; provenance: 'telemetry' | 'derived'; detail?: string; firstSeen?: number
}
interface Incident {
  id: string; title: string; severity: Severity; status: IncidentStatus; riskScore: number; riskFactors: { label: string; points: number }[]
  category: Category; summary: string; firstSeen: number; lastSeen: number; assignee?: string; assets: string[]; users: string[]; destinations: string[]
  applications: string[]; alertCount: number; threatCount: number; mitre: Mitre[]; sourceIp: string; destinationIp?: string; application?: string
  sessionId?: number; iocMatches: never[]; createdAt: number; manual?: boolean
}

// ---------- small in-process cache with in-flight de-duplication ----------
const cache = new Map<string, { at: number; v: Promise<any> }>()
/**
 * Stale-while-revalidate: within `ttlMs` the cached result is returned; between ttl and `staleMs` the previous result is returned at once
 * while a refresh runs in the background, so a 10 s dashboard poll never waits on the heavy detection queries. Concurrent callers share one run.
 */
function memo<T>(key: string, ttlMs: number, fn: () => Promise<T>, staleMs = ttlMs * 10): Promise<T> {
  const hit = cache.get(key)
  const age = hit ? Date.now() - hit.at : Infinity
  if (hit && age < ttlMs) return hit.v
  const start = () => {
    const entry = { at: Date.now(), v: fn() }
    cache.set(key, entry)
    entry.v.catch(() => { if (cache.get(key) === entry) cache.delete(key) })
    return entry
  }
  if (hit && age < staleMs) {
    if (!(hit as any).refreshing) {
      (hit as any).refreshing = true
      const e = start()
      e.v.then(() => undefined, () => { (hit as any).refreshing = false; cache.set(key, hit) })
    }
    return hit.v
  }
  const e = start()
  if (cache.size > 200) for (const k of cache.keys()) { if (k !== key) cache.delete(k); if (cache.size <= 100) break }
  return e.v
}
/**
 * Alert/incident generation is heavy (a dozen aggregations), so it works on a quantised window: both ends are floored to 1 min (ranges under an
 * hour) or 5 min. The window therefore stays stable between dashboard polls, and the cache can serve it.
 */
export const quantise = (s: Scope): Scope => {
  const q = s.to - s.from < 3600 ? 60 : 300
  const to = Math.floor(s.to / q) * q
  return { ...s, from: to - Math.round((s.to - s.from) / q) * q, to }
}
// A window ending within 10 min of now is "live": key it by its span so the stale-while-revalidate cache above can serve the previous minute's result
// at once (and refresh in the background) instead of making every new minute's first request wait on the heavy detection queries (~12 s cold).
// Absolute windows (custom ranges, validation) keep their exact bounds and are never served from a different window.
const scopeKey = (s: Scope) => {
  const live = Math.abs(Date.now() / 1000 - s.to) <= 600
  const nz = <T,>(v: T) => (Array.isArray(v) && !v.length) || v == null || v === ('' as unknown) ? undefined : v // [] / null / '' mean "no filter" and must share a key
  return JSON.stringify({ f: live ? `live:${s.to - s.from}` : s.from, t: live ? 0 : s.to, x: nz(s.filters), w: nz(s.where), tr: nz(s.tree) })
}

// ---------- workflow store ----------
type Row = { id: string; data: any; updated_at: number; updated_by: string | null }
export const wfAll = (kind: string) => all<Row>('SELECT id, data, updated_at, updated_by FROM ndr_workflow WHERE kind = ?', kind)
export const wfGet = (kind: string, id: string) => get<Row>('SELECT id, data, updated_at, updated_by FROM ndr_workflow WHERE kind = ? AND id = ?', kind, id)
export const wfPut = (kind: string, id: string, data: unknown, by: string) =>
  run('INSERT INTO ndr_workflow (kind, id, data, updated_at, updated_by) VALUES (?, ?, ?::jsonb, ?, ?) ON CONFLICT (kind, id) DO UPDATE SET data = EXCLUDED.data, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by', kind, id, JSON.stringify(data), now(), by)
export const wfDel = (kind: string, id: string) => run('DELETE FROM ndr_workflow WHERE kind = ? AND id = ?', kind, id)
const mapOf = async (kind: string) => new Map<string, any>((await wfAll(kind)).map((r) => [r.id, r.data] as [string, any]))

// ---------- alert generation ----------
const alertId = (key: string) => `ALR-${String(hash32(key) % 1_000_000).padStart(6, '0')}`
const ruleUuid = (key: string) => { const h = (n: number) => hash32(`${key}:${n}`).toString(16).padStart(8, '0'); return `${h(1)}-${h(2).slice(0, 4)}-4${h(3).slice(1, 4)}-a${h(4).slice(1, 4)}-${h(5)}${h(6).slice(0, 4)}` }
const EXTERNAL_ZONE = /^(wan|untrust|internet|external|outside)$/i
const IP_RE = /^[0-9a-fA-F:.]{2,45}$/

async function threatLogAlerts(scope: Scope): Promise<Alert[]> {
  const p = new Params('t')
  const where = [`event_time >= fromUnixTimestamp(${p.add('UInt32', Math.floor(scope.from))})`, `event_time < fromUnixTimestamp(${p.add('UInt32', Math.ceil(scope.to))})`]
  for (const f of scope.filters ?? []) if ((f.field === 'src_ip' || f.field === 'dst_ip') && f.op === '=' && typeof f.value === 'string' && IP_RE.test(f.value)) where.push(`${f.field} = ${p.str(f.value)}`)
  const r = await query(
    `SELECT threat_id, any(threat_name) AS threat_name, threat_category, severity, src_ip, dst_ip, dst_port, any(application) AS application, any(action) AS action,
       any(src_zone) AS src_zone, any(dst_zone) AS dst_zone, any(session_id) AS session_id, any(serial_number) AS serial_number,
       count() AS events, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
     FROM ${TH} WHERE ${where.join(' AND ')}
     GROUP BY threat_id, threat_category, severity, src_ip, dst_ip, dst_port ORDER BY last_seen DESC LIMIT 2000`,
    p.vals,
  )
  return r.rows.map((x): Alert => {
    const m = panModel(String(x.threat_category)); const sev = panSeverity(String(x.severity))
    // the asset is the protected side: the non-WAN end of the connection
    const asset = EXTERNAL_ZONE.test(String(x.src_zone)) ? x.dst_ip : EXTERNAL_ZONE.test(String(x.dst_zone)) ? x.src_ip : x.dst_ip
    return {
      id: alertId(`pan|${x.threat_id}|${x.src_ip}|${x.dst_ip}|${x.dst_port}`), time: Number(x.last_seen), firstSeen: Number(x.first_seen), severity: sev,
      title: `${String(x.threat_name)}`, category: m.category, ruleId: `pan:${x.threat_id}`, ruleName: String(x.threat_name), ruleUuid: ruleUuid(`pan:${x.threat_id}`),
      srcIp: x.src_ip, dstIp: x.dst_ip, asset, application: x.application, threat: String(x.threat_name), port: Number(x.dst_port), action: x.action,
      risk: alertRisk(sev, {}), status: 'new', sessionId: Number(x.session_id) || undefined, serialNumber: x.serial_number || undefined, sessions: Number(x.events),
      mitre: m.mitre, provenance: 'telemetry',
      detail: `Firewall threat prevention (${x.threat_category}) ${x.src_ip} → ${x.dst_ip}:${x.dst_port}, action ${x.action}, ${x.events} event${Number(x.events) === 1 ? '' : 's'}`,
    }
  })
}

async function derivedAlerts(scope: Scope): Promise<Alert[]> {
  const dets = await runDetections(scope)
  const out: Alert[] = []
  for (const d of dets) {
    if (d.status === 'error') throw new Error(`${d.title}: ${d.error}`)
    if (d.status !== 'ok') continue
    const m = modelOf(d.id)
    for (const r of d.rows) {
      const sev = severityFor(d.severity, d.id, r)
      const key = [d.id, r.src_ip, r.dst_ip, r.application, r.dst_port, r.tunneled_app].join('|')
      out.push({
        id: alertId(key), time: Math.min(scope.to, Number(r.last_seen) || scope.to), severity: sev, title: `${m.name}${r.src_ip ? ` from ${r.src_ip}` : ''}`, category: m.category, ruleId: d.id, ruleName: m.name, ruleUuid: ruleUuid(d.id),
        srcIp: r.src_ip, dstIp: r.dst_ip, asset: r.src_ip, user: r.src_user || undefined, application: r.application, threat: m.name, port: r.dst_port != null ? Number(r.dst_port) : undefined,
        risk: alertRisk(sev, r), status: 'new', bytes: Number(r.bytes ?? r.sent ?? r.peak ?? 0) || undefined, sessions: Number(r.sessions ?? r.events ?? r.denied ?? 0) || undefined, mitre: m.mitre, provenance: 'derived', detail: m.detail(r),
      })
    }
  }
  return out
}

/** Alerts for a scope, before analyst state is applied. Detection failures are surfaced to the engine health, not hidden. */
export function baseAlerts(raw: Scope): Promise<Alert[]> {
  const scope = quantise(raw)
  return memo('alerts:' + scopeKey(scope), 60_000, async () => {
    const t0 = Date.now()
    try {
      const [pan, der] = await Promise.all([threatLogAlerts(scope), derivedAlerts(scope)])
      const all = [...pan, ...der].sort((a, b) => b.time - a.time)
      recordEngineRun(Date.now() - t0, all.length)
      return all
    } catch (e) {
      recordEngineRun(Date.now() - t0, 0, (e as Error).message)
      throw e
    }
  })
}

async function withState(list: Alert[]): Promise<Alert[]> {
  const st = await mapOf('alert_state')
  return list.map((a) => { const o = st.get(a.id); return o ? { ...a, status: o.status ?? a.status, assignee: o.assignee ?? a.assignee, incidentId: o.incidentId ?? a.incidentId } : a })
}

// ---------- listing helpers ----------
const clamp = (v: unknown, lo: number, hi: number, d: number) => { const n = Math.floor(Number(v)); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d }
const countBy = <T,>(rows: T[], key: (r: T) => string) => { const o: Record<string, number> = {}; for (const r of rows) o[key(r)] = (o[key(r)] ?? 0) + 1; return o }
function page<T, A>(all: T[], b: any, aggs: A, sortValue: (r: T, f: string) => string | number | undefined, search: (r: T) => string, defSort: { field: string; dir: 'asc' | 'desc' }) {
  let rows = all
  const q = String(b.q ?? '').trim().toLowerCase()
  if (q) rows = rows.filter((r) => search(r).toLowerCase().includes(q))
  const sort = b.sort?.field ? { field: String(b.sort.field), dir: b.sort.dir === 'asc' ? 'asc' : 'desc' } : defSort
  const m = sort.dir === 'asc' ? 1 : -1
  rows = [...rows].sort((a, c) => { const x = sortValue(a, sort.field), y = sortValue(c, sort.field); if (x === y) return 0; if (x === undefined) return 1; if (y === undefined) return -1; return (x < y ? -1 : 1) * m })
  const pageSize = clamp(b.pageSize, 1, 500, 50), p = clamp(b.page, 0, 100000, 0)
  return { data: rows.slice(p * pageSize, p * pageSize + pageSize), total: rows.length, aggregations: aggs, pagination: { page: p, pageSize, hasMore: (p + 1) * pageSize < rows.length }, timeRange: { from: b.scope.from, to: b.scope.to } }
}
const needScope = (b: any): Scope => {
  const s = b?.scope
  if (!s || !Number.isFinite(s.from) || !Number.isFinite(s.to) || s.to <= s.from) throw new ApiError('bad_request', 'scope.from / scope.to (epoch seconds) are required', 400)
  return s as Scope
}

const ALERT_SORT = (a: Alert, f: string): string | number | undefined => ({ time: a.time, severity: SEV_RANK[a.severity], title: a.title, risk: a.risk, status: a.status, srcIp: a.srcIp, dstIp: a.dstIp, application: a.application, rule: a.ruleName } as Record<string, string | number | undefined>)[f]

export const alertsList: Handler = async (b) => {
  const scope = needScope(b)
  let list = await withState(await baseAlerts(scope))
  const f = b.filters ?? {}
  if (f.severity?.length) list = list.filter((a) => f.severity.includes(a.severity))
  if (f.status?.length) list = list.filter((a) => f.status.includes(a.status))
  if (f.category?.length) list = list.filter((a) => f.category.includes(a.category))
  if (f.rule) list = list.filter((a) => a.ruleId === f.rule)
  if (f.assignee) list = list.filter((a) => a.assignee === f.assignee)
  const aggs = { bySeverity: countBy(list, (a) => a.severity), byStatus: countBy(list, (a) => a.status), byCategory: countBy(list, (a) => a.category) }
  return { data: page(list, { ...b, scope }, aggs, ALERT_SORT, (a) => `${a.title} ${a.srcIp ?? ''} ${a.dstIp ?? ''} ${a.application ?? ''} ${a.user ?? ''} ${a.id} ${a.ruleName}`, { field: 'time', dir: 'desc' }), meta: [] }
}
export const alertsGet: Handler = async (b) => ({ data: (await withState(await baseAlerts(needScope(b)))).find((a) => a.id === b.id) ?? null, meta: [] })

const NEXT: Record<string, AlertStatus> = { acknowledge: 'acknowledged', suppress: 'suppressed', escalate: 'escalated', false_positive: 'false_positive', close: 'closed', reopen: 'new' }
const ALERT_PERM: Record<string, string> = { acknowledge: 'alert.acknowledge', reopen: 'alert.acknowledge', close: 'alert.acknowledge', assign: 'alert.assign', suppress: 'alert.suppress', escalate: 'alert.escalate', false_positive: 'alert.false_positive', link_incident: 'incident.update' }
export const alertsAct: Handler = async (b, ctx) => {
  const type = String(b.action?.type)
  const need = ALERT_PERM[type]
  if (!need) throw new ApiError('bad_request', `Unknown alert action: ${type}`, 400)
  if (!ctx.permissions.has(need)) throw new ApiError('forbidden', 'You do not have permission to perform this action.', 403)
  const ids = (Array.isArray(b.ids) ? b.ids : []).map(String).filter((x: string) => /^ALR-\d{6}$/.test(x)).slice(0, 500)
  for (const id of ids) {
    const cur = (await wfGet('alert_state', id))?.data ?? {}
    const next = { ...cur, at: now(), by: ctx.user }
    if (type === 'assign') { next.assignee = String(b.action.assignee ?? '').slice(0, 64); next.status = 'investigating' }
    else if (type === 'link_incident') { next.incidentId = String(b.action.incidentId ?? '').slice(0, 40); next.status = 'investigating' }
    else next.status = NEXT[type]
    await wfPut('alert_state', id, next, ctx.user)
  }
  return { data: { updated: ids.length }, meta: [] }
}

// ---------- incidents ----------
const SEV_POINTS: Record<Severity, number> = { critical: 60, high: 48, medium: 32, low: 15, info: 5 }
const uniq = <T,>(a: (T | undefined | null)[]) => [...new Set(a.filter((x): x is T => x !== undefined && x !== null && x !== ''))]
const incId = (scope: Scope, asset: string) => `INC-${new Date(scope.to * 1000).getUTCFullYear()}-${String(hash32('inc:' + asset) % 100000).padStart(5, '0')}`
const TITLES: Partial<Record<Category, string>> = {
  c2: 'Possible Command and Control Communication', data_exfiltration: 'Potential Data Exfiltration', scanning: 'Reconnaissance / Scanning Activity', policy_violation: 'Policy Violation',
  anomaly: 'Anomalous Network Behaviour', credential_attack: 'Credential Attack Attempts', malware: 'Malware Activity', exploitation: 'Exploitation Attempts',
}

export function buildIncidents(raw: Scope): Promise<Incident[]> {
  const scope = quantise(raw)
  return memo('incidents:' + scopeKey(scope), 60_000, async () => {
    const alerts = (await baseAlerts(scope)).filter((a) => a.asset)
    const byAsset = new Map<string, Alert[]>()
    for (const a of alerts) byAsset.set(a.asset!, [...(byAsset.get(a.asset!) ?? []), a])
    const out: Incident[] = []
    for (const [asset, as] of byAsset) {
      if (!(as.some((a) => SEV_RANK[a.severity] >= SEV_RANK.medium) || as.length >= 2)) continue
      const worst = as.reduce((m, a) => (SEV_RANK[a.severity] > SEV_RANK[m.severity] ? a : m), as[0])
      const rules = uniq(as.map((a) => a.ruleId))
      // detections overlap (one session can trigger several), so the largest single detection is the honest volume figure, not the sum
      const events = Math.max(...as.map((a) => a.sessions ?? 1))
      const catScore = new Map<Category, number>()
      for (const a of as) catScore.set(a.category, (catScore.get(a.category) ?? 0) + SEV_RANK[a.severity] * 10 + 1)
      const category = [...catScore.entries()].sort((x, y) => y[1] - x[1])[0][0]
      const factors = [{ label: `Highest severity: ${worst.severity} (${worst.ruleName})`, points: SEV_POINTS[worst.severity] }]
      if (rules.length > 1) factors.push({ label: `${rules.length} distinct detections on this asset`, points: Math.min(24, (rules.length - 1) * 6) })
      if (events > 1) factors.push({ label: `${events.toLocaleString('en-US')} sessions in the largest detection`, points: Math.min(16, Math.round(Math.log2(events) * 3)) })
      const score = Math.min(100, factors.reduce((s, f) => s + f.points, 0))
      const first = Math.min(...as.map((a) => a.firstSeen ?? a.time)), last = Math.max(...as.map((a) => a.time))
      const top = as.find((a) => a.id === worst.id) ?? worst
      out.push({
        id: incId(scope, asset), title: `${TITLES[category] ?? 'Suspicious activity'} — ${asset}`, severity: worst.severity, status: 'new', riskScore: score, riskFactors: factors, category,
        summary: `${as.length} alert${as.length > 1 ? 's' : ''} across ${rules.length} detection${rules.length > 1 ? 's' : ''} involving ${asset}; largest detection covers ${events.toLocaleString('en-US')} session${events === 1 ? '' : 's'}.`,
        firstSeen: first, lastSeen: last, assets: [asset], users: uniq(as.map((a) => a.user)), destinations: uniq(as.map((a) => (a.dstIp !== asset ? a.dstIp : a.srcIp))).slice(0, 10), applications: uniq(as.map((a) => a.application)).slice(0, 8),
        alertCount: as.length, threatCount: uniq(as.map((a) => a.threat)).length, mitre: [...new Map(as.map((a) => [a.mitre.techniqueId, a.mitre])).values()].slice(0, 4),
        sourceIp: asset, destinationIp: top.srcIp !== asset ? top.srcIp : top.dstIp, application: top.application, sessionId: top.sessionId, iocMatches: [], createdAt: last,
      })
    }
    return out.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.riskScore - a.riskScore)
  })
}

async function withIncidentState(base: Incident[]): Promise<Incident[]> {
  const [st, manual] = await Promise.all([mapOf('incident_state'), wfAll('incident_manual')])
  const all = [...manual.map((m) => m.data as Incident).filter((m) => !base.some((b) => b.id === m.id)), ...base]
  return all.map((i) => {
    const o = st.get(i.id)
    return o ? { ...i, status: o.status ?? i.status, assignee: o.assignee === null ? undefined : (o.assignee ?? i.assignee), severity: o.severity ?? i.severity } : i
  })
}

const INC_SORT = (i: Incident, f: string): string | number | undefined => ({ severity: SEV_RANK[i.severity], risk: i.riskScore, riskScore: i.riskScore, title: i.title, status: i.status, firstSeen: i.firstSeen, lastSeen: i.lastSeen, id: i.id, threats: i.threatCount, assets: i.assets.length, assignee: i.assignee ?? '' } as Record<string, string | number | undefined>)[f]

export const incidentsList: Handler = async (b) => {
  const scope = needScope(b)
  let list = await withIncidentState(await buildIncidents(scope))
  const f = b.filters ?? {}
  if (f.severity?.length) list = list.filter((i) => f.severity.includes(i.severity))
  if (f.status?.length) list = list.filter((i) => f.status.includes(i.status))
  if (f.assignee) list = list.filter((i) => i.assignee === f.assignee)
  if (f.tactic) list = list.filter((i) => i.mitre.some((m) => m.tacticId === f.tactic))
  if (f.technique) list = list.filter((i) => i.mitre.some((m) => m.techniqueId === f.technique))
  if (f.asset) list = list.filter((i) => i.assets.some((a) => a.includes(f.asset)))
  if (f.user) list = list.filter((i) => i.users.some((u) => u.toLowerCase().includes(String(f.user).toLowerCase())))
  if (f.srcIp) list = list.filter((i) => i.sourceIp === f.srcIp)
  if (f.dstIp) list = list.filter((i) => i.destinations.includes(f.dstIp))
  if (f.threat) list = list.filter((i) => i.title.toLowerCase().includes(String(f.threat).toLowerCase()))
  const aggs = { bySeverity: countBy(list, (i) => i.severity), byStatus: countBy(list, (i) => i.status) }
  return { data: page(list, { ...b, scope }, aggs, INC_SORT, (i) => `${i.id} ${i.title} ${i.sourceIp} ${i.destinations.join(' ')} ${i.users.join(' ')} ${i.mitre.map((m) => m.techniqueId + m.technique).join(' ')}`, { field: 'severity', dir: 'desc' }), meta: [] }
}

const EV_COLS = 'event_time, src_ip, dst_ip, src_user, dst_port, protocol, application, app_risk, action, bytes, bytes_sent, bytes_received, packets, session_id, serial_number, toString(sequence_number) AS sequence_number, start_time, log_subtype, dst_location, rule_name'
const toEpoch = (v: unknown) => (typeof v === 'number' ? v : v ? Math.floor(Date.parse(String(v).replace(' ', 'T') + 'Z') / 1000) : 0)

export const incidentsGet: Handler = async (b) => {
  const scope = needScope(b)
  const inc = (await withIncidentState(await buildIncidents(scope))).find((i) => i.id === b.id)
  if (!inc) throw new ApiError('bad_request', `Incident ${b.id} is not present in the selected time range. Widen the time range to find it.`, 404)
  const alerts = (await withState(await baseAlerts(scope))).filter((a) => a.asset === inc.sourceIp || a.srcIp === inc.sourceIp || a.dstIp === inc.sourceIp)
  const c = compileScope({ from: scope.from, to: scope.to }, [`(src_ip = {ip:String} OR dst_ip = {ip:String})`])
  const ev = await query(`SELECT ${EV_COLS} FROM ${T} ${c.where} ORDER BY event_time DESC LIMIT 60`, { ...c.params, ip: inc.sourceIp })
  const evs = ev.rows.slice().sort((a, b) => toEpoch(a.event_time) - toEpoch(b.event_time))
  const key = (r: any) => ({ event_time: r.event_time, session_id: r.session_id, serial_number: r.serial_number, src_ip: r.src_ip, dst_ip: r.dst_ip, start_time: r.start_time, sequence_number: r.sequence_number, log_subtype: r.log_subtype })
  const story: any[] = []
  const push = (s: any) => story.push({ ...s, id: `s${story.length}` })
  const withUser = evs.find((e) => e.src_user)
  if (withUser) push({ time: toEpoch(withUser.event_time), kind: 'identity', title: `User ${withUser.src_user} seen on ${inc.sourceIp}`, detail: 'First identity-bearing event in this window.', provenance: 'telemetry', entity: { type: 'user', value: String(withUser.src_user) }, eventKey: key(withUser) })
  const first = evs[0]
  if (first) push({ time: toEpoch(first.event_time), kind: 'telemetry', title: `Connection ${first.src_ip} → ${first.dst_ip}${first.dst_location ? ` (${first.dst_location})` : ''}`, detail: `${first.application ?? 'unknown app'} ${first.protocol ?? ''}/${first.dst_port ?? '?'} — ${first.action ?? ''}`, severity: 'info', provenance: 'telemetry', entity: { type: 'ip', value: first.dst_ip }, eventKey: key(first) })
  const big = evs.filter((e) => Number(e.bytes_sent) > 1_000_000).sort((a, b) => Number(b.bytes_sent) - Number(a.bytes_sent))[0]
  if (big) push({ time: toEpoch(big.event_time), kind: 'transfer', title: `Outbound transfer of ${(Number(big.bytes_sent) / 1048576).toFixed(1)} MiB`, detail: `${big.src_ip} → ${big.dst_ip}:${big.dst_port} via ${big.application}`, severity: Number(big.bytes_sent) > 100_000_000 ? 'high' : 'medium', provenance: 'telemetry', entity: big.session_id ? { type: 'session', value: big.session_id } : undefined, eventKey: key(big) })
  for (const a of [...alerts].sort((x, y) => x.time - y.time).slice(0, 12)) push({ time: a.time, kind: 'detection', title: a.ruleName, detail: a.detail ?? '', severity: a.severity, provenance: a.provenance, entity: a.srcIp && a.srcIp !== inc.sourceIp ? { type: 'ip', value: a.srcIp } : a.dstIp ? { type: 'ip', value: a.dstIp } : undefined })
  story.sort((x, y) => x.time - y.time)
  const timeline = evs.map((e, i) => ({
    id: `t${i}`, time: toEpoch(e.event_time), src: e.src_ip, dst: e.dst_ip, application: e.application, action: e.action, risk: e.app_risk, bytes: e.bytes,
    title: `${e.application ?? 'traffic'} ${e.src_ip} → ${e.dst_ip}:${e.dst_port ?? ''}`, severity: Number(e.app_risk) >= 4 ? 'high' : Number(e.app_risk) === 3 ? 'medium' : 'info', provenance: 'telemetry', eventKey: key(e),
  }))
  const st = (await wfGet('incident_state', inc.id))?.data
  return { data: { ...inc, story, timeline, alerts, comments: st?.comments ?? [], evidence: st?.evidence ?? [] }, meta: [ev.meta] }
}

const SEVS: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const INC_STATUS: IncidentStatus[] = ['new', 'investigating', 'contained', 'resolved', 'closed']
const POINTS: Record<Severity, number> = { critical: 90, high: 72, medium: 50, low: 28, info: 10 }

export const incidentsCreate: Handler = async (b, ctx) => {
  if (!ctx.permissions.has('incident.create')) throw new ApiError('forbidden', 'You do not have permission to create incidents.', 403)
  const title = String(b.title ?? '').trim().slice(0, 200)
  if (!title || !SEVS.includes(b.severity) || !IP_RE.test(String(b.sourceIp ?? ''))) throw new ApiError('bad_request', 'title, severity and a valid sourceIp are required', 400)
  const t = now()
  const id = `INC-${new Date().getUTCFullYear()}-${String(hash32(`manual:${title}:${t}:${ctx.user}`) % 100000).padStart(5, '0')}`
  const inc: Incident = {
    id, title, severity: b.severity, status: 'new', riskScore: POINTS[b.severity as Severity], riskFactors: [{ label: 'Analyst-declared severity', points: POINTS[b.severity as Severity] }], category: 'anomaly',
    summary: String(b.summary ?? 'Created by an analyst from the investigation workflow.').slice(0, 1000), firstSeen: Number(b.scope?.from) || t, lastSeen: t, assets: [b.sourceIp], users: [],
    destinations: b.destinationIp && IP_RE.test(String(b.destinationIp)) ? [b.destinationIp] : [], applications: b.application ? [String(b.application).slice(0, 100)] : [], alertCount: Array.isArray(b.alertIds) ? b.alertIds.length : 0, threatCount: 0,
    mitre: [], sourceIp: b.sourceIp, destinationIp: b.destinationIp, application: b.application, iocMatches: [], createdAt: t, manual: true,
  }
  await wfPut('incident_manual', id, inc, ctx.user)
  for (const a of (Array.isArray(b.alertIds) ? b.alertIds : []).filter((x: unknown) => /^ALR-\d{6}$/.test(String(x))).slice(0, 200)) {
    const cur = (await wfGet('alert_state', a))?.data ?? {}
    await wfPut('alert_state', a, { ...cur, incidentId: id, status: 'investigating', at: t, by: ctx.user }, ctx.user)
  }
  return { data: inc, meta: [] }
}

export const incidentsUpdate: Handler = async (b, ctx) => {
  const id = String(b.id ?? '')
  if (!/^INC-\d{4}-\d{5}$/.test(id)) throw new ApiError('bad_request', 'Invalid incident id', 400)
  const need = (p: string) => { if (!ctx.permissions.has(p)) throw new ApiError('forbidden', 'You do not have permission to perform this action.', 403) }
  const cur = (await wfGet('incident_state', id))?.data ?? { comments: [], evidence: [] }
  const next = { ...cur, at: now(), by: ctx.user }
  if (b.status !== undefined) {
    if (!INC_STATUS.includes(b.status)) throw new ApiError('bad_request', 'Invalid status', 400)
    need(b.status === 'closed' || b.status === 'resolved' ? 'incident.close' : 'incident.update'); next.status = b.status
  }
  if (b.assignee !== undefined) { need('incident.assign'); next.assignee = b.assignee === null ? null : String(b.assignee).slice(0, 64) }
  if (b.severity !== undefined) { if (!SEVS.includes(b.severity)) throw new ApiError('bad_request', 'Invalid severity', 400); need('incident.update'); next.severity = b.severity }
  if (typeof b.comment === 'string' && b.comment.trim()) { need('incident.comment'); next.comments = [...(cur.comments ?? []), { id: String(Date.now()), author: ctx.user, at: now(), text: b.comment.trim().slice(0, 4000) }] }
  if (b.evidence && typeof b.evidence === 'object') { need('incident.update'); next.evidence = [...(cur.evidence ?? []), { id: String(Date.now()), label: String(b.evidence.label ?? '').slice(0, 200), kind: String(b.evidence.kind ?? '').slice(0, 40), at: now() }] }
  await wfPut('incident_state', id, next, ctx.user)
  return { data: { ok: true }, meta: [] }
}

// ---------- generic analyst documents (investigation cases, custom detection rules, rule enable/disable) ----------
const KINDS: Record<string, { read: string; write: string }> = {
  investigation: { read: 'investigation.view', write: 'investigation.edit' },
  rule: { read: 'detection.view', write: 'detection.edit' },
  rule_status: { read: 'detection.view', write: 'detection.toggle' },
  // NDR v4: saved hunts / searches (per installation) and saved report definitions
  v4_search: { read: 'hunt.run', write: 'hunt.save' },
  v4_report: { read: 'reports.view', write: 'report.generate' },
}
const kindOf = (b: any, ctx: { permissions: ReadonlySet<string> }, mode: 'read' | 'write') => {
  const k = KINDS[String(b.kind)]
  if (!k) throw new ApiError('bad_request', 'Unknown document kind', 400)
  if (!ctx.permissions.has(k[mode])) throw new ApiError('forbidden', 'You do not have permission to perform this action.', 403)
  return String(b.kind)
}
export const docList: Handler = async (b, ctx) => ({ data: (await wfAll(kindOf(b, ctx, 'read'))).map((r) => ({ id: r.id, ...r.data })), meta: [] })
export const docPut: Handler = async (b, ctx) => {
  const kind = kindOf(b, ctx, 'write')
  const id = String(b.id ?? '')
  if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(id)) throw new ApiError('bad_request', 'Invalid id', 400)
  const data = { ...(b.data ?? {}) }; delete data.id
  if (JSON.stringify(data).length > 200_000) throw new ApiError('bad_request', 'Document too large', 413)
  await wfPut(kind, id, data, ctx.user)
  return { data: { id, ...data }, meta: [] }
}
export const docDelete: Handler = async (b, ctx) => { await wfDel(kindOf(b, ctx, 'write'), String(b.id ?? '')); return { data: { ok: true }, meta: [] } }
