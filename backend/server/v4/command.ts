// Security Alerts & Incident Command Center API.
// One normalised view over the two alert stores that already exist (ml_alerts = NDR/ML incidents, ti_detections = CSIRT-Fin findings), joined at read time with the
// ClickHouse telemetry that proves what happened. Nothing is stored here and nothing is invented: a value the sources do not hold is null and the UI says "Not available".
//
//   overview  - severity cards, Top 10, active/recent/resolved, trends, top targets/sources/applications
//   list      - one severity section: search, filters, sort, pagination, CSV export
//   alert     - the full investigation record: timeline, evidence, MITRE, related activity, relationship graph
//   ip        - everything correlated to one address
//   bulk      - bulk assignment (reuses the existing per-alert permission check and audit trail)
//   status    - live pipeline status (telemetry freshness, ingest, alert engine)
import { audit } from '../auth/audit.ts'
import { all, get, now } from '../auth/db.ts'
import { ApiError, query } from '../ch.ts'
import { T } from '../config.ts'
import { TH, kafkaStats } from '../ndr.ts'
import { TECHNIQUES, TACTICS, resolve as resolveTechnique } from '../attack/catalog.ts'
import { Trace, num } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { ipScope } from './geo.ts'
import { ipProfile } from './ip.ts'
import { TABLE, colOf, q as qc, sel } from './model.ts'
import { durationText, lifecycle, lifecycleConfig, type Life, type LifecycleConfig, type Telemetry, type Workflow } from './lifecycle.ts'
import { alertAssign } from '../notify/adminApi.ts'

type Body = Record<string, any>
const bad = (m: string) => new ApiError('bad_request', m, 400)
const IP_RE = /^[0-9a-fA-F:.]{2,45}$/
const SEVS = ['critical', 'high', 'medium', 'low'] as const
type Sev = (typeof SEVS)[number]
const MAX_ROWS = 5000
const sevOf = (s: string): Sev => (s === 'critical' || s === 'high' || s === 'medium' ? s : 'low') // 'informational' is shown with Low

export interface CRow {
  id: string; source: 'ml' | 'ti'; ref: string
  name: string; category: string; severity: Sev; severity_raw: string
  /** 0-100. Null when the source records none (CSIRT-Fin findings carry a severity and a confidence, not a score). */
  risk: number | null
  priority: number; priority_basis: string[]
  workflow: Workflow; reopened: boolean; assignee: string | null; status_raw: string
  src_ip: string | null; dst_ip: string | null; src_host: string | null; dst_host: string | null
  user: string | null; application: string | null; dst_port: number | null; protocol: string | null
  direction: string | null; technique: string | null; mitre: { id: string; name: string; confidence?: string }[]
  first_seen: number; last_seen: number; events: number; assets: number; target_criticality: string | null
  outcome: string | null; indicator: string | null; resolved_at: number | null; investigation_id: string | null
  life: Life
}

// ------------------------------------------------------------------ telemetry freshness
let teleCache: { at: number; v: { traffic: number | null; threat: number | null; error?: string } } | null = null
async function telemetry(): Promise<{ traffic: number | null; threat: number | null; error?: string }> {
  if (teleCache && Date.now() - teleCache.at < 5000) return teleCache.v
  const one = async (tbl: string) => Number((await query<{ t: number }>(`SELECT toUnixTimestamp(max(event_time)) AS t FROM ${tbl} WHERE event_time >= now() - INTERVAL 2 DAY`)).rows[0]?.t) || null
  let v: { traffic: number | null; threat: number | null; error?: string }
  try { const [traffic, threat] = await Promise.all([one(T), one(TH).catch(() => null)]); v = { traffic, threat } } catch (e) { v = { traffic: null, threat: null, error: (e as Error).message.slice(0, 200) } }
  teleCache = { at: Date.now(), v }
  return v
}
const teleOf = (t: { traffic: number | null; threat: number | null; error?: string }): Telemetry => ({ newest: Math.max(t.traffic ?? 0, t.threat ?? 0) || null, error: !!t.error })

// ------------------------------------------------------------------ loading and normalising
const CRIT_W: Record<string, number> = { critical: 8, high: 4, medium: 1 }
const SEV_BASE: Record<Sev, number> = { critical: 85, high: 65, medium: 40, low: 15 }
const title = (s: string) => s.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
const arr = (v: unknown): any[] => (Array.isArray(v) ? v : [])
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)

function priorityOf(r: { severity: Sev; risk: number | null; active: boolean; crit: string | null; ioc: boolean; events: number; escalated: boolean }) {
  const basis: string[] = []
  let p = r.risk ?? SEV_BASE[r.severity]
  basis.push(r.risk != null ? `risk score ${Math.round(r.risk)}` : `${r.severity} severity (no risk score recorded)`)
  if (r.active) { p += 15; basis.push('+15 activity is current') }
  const c = CRIT_W[r.crit ?? ''] ?? 0
  if (c) { p += c; basis.push(`+${c} destination asset criticality ${r.crit}`) }
  if (r.ioc) { p += 8; basis.push('+8 matched a threat-intelligence indicator') }
  if (r.escalated) { p += 4; basis.push('+4 notification priority was escalated') }
  const e = Math.min(10, Math.round(Math.log10(r.events + 1) * 3))
  if (e) { p += e; basis.push(`+${e} event volume (${r.events})`) }
  return { priority: Math.round(p * 10) / 10, basis }
}

async function loadRows(from: number, to: number, cfg: LifecycleConfig): Promise<{ rows: CRow[]; truncated: boolean; tele: ReturnType<typeof teleOf>; raw: Awaited<ReturnType<typeof telemetry>> }> {
  const [raw, ml, ti] = await Promise.all([
    telemetry(),
    all<any>(`SELECT a.id, a.category, a.severity, a.risk, a.status, a.src_ip, a.dst_ip, a.asset, a.direction, a.first_seen, a.last_seen, a.observations, a.assignee, a.status_at, a.investigation_id, a.escalated,
        a.summary->>'hostname' AS hostname, (a.summary->'risk'->>'score')::float AS calc_risk, a.summary->'brief'->>'outcome_label' AS outcome, a.summary->'brief'->'ports' AS ports,
        a.summary->'brief'->>'protocol' AS protocol, a.summary->'brief'->'mitre' AS mitre, a.summary->'brief'->'signatures' AS sigs, a.summary->'targets_resolved' AS targets,
        a.summary->'threat'->'dst_ports' AS tports, a.summary->'brief'->>'threat_events' AS threat_events, a.summary->'observed'->>'application' AS app,
        EXISTS (SELECT 1 FROM ml_alert_events e WHERE e.alert_id = a.id AND e.kind = 'status' AND e.from_value IN ('resolved','false_positive') AND e.to_value NOT IN ('resolved','false_positive')) AS was_reopened
      FROM ml_alerts a WHERE NOT a.suppressed AND a.last_seen >= ? AND a.first_seen <= ? ORDER BY a.last_seen DESC LIMIT ${MAX_ROWS}`, from, to),
    all<any>(`SELECT id, rule, category, severity, confidence, host_ip, host_name, host_criticality, peer_ip, dst_port, protocol, direction, action, indicator, first_seen, last_seen, events, status, status_at,
        evidence->'observed'->'applications' AS apps
      FROM ti_detections WHERE NOT suppressed AND last_seen >= ? AND first_seen <= ? ORDER BY last_seen DESC LIMIT ${MAX_ROWS}`, from, to).catch(() => [] as any[]),
  ])
  const tele = teleOf(raw), t = now(), rows: CRow[] = []
  const mk = (x: Omit<CRow, 'life' | 'priority' | 'priority_basis' | 'severity' | 'severity_raw' | 'name' | 'assets'> & { sev: string; name: string; assets: number; escalated: boolean }): CRow => {
    const life = lifecycle({ first_seen: x.first_seen, last_seen: Math.max(x.first_seen, x.last_seen), workflow: x.workflow, resolved_at: x.resolved_at }, t, tele, cfg)
    const severity = sevOf(x.sev)
    const pr = priorityOf({ severity, risk: x.risk, active: life.activity === 'ACTIVE' && life.state !== 'RESOLVED', crit: x.target_criticality, ioc: !!x.indicator, events: x.events, escalated: x.escalated })
    const { sev: _s, escalated: _e, ...rest } = x
    return { ...rest, severity, severity_raw: x.sev, priority: pr.priority, priority_basis: pr.basis, life }
  }
  for (const a of ml) {
    const targets = arr(a.targets), sigs = arr(a.sigs), mitre = arr(a.mitre).filter((m) => m?.id).map((m) => ({ id: String(m.id), name: String(m.name ?? ''), confidence: m.confidence }))
    const resolved = a.status === 'resolved' || a.status === 'false_positive'
    const wf: Workflow = resolved ? a.status : a.was_reopened && (a.status === 'new' || a.status === 'acknowledged') ? 'reopened' : a.status
    const port = arr(a.ports)[0] ?? arr(a.tports)[0]
    const crits = targets.map((x) => x?.criticality).filter(Boolean) as string[]
    const topCrit = ['critical', 'high', 'medium'].find((c) => crits.includes(c)) ?? null
    const dstHost = targets.find((x) => x?.status === 'resolved')?.name ?? null
    const ids = new Set<string>([...(a.dst_ip ? [a.dst_ip] : []), ...targets.map((x) => x?.internal_ip).filter(Boolean)])
    rows.push(mk({
      id: a.id, source: 'ml', ref: a.id, name: sigs[0]?.name ? String(sigs[0].name) : title(a.category), category: a.category, sev: a.severity,
      risk: Number.isFinite(Number(a.calc_risk)) && a.calc_risk != null ? Number(a.calc_risk) : Number.isFinite(Number(a.risk)) ? Number(a.risk) : null,
      workflow: wf, reopened: wf === 'reopened' || (!!a.was_reopened && !resolved), assignee: a.assignee ?? null, status_raw: a.status,
      src_ip: a.src_ip ?? null, dst_ip: a.dst_ip ?? null, src_host: str(a.hostname), dst_host: dstHost ?? str(a.asset), user: null, application: str(a.app), dst_port: port != null && Number.isFinite(Number(port)) ? Number(port) : null,
      protocol: str(a.protocol), direction: a.direction ?? null, technique: mitre[0] ? `${mitre[0].id} ${mitre[0].name}`.trim() : null, mitre,
      first_seen: Number(a.first_seen), last_seen: Number(a.last_seen), events: Number(a.threat_events) || Number(a.observations) || 0, assets: ids.size, target_criticality: topCrit,
      outcome: str(a.outcome), indicator: null, resolved_at: resolved ? (a.status_at != null ? Number(a.status_at) : null) : null, investigation_id: a.investigation_id || null, escalated: !!a.escalated,
    }))
  }
  const TI_WF: Record<string, Workflow> = { open: 'new', reviewing: 'investigating', resolved: 'resolved', false_positive: 'false_positive' }
  for (const d of ti) {
    const inbound = d.direction === 'inbound'
    const resolved = d.status === 'resolved' || d.status === 'false_positive'
    rows.push(mk({
      id: `ti-${d.id}`, source: 'ti', ref: String(d.id), name: title(d.rule), category: d.category, sev: d.severity, risk: null,
      workflow: TI_WF[d.status] ?? 'new', reopened: false, assignee: null, status_raw: d.status,
      src_ip: (inbound ? d.peer_ip : d.host_ip) ?? null, dst_ip: (inbound ? d.host_ip : d.peer_ip) ?? null, src_host: inbound ? null : str(d.host_name), dst_host: inbound ? str(d.host_name) : null,
      user: null, application: str(arr(d.apps)[0]), dst_port: d.dst_port ?? null, protocol: str(d.protocol), direction: d.direction ?? null, technique: null, mitre: [],
      first_seen: Number(d.first_seen), last_seen: Number(d.last_seen), events: Number(d.events) || 0, assets: d.host_ip ? 1 : 0, target_criticality: ['critical', 'high', 'medium'].includes(d.host_criticality) ? d.host_criticality : null,
      outcome: str(d.action), indicator: str(d.indicator), resolved_at: resolved && d.status_at != null ? Number(d.status_at) : null, investigation_id: null, escalated: false,
    }))
  }
  return { rows, truncated: ml.length >= MAX_ROWS || ti.length >= MAX_ROWS, tele, raw }
}

// ------------------------------------------------------------------ telemetry enrichment (users, applications, firewall outcomes) for the rows on screen
const enrichCache = new Map<string, { at: number; v: Enrichment }>()
interface Enrichment { actions: { action: string; n: number }[]; users: string[]; applications: string[]; ports: number[]; protocols: string[]; last_ingest: number | null; events: number }
const pairWhere = (src: string | null, dst: string | null, from: number, to: number) => {
  const c = ['event_time >= fromUnixTimestamp({__f:UInt32})', 'event_time <= fromUnixTimestamp({__t:UInt32})']
  const p: Record<string, string | number> = { __f: Math.max(1, Math.floor(from) - 300), __t: Math.floor(to) + 300 }
  if (src) { c.push('src_ip = {__s:String}'); p.__s = src }
  if (dst) { c.push('dst_ip = {__d:String}'); p.__d = dst }
  return { where: `WHERE ${c.join(' AND ')}`, p }
}
async function enrich(r: Pick<CRow, 'id' | 'src_ip' | 'dst_ip' | 'first_seen' | 'last_seen'>): Promise<Enrichment | null> {
  if (!r.src_ip && !r.dst_ip) return null
  const key = `${r.id}:${r.last_seen}`, hit = enrichCache.get(key)
  if (hit && Date.now() - hit.at < 30_000) return hit.v
  const { where, p } = pairWhere(r.src_ip, r.dst_ip, r.first_seen, r.last_seen)
  const tb = (t: 'threat' | 'traffic') => TABLE[t]
  const c = (id: string, t: 'threat' | 'traffic') => qc(colOf(id, t) ?? id)
  try {
    const res = await query<{ k: string; v: string; n: number; x: number }>(`
      SELECT 'a' AS k, toString(action) AS v, count() AS n, 0 AS x FROM ${tb('threat')} ${where} GROUP BY v
      UNION ALL SELECT 'u', toString(${c('src_user', 'threat')}), count(), 0 FROM ${tb('threat')} ${where} AND ${c('src_user', 'threat')} != '' GROUP BY 2
      UNION ALL SELECT 'u', toString(${c('src_user', 'traffic')}), count(), 0 FROM ${tb('traffic')} ${where} AND ${c('src_user', 'traffic')} != '' GROUP BY 2
      UNION ALL SELECT 'p', toString(${c('application', 'threat')}), count(), 0 FROM ${tb('threat')} ${where} AND ${c('application', 'threat')} != '' GROUP BY 2
      UNION ALL SELECT 'p', toString(${c('application', 'traffic')}), count(), 0 FROM ${tb('traffic')} ${where} AND ${c('application', 'traffic')} != '' GROUP BY 2
      UNION ALL SELECT 'd', toString(dst_port), count(), 0 FROM ${tb('threat')} ${where} GROUP BY 2
      UNION ALL SELECT 'r', toString(protocol), count(), 0 FROM ${tb('traffic')} ${where} AND protocol != '' GROUP BY 2
      UNION ALL SELECT 'i', '', count(), toUnixTimestamp(max(ingest_time)) FROM ${tb('threat')} ${where}`, p)
    const top = (k: string, n = 3) => { const m = new Map<string, number>(); for (const x of res.rows.filter((y) => y.k === k && y.v)) m.set(x.v, (m.get(x.v) ?? 0) + num(x.n)); return [...m].sort((a, b) => b[1] - a[1]).slice(0, n).map((e) => e[0]) }
    const acts = new Map<string, number>(); for (const x of res.rows.filter((y) => y.k === 'a' && y.v)) acts.set(x.v, (acts.get(x.v) ?? 0) + num(x.n))
    const info = res.rows.find((y) => y.k === 'i')
    const v: Enrichment = { actions: [...acts].sort((a, b) => b[1] - a[1]).map(([action, n]) => ({ action, n })), users: top('u'), applications: top('p'), ports: top('d', 5).map(Number).filter((n) => n > 0), protocols: top('r', 2), last_ingest: num(info?.x) || null, events: num(info?.n) }
    enrichCache.set(key, { at: Date.now(), v }); if (enrichCache.size > 2000) enrichCache.delete(enrichCache.keys().next().value as string)
    return v
  } catch { return null }
}
async function enrichRows(rows: CRow[]) {
  const out = new Map<string, Enrichment | null>()
  const queue = [...rows]
  await Promise.all(Array.from({ length: 4 }, async () => { for (let r = queue.shift(); r; r = queue.shift()) out.set(r.id, await enrich(r)) }))
  return rows.map((r) => {
    const e = out.get(r.id)
    return { ...r, user: r.user ?? e?.users[0] ?? null, application: r.application ?? e?.applications[0] ?? null, dst_port: r.dst_port ?? e?.ports[0] ?? null, protocol: r.protocol ?? e?.protocols[0] ?? null,
      telemetry: e ? { actions: e.actions, users: e.users, applications: e.applications, ports: e.ports, last_event_received: e.last_ingest, events: e.events } : null }
  })
}

// ------------------------------------------------------------------ sorting / filtering
const SORTS: Record<string, (a: CRow, b: CRow) => number> = {
  priority: (a, b) => b.priority - a.priority || b.last_seen - a.last_seen,
  risk: (a, b) => (b.risk ?? -1) - (a.risk ?? -1) || b.priority - a.priority,
  recent: (a, b) => b.last_seen - a.last_seen,
  longest: (a, b) => b.life.duration_sec - a.life.duration_sec,
  events: (a, b) => b.events - a.events,
  assets: (a, b) => b.assets - a.assets || b.priority - a.priority,
  severity: (a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity) || b.priority - a.priority,
}
const sortBy = (k: unknown) => SORTS[String(k)] ?? SORTS.priority
const open = (r: CRow) => r.life.state !== 'RESOLVED'
const has = (hay: (string | number | null | undefined)[], needle: string) => hay.some((h) => h != null && String(h).toLowerCase().includes(needle))

/** IPs that carry a user or application in the telemetry, so those filters work on facts the alert row itself does not store. */
async function pairsFor(from: number, to: number, user: string, app: string): Promise<Set<string> | null> {
  if (!user && !app) return null
  const p: Record<string, string | number> = { __f: Math.floor(from), __t: Math.ceil(to) }
  const cond = (t: 'threat' | 'traffic') => [user ? `positionCaseInsensitive(${qc(colOf('src_user', t)!)}, {__u:String}) > 0` : '', app ? `positionCaseInsensitive(${qc(colOf('application', t)!)}, {__a:String}) > 0` : ''].filter(Boolean).join(' AND ')
  if (user) p.__u = user.slice(0, 80)
  if (app) p.__a = app.slice(0, 80)
  const sub = (t: 'threat' | 'traffic') => `SELECT DISTINCT toString(src_ip) AS s, toString(dst_ip) AS d FROM ${TABLE[t]} WHERE event_time >= fromUnixTimestamp({__f:UInt32}) AND event_time < fromUnixTimestamp({__t:UInt32}) AND ${cond(t)} LIMIT 20000`
  try { const r = await query<{ s: string; d: string }>(`${sub('threat')} UNION ALL ${sub('traffic')}`, p); return new Set(r.rows.map((x) => `${x.s}|${x.d}`)) } catch { return new Set() }
}
const ACTIVITY = ['ACTIVE', 'STOPPED', 'UNKNOWN']
const STATES = ['ACTIVE', 'STOPPED', 'RESOLVED', 'UNDER_INVESTIGATION', 'REOPENED', 'UNKNOWN']

async function filtered(b: Body, rows: CRow[], from: number, to: number): Promise<CRow[]> {
  let out = rows
  const sev = SEVS.includes(b.severity) ? (b.severity as Sev) : null
  if (sev) out = out.filter((r) => r.severity === sev)
  const st = (Array.isArray(b.state) ? b.state : b.state ? [b.state] : []).filter((s: string) => STATES.includes(s))
  if (st.length) out = out.filter((r) => st.includes(r.life.state) || (st.includes('ACTIVE') && r.life.activity === 'ACTIVE' && open(r)))
  const ac = (Array.isArray(b.activity) ? b.activity : b.activity ? [b.activity] : []).filter((s: string) => ACTIVITY.includes(s))
  if (ac.length) out = out.filter((r) => ac.includes(r.life.activity) && open(r))
  if (b.assignee === '__none__') out = out.filter((r) => !r.assignee && r.source === 'ml'); else if (b.assignee) out = out.filter((r) => (r.assignee ?? '').toLowerCase() === String(b.assignee).toLowerCase())
  const t = (k: string) => String(b[k] ?? '').trim().toLowerCase().slice(0, 80)
  if (t('ip')) out = out.filter((r) => has([r.src_ip, r.dst_ip], t('ip')))
  if (t('host')) out = out.filter((r) => has([r.src_host, r.dst_host], t('host')))
  if (t('q')) { const s = t('q'); out = out.filter((r) => has([r.id, r.name, r.category, r.src_ip, r.dst_ip, r.src_host, r.dst_host, r.application, r.technique, r.assignee, r.indicator], s)) }
  const pairs = await pairsFor(from, to, String(b.user ?? '').trim(), String(b.application ?? '').trim())
  if (pairs) out = out.filter((r) => pairs.has(`${r.src_ip}|${r.dst_ip}`) || (!r.dst_ip && [...pairs].some((p) => p.startsWith(`${r.src_ip}|`))))
  return out
}

/** Row exposed to the browser. Lifecycle fields are copied up so the table needs no nested access. */
const pub = (r: CRow) => r

// ------------------------------------------------------------------ overview
const bucketsFor = (from: number, to: number, n = 12) => { const w = Math.max(1, Math.ceil((to - from) / n)); return { w, idx: (t: number) => Math.min(n - 1, Math.max(0, Math.floor((t - from) / w))), n } }

export const cmdOverview: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const sc = scopeOf(b), from = Math.floor(sc.from), to = Math.ceil(sc.to)
  if (!(to > from) || !(from > 0)) throw bad('from/to are required')
  const cfg = lifecycleConfig(process.env, b), span = to - from, pf = from - span, pt = from
  const { rows, truncated, tele, raw } = await loadRows(from, to, cfg)
  const [prevMl, prevTi, prevResMl, prevResTi] = await Promise.all([
    all<any>('SELECT severity, count(*)::int AS n FROM ml_alerts WHERE NOT suppressed AND last_seen >= ? AND first_seen <= ? GROUP BY severity', pf, pt),
    all<any>('SELECT severity, count(*)::int AS n FROM ti_detections WHERE NOT suppressed AND last_seen >= ? AND first_seen <= ? GROUP BY severity', pf, pt).catch(() => []),
    get<any>("SELECT count(*)::int AS n FROM ml_alerts WHERE NOT suppressed AND status IN ('resolved','false_positive') AND status_at >= ? AND status_at < ?", pf, pt),
    get<any>("SELECT count(*)::int AS n FROM ti_detections WHERE NOT suppressed AND status IN ('resolved','false_positive') AND status_at >= ? AND status_at < ?", pf, pt).catch(() => ({ n: 0 })),
  ])
  const prev: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const x of [...prevMl, ...prevTi]) prev[sevOf(x.severity)] += Number(x.n)
  const bk = bucketsFor(from, to), spark = () => new Array<number>(bk.n).fill(0)
  const card = (s: Sev) => {
    const mine = rows.filter((r) => r.severity === s), sp = spark()
    for (const r of mine) sp[bk.idx(r.first_seen)]++
    const resolved = mine.filter((r) => !open(r)).length, active = mine.filter((r) => open(r) && r.life.activity === 'ACTIVE').length
    return { total: mine.length, previous: prev[s], active, resolved, unknown: mine.filter((r) => open(r) && r.life.activity === 'UNKNOWN').length, spark: sp }
  }
  const activeRows = rows.filter((r) => open(r) && r.life.activity === 'ACTIVE'), closed = rows.filter((r) => !open(r))
  const spA = spark(), spR = spark()
  for (const r of activeRows) spA[bk.idx(r.last_seen)]++
  for (const r of closed) if (r.resolved_at) spR[bk.idx(r.resolved_at)]++
  const resolvedNow = closed.filter((r) => r.resolved_at != null && r.resolved_at >= from && r.resolved_at <= to).length
  const cards = {
    critical: card('critical'), high: card('high'), medium: card('medium'), low: card('low'),
    active: { total: activeRows.length, previous: null, active: activeRows.length, resolved: 0, unknown: rows.filter((r) => open(r) && r.life.activity === 'UNKNOWN').length, spark: spA, note: 'Live state: the previous period has no comparable value because activity is derived from telemetry now, not stored historically.' },
    resolved: { total: resolvedNow, previous: Number(prevResMl?.n ?? 0) + Number(prevResTi?.n ?? 0), active: 0, resolved: resolvedNow, unknown: 0, spark: spR },
  }

  // Top 10: open critical alerts, selected and ordered by the chosen criterion (default: composite priority)
  const topSort = String(b.sort ?? 'priority')
  const crit = rows.filter((r) => r.severity === 'critical' && (b.include_resolved ? true : open(r)))
  const top = crit.sort(sortBy(topSort)).slice(0, 10)
  const top10 = await enrichRows(top)

  const recent = [...activeRows].sort(SORTS.recent).slice(0, 12)
  const resolvedHistory = [...closed].sort((a, b2) => (b2.resolved_at ?? b2.last_seen) - (a.resolved_at ?? a.last_seen)).slice(0, 12)

  // trends: alerts first detected per interval, per severity
  const trends = Array.from({ length: bk.n }, (_, i) => ({ t: from + i * bk.w, critical: 0, high: 0, medium: 0, low: 0 }))
  for (const r of rows) trends[bk.idx(r.first_seen)][r.severity]++

  const tally = <K,>(items: CRow[], key: (r: CRow) => K | null, extra: (r: CRow, acc: any) => void = () => {}) => {
    const m = new Map<K, any>()
    for (const r of items) { const k = key(r); if (k == null) continue; const a = m.get(k) ?? { key: k, alerts: 0, active: 0, max_risk: 0, critical: 0 }; a.alerts++; if (open(r) && r.life.activity === 'ACTIVE') a.active++; a.max_risk = Math.max(a.max_risk, r.risk ?? 0); if (r.severity === 'critical') a.critical++; extra(r, a); m.set(k, a) }
    return [...m.values()].sort((x, y) => y.critical - x.critical || y.active - x.active || y.alerts - x.alerts).slice(0, 8)
  }
  const top_targets = tally(rows, (r) => r.dst_host ?? r.dst_ip, (r, a) => { a.ip = r.dst_ip; a.host = r.dst_host })
  const top_sources = tally(rows, (r) => r.src_ip, (r, a) => { a.host = r.src_host })

  let apps: { application: string; events: number }[] = []
  try {
    const r = await tr.q('threat events by application', `SELECT ${qc(colOf('application', 'threat')!)} AS application, count() AS events FROM ${TABLE.threat}
      WHERE event_time >= fromUnixTimestamp({__f:UInt32}) AND event_time < fromUnixTimestamp({__t:UInt32}) AND ${qc(colOf('application', 'threat')!)} != '' AND severity IN ('critical','high','medium') GROUP BY application ORDER BY events DESC LIMIT 8`, { __f: from, __t: to })
    apps = r.rows.map((x: any) => ({ application: x.application, events: num(x.events) }))
  } catch { /* the application list is optional context */ }

  const t = now(), newest = tele.newest
  return tr.reply({
    as_of: t, window: { from, to, previous: { from: pf, to: pt } }, truncated,
    config: { active_window_sec: cfg.activeWindowSec, telemetry_stale_sec: cfg.telemetryStaleSec },
    telemetry: { newest_traffic: raw.traffic, newest_threat: raw.threat, newest, age_sec: newest ? t - newest : null, fresh: newest ? t - newest <= cfg.telemetryStaleSec : null, error: raw.error ?? null },
    cards, top10: { sort: topSort, total_open_critical: crit.length, rows: top10 }, active_attacks: recent.map(pub), recent_activity: [...rows].sort(SORTS.recent).slice(0, 12).map(pub), resolved_history: resolvedHistory.map(pub),
    trends: { interval_sec: bk.w, buckets: trends }, top_targets, top_sources, top_applications: apps,
    notes: ['Severity is the detection severity. Activity (ACTIVE / STOPPED / UNKNOWN) is derived from telemetry and kept separate from the analyst workflow (resolved, investigating, reopened).', 'Ended is shown only from an analyst resolution: silence alone is reported as STOPPED / inactivity suspected.', 'Risk is the platform score where one is recorded; CSIRT-Fin findings carry none and are ranked by severity, confidence and asset criticality.'],
  })
}

// ------------------------------------------------------------------ list (one severity section)
export const cmdList: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const sc = scopeOf(b), from = Math.floor(sc.from), to = Math.ceil(sc.to)
  if (!(to > from) || !(from > 0)) throw bad('from/to are required')
  const cfg = lifecycleConfig(process.env, b)
  const { rows, truncated } = await loadRows(from, to, cfg)
  const list = (await filtered(b, rows, from, to)).sort(sortBy(b.sort ?? 'recent'))
  if (b.export === true) return tr.reply({ rows: list.slice(0, 10_000).map(pub), total: list.length, truncated: truncated || list.length > 10_000 })
  const size = Math.min(100, Math.max(5, Math.floor(Number(b.page_size)) || 25)), page = Math.max(0, Math.floor(Number(b.page)) || 0)
  const slice = list.slice(page * size, page * size + size)
  const by = (k: (r: CRow) => string) => list.reduce<Record<string, number>>((m, r) => ((m[k(r)] = (m[k(r)] ?? 0) + 1), m), {})
  return tr.reply({ rows: await enrichRows(slice), total: list.length, page, page_size: size, truncated, by_state: by((r) => r.life.state), by_activity: by((r) => r.life.activity) })
}

// ------------------------------------------------------------------ one alert, in full
const AUTH_APPS = /^(ssh|telnet|rdp|ms-rdp|ldap|kerberos|radius|tacacs|ftp|smb|ms-ds-smb|winrm|vnc|rlogin|pop3|imap|smtp)(-|$)/i
const kindOfAction = (a: string) => (/^allow/i.test(a) ? 'allowed' : /^reset/i.test(a) ? 'reset' : /^drop/i.test(a) ? 'dropped' : /^(deny|block)/i.test(a) ? 'blocked' : /^alert/i.test(a) ? 'alert-only' : a || 'unknown')

export const cmdAlert: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const id = String(b.id ?? '')
  if (!/^(ti-\d{1,12}|[A-Za-z0-9_-]{6,64})$/.test(id)) throw bad('invalid id')
  const cfg = lifecycleConfig(process.env, b)
  // load a window wide enough to hold this alert and its relatives
  const span = 30 * 86400, t0 = now()
  const { rows, tele } = await loadRows(t0 - span, t0 + 60, cfg)
  let row = rows.find((r) => r.id === id)
  if (!row) {
    // older than the lookback: load just this record
    const wide = await loadRows(1, t0 + 60, cfg); row = wide.rows.find((r) => r.id === id)
    if (!row) throw new ApiError('bad_request', 'Alert not found', 404)
  }
  const r = row
  const ml = r.source === 'ml' ? await get<any>('SELECT * FROM ml_alerts WHERE id = ?', r.ref) : null
  const ti = r.source === 'ti' ? await get<any>('SELECT * FROM ti_detections WHERE id = ?', Number(r.ref)) : null
  const [events, notes] = r.source === 'ml'
    ? await Promise.all([all<any>('SELECT id, ts, actor, kind, from_value, to_value, comment FROM ml_alert_events WHERE alert_id = ? ORDER BY id', r.ref), all<any>('SELECT id, ts, author, body FROM ml_alert_notes WHERE alert_id = ? ORDER BY id', r.ref)])
    : [[], ti?.note ? [{ id: 0, ts: Number(ti.status_at ?? ti.updated_at), author: ti.status_by ?? 'analyst', body: String(ti.note) }] : []]

  // ---- telemetry for this alert's address pair
  const winFrom = Math.max(r.first_seen - 300, r.last_seen - 7 * 86400), winTo = r.last_seen + 300
  const { where, p } = pairWhere(r.src_ip, r.dst_ip, winFrom + 300, winTo - 300)
  const c = (fid: string, t: 'threat' | 'traffic') => qc(colOf(fid, t) ?? fid)
  const ev = async (t: 'threat' | 'traffic') => {
    const cols = t === 'threat'
      ? ['severity', 'threat_name', 'threat_id', 'threat_category', 'url_or_filename', 'application', 'rule', 'src_port', 'dst_port', 'src_user', 'session_id', 'serial_number', 'sequence_number', 'protocol', 'action']
      : ['application', 'rule', 'src_port', 'dst_port', 'src_user', 'dst_user', 'session_id', 'serial_number', 'sequence_number', 'protocol', 'action', 'bytes', 'session_end_reason']
    try { return (await tr.q(`${t} events`, `SELECT toUnixTimestamp(event_time) AS t, toUnixTimestamp(ingest_time) AS ingested, ${cols.map((x) => { try { return sel(x, t) } catch { return `'' AS ${x}` } }).join(', ')} FROM ${TABLE[t]} ${where} ORDER BY event_time DESC LIMIT 200`, p)).rows } catch { return [] as any[] }
  }
  const [threatEv, trafficEv] = await Promise.all([ev('threat'), ev('traffic')])
  const histo = async () => {
    const iv = Math.max(60, Math.ceil((winTo - winFrom) / 60 / 60) * 60)
    try {
      const x = await tr.q('activity histogram', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${iv} SECOND)) AS t, count() AS n, countIf(action = 'allow') AS allowed FROM (
        SELECT event_time, action FROM ${TABLE.threat} ${where} UNION ALL SELECT event_time, action FROM ${TABLE.traffic} ${where}) GROUP BY t ORDER BY t`, p)
      return { interval_sec: iv, buckets: x.rows.map((y: any) => ({ t: num(y.t), n: num(y.n), allowed: num(y.allowed) })) }
    } catch { return { interval_sec: 0, buckets: [] as { t: number; n: number; allowed: number }[] } }
  }
  const histogram = await histo()
  const peak = histogram.buckets.reduce<{ t: number; n: number } | null>((m, x) => (!m || x.n > m.n ? x : m), null)

  const actions = new Map<string, number>()
  for (const e of [...threatEv, ...trafficEv]) { const k = kindOfAction(String(e.action ?? '')); actions.set(k, (actions.get(k) ?? 0) + 1) }
  const uniq = (k: string, rows2: any[]) => [...new Set(rows2.map((e) => String(e[k] ?? '')).filter(Boolean))]
  const allEv = [...threatEv, ...trafficEv]
  const users = uniq('src_user', allEv).slice(0, 10), apps = uniq('application', allEv).slice(0, 10), rules = uniq('rule', allEv).slice(0, 10)

  // ---- timeline: only events the data supports
  type TL = { t: number; kind: string; title: string; detail?: string; severity?: string; action?: string; ref?: any }
  const tl: TL[] = []
  tl.push({ t: r.first_seen, kind: 'first_detection', title: 'First detection', detail: `${r.name}` })
  for (const e of threatEv.slice(0, 120)) tl.push({ t: num(e.t), kind: 'detection', title: String(e.threat_name || 'Threat event'), severity: String(e.severity || ''), action: kindOfAction(String(e.action ?? '')), detail: `${e.application || 'app n/a'} · ${e.src_ip ?? r.src_ip}:${e.src_port ?? ''} → ${e.dst_ip ?? r.dst_ip}:${e.dst_port ?? ''}`, ref: { source: 'threat', ...e } })
  for (const e of trafficEv.slice(0, 120)) {
    const auth = AUTH_APPS.test(String(e.application ?? ''))
    tl.push({ t: num(e.t), kind: auth ? 'authentication' : 'firewall', title: auth ? `Session on authentication service (${e.application})` : `Firewall ${kindOfAction(String(e.action ?? ''))}`, action: kindOfAction(String(e.action ?? '')), detail: `${e.application || 'app n/a'} · rule ${e.rule || 'n/a'} · ${e.protocol || ''}/${e.dst_port ?? ''}`, ref: { source: 'traffic', ...e } })
  }
  if (peak && peak.n > 1) tl.push({ t: peak.t, kind: 'peak', title: 'Peak activity', detail: `${peak.n} events in one ${durationText(histogram.interval_sec)} interval` })
  tl.push({ t: r.last_seen, kind: 'last_activity', title: 'Last observed activity' })
  for (const x of events) {
    if (x.kind === 'created') continue
    tl.push({ t: Number(x.ts), kind: x.kind === 'note' ? 'analyst' : x.kind === 'status' && ['resolved', 'false_positive'].includes(x.to_value) ? 'resolution' : x.kind === 'status' && x.actor === 'engine' ? 'reopened' : 'analyst', title: x.kind === 'status' ? `Status: ${x.from_value ?? '—'} → ${x.to_value}` : x.kind === 'assigned' ? `Assigned to ${x.to_value ?? 'nobody'}` : x.kind === 'severity' ? `Severity ${x.from_value} → ${x.to_value}` : `Note`, detail: x.comment || undefined, ref: { actor: x.actor } })
  }
  tl.sort((a, b2) => a.t - b2.t)

  // ---- MITRE
  const mitre = r.mitre.map((m) => {
    const base = m.id.split('.')[0], res = resolveTechnique(base) ?? resolveTechnique(m.id), tech = TECHNIQUES[m.id] ?? TECHNIQUES[base]
    const tactic = res ? { id: res.tacticId, name: res.tactic } : tech?.tactics?.[0] ? { id: tech.tactics[0], name: TACTICS[tech.tactics[0]]?.name ?? tech.tactics[0] } : null
    return { id: m.id, technique: tech?.name ?? m.name, sub_technique: m.id.includes('.') ? m.id : null, tactic, confidence: m.confidence ?? null, basis: 'Mapped by the platform from the detection category and firewall signature (rule-based, not analyst-confirmed).' }
  })

  // ---- related activity
  const rel = rows.filter((x) => x.id !== r.id)
  const sameSrc = r.src_ip ? rel.filter((x) => x.src_ip === r.src_ip || x.dst_ip === r.src_ip).slice(0, 20) : []
  const sameDst = r.dst_ip ? rel.filter((x) => x.dst_ip === r.dst_ip || x.src_ip === r.dst_ip).slice(0, 20) : []
  const sameInv = r.investigation_id ? rel.filter((x) => x.investigation_id === r.investigation_id).slice(0, 20) : []
  const previous = rel.filter((x) => !open(x) && (x.src_ip === r.src_ip || x.dst_ip === r.dst_ip)).slice(0, 10)
  const similar = rel.filter((x) => x.category === r.category && x.src_ip !== r.src_ip).slice(0, 10)

  // ---- relationship graph: IP -> Host -> User -> Application -> Alert -> Incident. confirmed = both ends appear together in one record; inferred = correlation only
  type N = { id: string; type: string; label: string }; type E = { from: string; to: string; basis: 'confirmed' | 'inferred'; why: string }
  const nodes = new Map<string, N>(), edges: E[] = []
  const nd = (type: string, label: string | null) => { if (!label) return null; const k = `${type}:${label}`; if (!nodes.has(k)) nodes.set(k, { id: k, type, label }); return k }
  const ed = (a: string | null, b2: string | null, basis: E['basis'], why: string) => { if (a && b2 && !edges.some((e) => e.from === a && e.to === b2)) edges.push({ from: a, to: b2, basis, why }) }
  const nSrc = nd('ip', r.src_ip), nDst = nd('ip', r.dst_ip), nAlert = nd('alert', r.id), nHostS = nd('host', r.src_host), nHostD = nd('host', r.dst_host)
  ed(nSrc, nHostS, 'confirmed', 'hostname recorded on the alert for this source'); ed(nDst, nHostD, ml ? 'inferred' : 'confirmed', ml ? 'destination mapped to a server through the inventory (an address-to-name mapping, not seen in the same log record)' : 'host recorded on the finding')
  for (const u of users) { const nu = nd('user', u); ed(nSrc, nu, 'confirmed', 'user and source IP in the same firewall log record'); for (const a of apps.slice(0, 4)) ed(nu, nd('application', a), 'inferred', 'user and application appear in the same alert window, not necessarily the same session') }
  if (!users.length) for (const a of apps.slice(0, 4)) ed(nSrc, nd('application', a), 'confirmed', 'application seen in logs between these addresses')
  for (const a of apps.slice(0, 4)) ed(nd('application', a), nAlert, 'confirmed', 'application seen in the alert\'s own firewall events')
  ed(nSrc, nAlert, 'confirmed', 'source address of the alert'); ed(nDst, nAlert, 'confirmed', 'destination address of the alert'); ed(nHostD, nAlert, 'inferred', 'server mapped from destination IP')
  if (r.investigation_id) ed(nAlert, nd('incident', r.investigation_id), 'inferred', `grouped into this incident by the correlation engine (${sameInv.length + 1} detections)`)

  const reputation = ml?.summary?.reputation ?? null
  const aws = ml?.summary?.aws ?? null
  const brief = ml?.summary?.brief ?? null
  const base = enrichRows([r]).then((x) => x[0])
  const life = r.life
  const recommended = brief?.next_action ?? ml?.summary?.brief?.next_action ?? ti?.evidence?.next_action ?? (life.state === 'RESOLVED' ? 'Resolved by an analyst. Reopen if the activity returns.' : life.activity === 'ACTIVE' ? `Activity is current. Confirm the destination ${r.dst_ip ?? ''} is contained, then record the result in Investigation & Response.` : life.activity === 'UNKNOWN' ? 'Telemetry is not current: restore the feed or check the firewall directly before concluding anything.' : 'Activity has stopped but the end is not confirmed. Run a hunt for this source after the last event and record the outcome.')
  const total = (k: string) => [...actions].filter(([x]) => x === k).reduce((s, [, n]) => s + n, 0)

  return tr.reply({
    alert: await base, as_of: t0, telemetry: { newest: tele.newest, fresh: tele.newest ? t0 - tele.newest <= cfg.telemetryStaleSec : null },
    workflow: { status: r.status_raw, assignee: r.assignee, reopened: r.reopened, assigned_at: ml?.assigned_at ?? null, assigned_by: ml?.assigned_by ?? null, status_by: ml?.status_by ?? ti?.status_by ?? null, status_at: ml?.status_at ?? ti?.status_at ?? null, can_assign: r.source === 'ml', can_act: r.source === 'ml' },
    summary: { text: brief?.headline ?? ml?.summary?.severity_reason ?? ti?.evidence?.verdict ?? `${r.name} from ${r.src_ip ?? 'an unrecorded source'} to ${r.dst_ip ?? 'an unrecorded destination'}.`, outcome: brief?.outcome_statement ?? null, outcome_state: brief?.outcome_state ?? null, compromise: brief?.compromise_label ?? null, recommended, severity_reason: ml?.summary?.severity_reason ?? null,
      classification: { observed: 'Counts, timestamps, addresses and firewall actions below are read from stored logs.', rule_based: r.source === 'ml' ? 'Severity, risk score, outcome statement and MITRE mapping are conclusions of platform rules and models.' : 'Severity and verdict are conclusions of the CSIRT-Fin rule.', analyst_confirmed: events.some((x: any) => x.actor && x.actor !== 'engine') ? 'Status changes and notes by analysts are listed in the response tab.' : 'No analyst has confirmed or changed anything yet.' } },
    outcomes: { observed_actions: [...actions].map(([action, n]) => ({ action, n })), allowed: total('allowed'), blocked: total('blocked'), reset: total('reset'), dropped: total('dropped'), basis: `Counted over the ${allEv.length} most recent matching firewall log records (up to 200 per log type). Not a statement that the attack succeeded or failed.` },
    source_destination: {
      src_ip: r.src_ip, dst_ip: r.dst_ip, src_host: r.src_host, dst_host: r.dst_host, direction: r.direction,
      src_scope: r.src_ip ? ipScope(r.src_ip).scope : null, dst_scope: r.dst_ip ? ipScope(r.dst_ip).scope : null,
      ports: [...new Set([r.dst_port, ...uniq('dst_port', allEv).map(Number)].filter((x) => x != null && Number(x) > 0))].slice(0, 12), protocols: uniq('protocol', allEv).slice(0, 5), users, applications: apps, rules,
      targets: arr(ml?.summary?.targets_resolved).slice(0, 10), reputation, aws,
      geolocation: 'Source country is the firewall-recorded location (see IP investigation); city and ASN are not collected.',
    },
    timeline: { events: tl, histogram, peak, window: { from: winFrom, to: winTo }, truncated: threatEv.length >= 200 || trafficEv.length >= 200, gaps: ['No endpoint-security (EDR) telemetry source is connected, so endpoint detections cannot be shown.'] },
    evidence: {
      signatures: arr(brief?.signatures).slice(0, 20), ids_ips: threatEv.slice(0, 50).map((e) => ({ t: num(e.t), name: e.threat_name, id: e.threat_id, category: e.threat_category, severity: e.severity, action: e.action, session_id: e.session_id, serial_number: e.serial_number, sequence_number: e.sequence_number })),
      flows: trafficEv.slice(0, 50).map((e) => ({ t: num(e.t), application: e.application, rule: e.rule, protocol: e.protocol, src_port: e.src_port, dst_port: e.dst_port, action: e.action, bytes: e.bytes, end_reason: e.session_end_reason, session_id: e.session_id })),
      http: threatEv.filter((e) => e.url_or_filename).slice(0, 30).map((e) => ({ t: num(e.t), url_or_filename: e.url_or_filename, threat: e.threat_name })),
      dns: trafficEv.filter((e) => /^dns/i.test(String(e.application ?? ''))).slice(0, 30).map((e) => ({ t: num(e.t), application: e.application, dst_port: e.dst_port, action: e.action })),
      tls: null, endpoint: null,
      not_collected: ['TLS metadata (JA3/SNI/certificates) is not stored by the current firewall log feed.', 'Endpoint (EDR) detections are not collected.', 'DNS query names are not in firewall logs; only DNS sessions are shown.'],
      log_refs: [...threatEv.slice(0, 10).map((e) => ({ type: 'threat', serial_number: e.serial_number, sequence_number: e.sequence_number, session_id: e.session_id, t: num(e.t) })), ...trafficEv.slice(0, 10).map((e) => ({ type: 'traffic', serial_number: e.serial_number, sequence_number: e.sequence_number, session_id: e.session_id, t: num(e.t) }))],
      observed: ml?.summary?.observed ?? ti?.evidence?.observed ?? null, baseline: ml?.summary?.baseline ?? null, rule_evidence: arr(ml?.summary?.evidence), limitations: arr(ti?.evidence?.limitations), indicator: r.indicator,
    },
    mitre: { mappings: mitre, catalog_note: 'Technique names come from the bundled MITRE ATT&CK catalog. A mapping describes what the signature represents, not proof that the attacker reached that stage.' },
    related: { same_source: sameSrc.map(pub), same_destination: sameDst.map(pub), same_incident: sameInv.map(pub), previous: previous.map(pub), similar: similar.map(pub), users, hostnames: [...new Set([...sameSrc, ...sameDst].flatMap((x) => [x.src_host, x.dst_host]).filter(Boolean))].slice(0, 12), applications: apps },
    graph: { nodes: [...nodes.values()], edges, legend: { confirmed: 'Both ends appear together in one stored record.', inferred: 'Linked by correlation (shared address, time or mapping); not seen in a single record.' } },
    response: { events, notes, audit_note: 'Every status change, assignment and note is written to the audit trail with the analyst login and time.' },
  })
}

// ------------------------------------------------------------------ IP correlation
export const cmdIp: H = async (b, ctx) => {
  const ip = String(b.ip ?? '').trim()
  if (!IP_RE.test(ip)) throw bad('A valid IP address is required')
  const sc = scopeOf(b), cfg = lifecycleConfig(process.env, b)
  const profile = (await ipProfile({ ...b, scope: { from: sc.from, to: sc.to, filters: {} } }, ctx)).data as any
  const wide = await loadRows(Math.min(Math.floor(sc.from), now() - 30 * 86400), now() + 60, cfg)
  const mine = wide.rows.filter((r) => r.src_ip === ip || r.dst_ip === ip).sort(SORTS.recent)
  const internal = !!profile.classification?.internal
  const isInt = (x: string) => { const s = ipScope(x).scope; return s === 'private' || s === 'loopback' || s === 'link-local' || s === 'cgnat' }
  const side = (peers: any[], role: 'src' | 'dst') => peers.map((p) => ({ ip: p.key, events: num(p.events), denied: num(p.denied), bytes: num(p.bytes), country: p.country ?? null, class: internal && isInt(p.key) ? 'east_west' : role === 'src' ? (internal ? 'outbound' : 'inbound') : (internal ? 'inbound' : 'outbound') }))
  const outPeers = side(arr(profile.top?.peers_as_source), 'src'), inPeers = side(arr(profile.top?.peers_as_destination), 'dst')
  // users on the same log lines as this address
  let users: { user: string; events: number }[] = []
  try {
    const f = Math.floor(sc.from), t = Math.ceil(sc.to), tb = (k: 'traffic' | 'threat') => `SELECT ${qc(colOf('src_user', k)!)} AS u, count() AS n FROM ${TABLE[k]} WHERE event_time >= fromUnixTimestamp({__f:UInt32}) AND event_time < fromUnixTimestamp({__t:UInt32}) AND (src_ip = {__ip:String} OR dst_ip = {__ip:String}) AND ${qc(colOf('src_user', k)!)} != '' GROUP BY u`
    const r = await query<{ u: string; n: number }>(`SELECT u, sum(n) AS events FROM (${tb('traffic')} UNION ALL ${tb('threat')}) GROUP BY u ORDER BY events DESC LIMIT 10`, { __f: f, __t: t, __ip: ip })
    users = r.rows.map((x: any) => ({ user: x.u, events: num(x.events) }))
  } catch { /* users are optional context */ }
  const asSrc = profile.traffic_as_source, asDst = profile.traffic_as_destination
  const patterns: { text: string; basis: 'rule' }[] = []
  if (num(profile.top?.ports_contacted?.length) >= 8) patterns.push({ text: `Contacted ${profile.top.ports_contacted.length}+ different destination ports (possible scanning).`, basis: 'rule' })
  if (asSrc && num(asSrc.denied) > 0 && num(asSrc.denied) / Math.max(1, num(asSrc.events)) > 0.5) patterns.push({ text: `${Math.round((100 * num(asSrc.denied)) / num(asSrc.events))}% of its outbound sessions were denied.`, basis: 'rule' })
  if (num(profile.threats_as_source?.events) > 0) patterns.push({ text: `It is the source of ${num(profile.threats_as_source.events)} firewall threat events.`, basis: 'rule' })
  const idx = new Map<string, { id: string; type: string; label: string }>(); const edges: any[] = []
  const nn = (type: string, label: string) => { const k = `${type}:${label}`; if (!idx.has(k)) idx.set(k, { id: k, type, label }); return k }
  const me = nn('ip', ip)
  for (const r of mine.slice(0, 12)) { const al = nn('alert', r.id), other = r.src_ip === ip ? r.dst_ip : r.src_ip; if (other) edges.push({ from: me, to: nn('ip', other), basis: 'confirmed', why: 'addresses of the same alert' }); edges.push({ from: me, to: al, basis: 'confirmed', why: 'address of the alert' }); const h = r.src_ip === ip ? r.src_host : r.dst_host; if (h) edges.push({ from: me, to: nn('host', h), basis: r.src_ip === ip ? 'confirmed' : 'inferred', why: r.src_ip === ip ? 'hostname on the alert' : 'inventory mapping' }); if (r.investigation_id) edges.push({ from: al, to: nn('incident', r.investigation_id), basis: 'inferred', why: 'correlation engine grouping' }) }
  for (const u of users.slice(0, 5)) edges.push({ from: me, to: nn('user', u.user), basis: 'confirmed', why: 'same firewall log record' })
  for (const a of [...arr(profile.top?.apps_as_source), ...arr(profile.top?.apps_as_destination)].slice(0, 5)) edges.push({ from: me, to: nn('application', a.key), basis: 'confirmed', why: 'application in firewall logs for this address' })
  return { data: { ip, profile, alerts: mine.slice(0, 100).map(pub), alert_counts: { total: mine.length, active: mine.filter((r) => open(r) && r.life.activity === 'ACTIVE').length, resolved: mine.filter((r) => !open(r)).length },
    inbound: inPeers, outbound: outPeers, east_west: [...inPeers, ...outPeers].filter((p) => p.class === 'east_west'), users, patterns,
    totals: { connections: num(asSrc?.events) + num(asDst?.events), as_source: num(asSrc?.events), as_destination: num(asDst?.events) },
    graph: { nodes: [...idx.values()], edges, legend: { confirmed: 'Both ends appear together in one stored record.', inferred: 'Linked by correlation or mapping.' } } }, meta: { queries: [], sql_visible: false } }
}

// ------------------------------------------------------------------ bulk assignment
export const cmdBulkAssign: H = async (b, ctx) => {
  const ids = (Array.isArray(b.ids) ? b.ids : []).map(String)
  if (!ids.length || ids.length > 200) throw bad('Select between 1 and 200 alerts')
  const results: { id: string; ok: boolean; error?: string }[] = []
  for (const id of ids) {
    if (id.startsWith('ti-')) { results.push({ id, ok: false, error: 'CSIRT-Fin findings cannot be assigned' }); continue }
    try { await alertAssign({ id, assignee: b.assignee, comment: b.comment ?? 'bulk assignment' }, ctx); results.push({ id, ok: true }) } catch (e) { results.push({ id, ok: false, error: (e as Error).message }) }
  }
  await audit({ type: 'ML_ALERT_BULK_ASSIGN', meta: { actor_login: ctx.user, assignee: b.assignee ?? null, requested: ids.length, succeeded: results.filter((x) => x.ok).length } })
  return { data: { results }, meta: { queries: [], sql_visible: false } }
}

// ------------------------------------------------------------------ live pipeline status
export const cmdStatus: H = async (b, ctx) => {
  const cfg = lifecycleConfig(process.env, b), t = now()
  const raw = await telemetry(), tele = teleOf(raw)
  const [ks, hb, corr, ops] = await Promise.all([
    kafkaStats().catch((e) => ({ stats: [], error: (e as Error).message })),
    get<{ value: string }>("SELECT value FROM ml_sync WHERE key = 'notifier_heartbeat'").catch(() => undefined),
    get<{ t: number }>('SELECT max(updated_at)::bigint AS t FROM ml_alerts').catch(() => undefined),
    all<any>("SELECT key, category, severity, title, opened_at FROM ops_alerts WHERE status = 'open' ORDER BY opened_at DESC LIMIT 10").catch(() => [] as any[]),
  ])
  const hbAt = hb ? Number(hb.value) : null, corrAt = corr?.t != null ? Number(corr.t) : null
  const consumers = (ks as any).stats.map((s: any) => ({ table: s.table, last_poll: s.lastPoll, last_commit: s.lastCommit, error: s.lastException && t - s.lastException.at < 3600 ? s.lastException.text : null, healthy: s.lastPoll != null && t - s.lastPoll < 300 && !(s.lastException && t - s.lastException.at < 3600) }))
  return { data: {
    now: t, thresholds: { active_window_sec: cfg.activeWindowSec, telemetry_stale_sec: cfg.telemetryStaleSec },
    telemetry: { newest: tele.newest, newest_traffic: raw.traffic, newest_threat: raw.threat, age_sec: tele.newest ? t - tele.newest : null, fresh: feedState(tele, t, cfg), error: raw.error ?? null },
    ingestion: { consumers, error: (ks as any).error ?? null, ok: consumers.length > 0 && consumers.every((c: any) => c.healthy) ? true : consumers.length ? false : null },
    alert_engine: { heartbeat_at: hbAt, age_sec: hbAt ? t - hbAt : null, ok: hbAt ? t - hbAt < 300 : null, open_issues: ops },
    correlation: { last_update_at: corrAt, age_sec: corrAt ? t - corrAt : null },
  }, meta: { queries: [], sql_visible: false } }
}
const feedState = (tele: Telemetry, t: number, cfg: LifecycleConfig) => (tele.error || tele.newest == null ? null : t - tele.newest <= cfg.telemetryStaleSec)
