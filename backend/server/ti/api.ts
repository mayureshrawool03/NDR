// HTTP handlers of the CSIRT-Fin module (reached through the v4 route table: session, CSRF, base permission and rate limits already applied). Each handler that changes anything
// checks its own, more specific permission and is audited. Nothing here can change a firewall; enforcement endpoints only move a request through the audited workflow (enforce.ts).
import { audit } from '../auth/audit.ts'
import { all, get, now, run } from '../auth/db.ts'
import { hit } from '../auth/rateLimit.ts'
import { ApiError } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import type { H } from '../v4/explore.ts'
import { loadAiConfig } from '../ai/config.ts'
import * as aiStore from '../ai/store.ts'
import { normalizeIp } from '../inventory/model.ts'
import { loadBundledAdvisories } from './advisories.ts'
import * as ai from './ai.ts'
import { tiConfig } from './config.ts'
import { effectiveRules, telemetryStatus } from './detect.ts'
import { detectionSummary, getDetection, getState, listDetections, resetRuleSettings, saveRuleSettings, setDetectionStatus, type DetStatus } from './detStore.ts'
import * as E from './enforce.ts'
import * as H_ from './health.ts'
import * as hosts from './host.ts'
import * as hunt from './hunt.ts'
import { IMPORT_LIMITS, SOURCE_ID, parseJsonInput, parseTextInput, type SourceMeta } from './importer.ts'
import { IOC_TYPES, TYPE_INFO, parseCidr } from './ioc.ts'
import * as ioc from './iocStore.ts'
import { DEFAULT_NOTIFY, notifySettings, sendTi } from './notify.ts'
import * as notifyLib from './notify.ts'
import { providerRanges, resetProviderCache } from './providers.ts'
import { RULE, RULES, UNSUPPORTED, defaultsFor, validateParams } from './rules.ts'
import { assessBlock } from './safety.ts'
import { lastScan, runScan } from './scan.ts'
import { holder } from './lease.ts'

type Body = Record<string, any>
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const bad = (m: string, status = 400) => new ApiError('bad_request', m, status)
const need = (ctx: Ctx, p: string, what = 'this action') => { if (!ctx.permissions.has(p)) throw new ApiError('forbidden', `You do not have permission for ${what} (${p}).`, 403) }
const limit = (ctx: Ctx, key: string, n: number, per = 60) => { const g = hit(`ti:${key}:${ctx.user}`, n, per); if (!g.ok) throw new ApiError('rate_limited', `Too many requests. Try again in ${g.retryAfter} s.`, 429) }
const int = (v: unknown, d: number, lo: number, hi: number) => { const n = Math.floor(Number(v)); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d }
const str = (v: unknown, max = 300) => (typeof v === 'string' ? v.trim().slice(0, max) : '')
const ipOf = (v: unknown) => { const n = typeof v === 'string' ? normalizeIp(v.replace(/\[\.\]/g, '.')) : null; if (!n) throw bad('a valid IP address is required'); return n }
const aud = (type: any, ctx: Ctx, meta: Record<string, string | number | boolean | null> = {}) => audit({ type, meta: { actor_login: ctx.user, ...meta } }).catch((e) => console.warn('audit failed:', (e as Error).message))
const approver = (ctx: Ctx): E.Approver => ({ user: ctx.user, permissions: ctx.permissions })

// ================================================================ overview and coverage
export const overview: H = async () => {
  const [iocs, dets, scan, rules] = await Promise.all([ioc.iocSummary(), detectionSummary(86400), lastScan(), effectiveRules()])
  const tel = await telemetryStatus().catch((e) => ({ error: (e as Error).message }))
  const cfg = tiConfig()
  const lease = await holder('scan')
  return reply({
    indicators: iocs, detections: dets, telemetry: tel, scan: scan ? { ...scan, running: !!lease } : null, scan_enabled: cfg.detection, scan_interval_sec: cfg.scanIntervalSec,
    enforcement: { enabled: cfg.enforcementEnabled, mode: E.mode(cfg), note: cfg.enforcementEnabled ? 'The approval workflow is on. A person still applies every change; this software never writes to a firewall.' : 'ALERT-ONLY. Detections, assessments and saved recommendations work; approval and recording of changes are switched off.' },
    rules: { total: RULES.length, enabled: [...rules.values()].filter((r) => r.enabled).length },
    unsupported: UNSUPPORTED.length, safety_principles: ['An imported indicator never blocks anything.', 'Cloud, CDN and hosting ownership is never evidence of malice.', 'A block is one address, time-limited, evidenced, assessed for website impact, approved by a second person and applied by a person.'],
  })
}

export const coverage: H = async () => {
  const rules = await effectiveRules(), scan = await lastScan()
  const st = new Map((scan?.rules ?? []).map((r) => [r.rule, r]))
  return reply({
    rules: RULES.map((r) => ({ id: r.id, name: r.name, category: r.category, description: r.description, telemetry: r.telemetry, advisory: r.advisory, needs_inventory: !!r.needs_inventory, needs_baseline: !!r.needs_baseline, needs_config: !!r.needs_config,
      enabled: rules.get(r.id)!.enabled, params: rules.get(r.id)!.params, defaults: defaultsFor(r), spec: r.params, last_run: st.get(r.id) ?? null })),
    unsupported: UNSUPPORTED, types: IOC_TYPES.map((t) => ({ type: t, ...TYPE_INFO[t] })),
    telemetry_available: ['Palo Alto traffic log: addresses, NAT, ports, protocol, zones, action, rule, application, bytes, session times', 'Palo Alto threat log: threat name, severity, action, URL or file name when the firewall logged one'],
    telemetry_absent: ['DNS queries', 'TLS SNI, certificates and fingerprints', 'HTTP headers, URIs, bodies', 'Endpoint events (processes, files, hashes)', 'Application, API and transaction logs', 'Zeek and Suricata (deliberately not deployed)'],
  })
}

// ================================================================ indicators
export const iocList: H = async (b) => reply(await ioc.listIocs({ q: str(b.q, 100) || undefined, type: IOC_TYPES.includes(b.type) ? b.type : undefined, source_id: str(b.source_id, 64) || undefined, status: ['active', 'expired', 'revoked'].includes(b.status) ? b.status : undefined, review_status: ['pending', 'confirmed', 'needs_attention', 'false_positive'].includes(b.review_status) ? b.review_status : undefined, matchable: typeof b.matchable === 'boolean' ? b.matchable : undefined, expiring_days: b.expiring_days ? int(b.expiring_days, 14, 1, 365) : undefined, limit: int(b.limit, 50, 1, 200), offset: int(b.offset, 0, 0, 100_000) }))

export const iocDetail: H = async (b) => {
  const id = int(b.id, 0, 0, 2 ** 31)
  const d = await ioc.iocDetail(id)
  if (!d) throw new ApiError('bad_request', 'indicator not found', 404)
  const dets = await listDetections({ ioc_id: id, limit: 25 })
  return reply({ ...d, detections_list: dets.rows, detections_total: dets.total })
}

export const iocImport: H = async (b, ctx) => {
  need(ctx, 'threat_intel.manage', 'importing indicators')
  limit(ctx, 'import', 12)
  const cfg = tiConfig(), apply = b.dry_run === false
  const fmt = b.format
  let sources: SourceMeta[], entries
  if (fmt === 'bundled') { const x = loadBundledAdvisories(); sources = x.sources; entries = x.entries }
  else {
    if (!['text', 'csv', 'json'].includes(fmt)) throw bad('format must be bundled, text, csv or json')
    if (typeof b.content !== 'string' || !b.content.trim()) throw bad('content is required')
    if (b.content.length > IMPORT_LIMITS.maxBytes) throw bad(`the file is larger than ${IMPORT_LIMITS.maxBytes / 1000} KB`)
    const s = b.source ?? {}
    const id = str(s.id, 64)
    if (!SOURCE_ID.test(id)) throw bad('source.id must be 3-64 characters: letters, digits, . _ -')
    const title = str(s.title, 300); if (!title) throw bad('source.title is required: indicators must say where they came from')
    const known = await get<any>('SELECT id FROM ti_sources WHERE id = ?', id)
    if (!known && /^CSIRT-FIN-/i.test(id)) throw bad('Source ids starting with CSIRT-FIN- are reserved for the bundled advisories.')
    const src: SourceMeta = { id, title, reference: str(s.reference, 300), issued: str(s.issued, 40) || null, tlp: ['WHITE', 'GREEN', 'AMBER', 'RED'].includes(String(s.tlp).toUpperCase()) ? String(s.tlp).toUpperCase() : null, severity: null, classification: str(s.classification, 120) || null, kind: 'manual' }
    sources = [src]
    const parsed = fmt === 'json' ? parseJsonInput(b.content, src) : parseTextInput(b.content, fmt, src)
    if (parsed.errors.length && !parsed.entries.length) throw bad(parsed.errors[0])
    if (parsed.entries.length > IMPORT_LIMITS.maxEntries) throw bad(`more than ${IMPORT_LIMITS.maxEntries} entries`)
    entries = parsed.entries
    if (parsed.errors.length) (entries as any).parse_notes = parsed.errors
  }
  const out = await ioc.importIocs({ entries, sources, actor: ctx.user, apply, label: str(b.label, 200) || (fmt === 'bundled' ? 'CSIRT-Fin advisories 261830103401 and ADD.1' : sources[0].title), ttlDays: b.ttl_days ? int(b.ttl_days, cfg.defaultTtlDays, 1, IMPORT_LIMITS.maxTtlDays) : cfg.defaultTtlDays })
  if (out.applied) await aud('TI_IOC_IMPORTED', ctx, { format: fmt, entries: out.report.total_entries, new: out.report.indicators.new, rejected: out.report.rejected_total, sources: out.report.sources.join(',').slice(0, 200) })
  return reply({ ...out, parse_notes: (entries as any).parse_notes ?? [] })
}

export const iocReview: H = async (b, ctx) => {
  need(ctx, 'threat_intel.manage', 'reviewing indicators')
  const action = str(b.action, 30)
  if (!['confirm', 'needs_attention', 'false_positive', 'revoke', 'reactivate', 'extend', 'set_pending'].includes(action)) throw bad('invalid action')
  const note = str(b.note, 500)
  if (['false_positive', 'revoke', 'extend'].includes(action) && note.length < 10) throw bad('Give a reason (at least 10 characters) for this review decision.')
  const ids: number[] = Array.isArray(b.ids) ? [...new Set<number>(b.ids.map((x: unknown) => int(x, 0, 1, 2 ** 31)).filter(Boolean))].slice(0, 500) : [int(b.id, 0, 1, 2 ** 31)]
  if (!ids.length || !ids[0]) throw bad('id or ids required')
  let n = 0
  for (const id of ids) if (await ioc.reviewIoc(id, action as ioc.ReviewAction, ctx.user, note, b.days ? int(b.days, 30, 1, IMPORT_LIMITS.maxTtlDays) : 30)) n++
  await aud('TI_IOC_REVIEWED', ctx, { action, count: n })
  return reply({ updated: n })
}

export const importsList: H = async () => reply({ rows: await all<any>('SELECT id, ts, actor, label, counts FROM ti_imports ORDER BY id DESC LIMIT 30') })
export const importDetail: H = async (b) => { const r = await get<any>('SELECT * FROM ti_imports WHERE id = ?', int(b.id, 0, 0, 2 ** 31)); if (!r) throw new ApiError('bad_request', 'import not found', 404); return reply(r) }

// ================================================================ detections and rules
export const detections: H = async (b) => reply(await listDetections({
  category: Array.isArray(b.category) ? b.category.map(String).slice(0, 6) : b.category ? str(b.category, 30) : undefined, rule: str(b.rule, 60) || undefined, min_severity: str(b.min_severity, 20) || undefined, severity: str(b.severity, 20) || undefined, status: str(b.status, 20) || undefined,
  host_ip: b.host_ip ? ipOf(b.host_ip) : undefined, peer_ip: b.peer_ip ? ipOf(b.peer_ip) : undefined, ioc_id: b.ioc_id != null ? int(b.ioc_id, 0, 0, 2 ** 31) : undefined, direction: str(b.direction, 20) || undefined, q: str(b.q, 100) || undefined,
  from: b.from ? int(b.from, 0, 0, 4e9) : undefined, to: b.to ? int(b.to, 0, 0, 4e9) : undefined, only_actionable: b.only_actionable === true, limit: int(b.limit, 50, 1, 500), offset: int(b.offset, 0, 0, 100_000) }))

/**
 * Critical Alerts panel: only critical findings that still need follow-up (open or reviewing). Everything returned is stored or measured; nothing is scored here.
 * Compromise context comes only from what a person recorded (host verdict, status, notes). Live checks are not recorded anywhere in this platform, so none is reported.
 */
export const criticalAlerts: H = async (b) => {
  const lim = int(b.limit, 100, 1, 200)
  // Scope filters this panel can honour: IP (either side), source IP, destination IP, destination port. Anything else the caller sends is reported back as not applied.
  const fl = (b.filters && typeof b.filters === 'object' ? b.filters : {}) as Record<string, unknown>
  const f: { ip?: string; src_ip?: string; dst_ip?: string; port?: number } = {}
  if (fl.ip) f.ip = ipOf(fl.ip); if (fl.src_ip) f.src_ip = ipOf(fl.src_ip); if (fl.dst_ip) f.dst_ip = ipOf(fl.dst_ip)
  const port = fl.dst_port ?? fl.port; if (port != null && port !== '') { const n = Number(port); if (!Number.isInteger(n) || n < 1 || n > 65535) throw bad('the port filter must be 1 to 65535'); f.port = n }
  const w = ["severity = 'critical'", "status IN ('new','acknowledged','investigating')", 'NOT suppressed'], a: unknown[] = []
  const tg = (ip: string) => JSON.stringify([ip])
  if (f.ip) { w.push("(src_ip = ? OR dst_ip = ? OR asset = ? OR (summary->'brief'->'targets') @> ?::jsonb)"); a.push(f.ip, f.ip, f.ip, tg(f.ip)) }
  if (f.src_ip) { w.push('src_ip = ?'); a.push(f.src_ip) }
  if (f.dst_ip) { w.push("(dst_ip = ? OR (summary->'brief'->'targets') @> ?::jsonb)"); a.push(f.dst_ip, tg(f.dst_ip)) }
  if (f.port != null) { w.push("((summary->'threat'->'dst_ports') @> ?::jsonb OR (summary->'brief'->'ports') @> ?::jsonb)"); a.push(JSON.stringify([f.port]), JSON.stringify([f.port])) }
  const [{ total: tiTotal, rows: tiRows }, alertTotal, alertRows] = await Promise.all([
    listDetections({ severity: 'critical', only_actionable: true, limit: lim, offset: 0, ...f }),
    get<{ n: number }>(`SELECT count(*) AS n FROM ml_alerts WHERE ${w.join(' AND ')}`, ...a).then((x) => Number(x?.n ?? 0)).catch(() => null),
    all<any>(`SELECT id, category, status, src_ip, dst_ip, asset, direction, first_seen, last_seen, observations, summary FROM ml_alerts WHERE ${w.join(' AND ')} ORDER BY last_seen DESC LIMIT ?`, ...a, lim).catch(() => null),
  ])
  // Alerts from the ML/threat pipeline, reshaped to the same fields as a CSIRT-Fin finding. An empty destination string is "not recorded"; the brief may still name the targets.
  const fromAlert = (a: any) => {
    const s = a.summary ?? {}, th = s.threat ?? {}, br = s.brief ?? {}, acts: string[] = Array.isArray(th.actions) ? th.actions.map(String) : []
    const targets: string[] = Array.isArray(br.targets) ? br.targets.map(String) : []
    const ports: number[] = (Array.isArray(th.dst_ports) && th.dst_ports.length ? th.dst_ports : Array.isArray(br.ports) ? br.ports : []).map(Number).filter((x: number) => Number.isFinite(x))
    return { source: 'alert', id: a.id, rule: a.category, status: a.status === 'new' ? 'open' : a.status, host_ip: a.asset || a.src_ip || null, src_ip: a.src_ip || null, host_name: s.hostname ?? null, peer_ip: a.dst_ip || targets[0] || null, dst_port: ports[0] ?? null,
      direction: a.direction, action: acts.length ? acts.join(', ') : null, events: Number(br.threat_events ?? a.observations ?? 0), first_seen: a.first_seen, last_seen: a.last_seen, indicator: null, advisories: [],
      evidence: { observed: { ...(s.observed ?? {}) }, verdict: br.outcome_statement ?? s.severity_reason ?? null, limitations: (br.missing ?? []).slice(0, 2), compromise: br.compromise_label ?? null, next_action: br.next_action ?? null, threats: (th.names ?? []).slice(0, 3), targets: a.dst_ip ? [] : targets, ports } }
  }
  const rows0 = [...tiRows.map((r: any) => ({ ...r, source: 'finding' })), ...(alertRows ?? []).map(fromAlert)].sort((x: any, y: any) => y.last_seen - x.last_seen).slice(0, lim)
  const ips = [...new Set(rows0.map((r: any) => r.host_ip).filter(Boolean))] as string[]
  const arr = `{${ips.join(',')}}`
  const [states, notes, tel, scan] = await Promise.all([
    ips.length ? all<any>('SELECT host_ip, status, verdict, verdict_by, verdict_at, verdict_basis, assignee FROM ti_host_state WHERE host_ip = ANY(?)', arr) : [],
    ips.length ? all<any>("SELECT DISTINCT ON (host_ip) host_ip, ts, author, body FROM ti_host_notes WHERE host_ip = ANY(?) AND author <> 'system' ORDER BY host_ip, id DESC", arr) : [],
    telemetryStatus().catch((e) => ({ error: (e as Error).message })),
    lastScan().catch(() => null),
  ])
  const st = new Map(states.map((x: any) => [x.host_ip, x])), nt = new Map(notes.map((x: any) => [x.host_ip, x]))
  return reply({
    as_of: now(), source: 'NDR alerts (ML and firewall-threat pipeline) and CSIRT-Fin detections (rule-based scan of firewall logs)',
    total: tiTotal + (alertTotal ?? 0), shown: rows0.length, filters_applied: f, counts: { findings: tiTotal, alerts: alertTotal }, alerts_unavailable: alertRows == null, telemetry: tel, scan,
    live_check: { recorded: false, note: 'This platform does not record live checks. A live watch is a manual step; nothing here says whether one was done.' },
    rows: rows0.map((r: any) => ({ ...r, host_state: st.get(r.host_ip) ?? null, host_note: nt.get(r.host_ip) ?? null })),
  })
}

export const detectionDetail: H = async (b) => {
  const d = await getDetection(int(b.id, 0, 0, 2 ** 31)); if (!d) throw new ApiError('bad_request', 'finding not found', 404)
  const related = d.host_ip ? await all<any>('SELECT id, rule, severity, status, peer_ip, last_seen FROM ti_detections WHERE host_ip = ? AND id <> ? ORDER BY last_seen DESC LIMIT 20', d.host_ip, d.id) : []
  return reply({ ...d, related })
}

export const detectionStatus: H = async (b, ctx) => {
  const status = str(b.status, 20) as DetStatus
  if (!['open', 'reviewing', 'resolved', 'false_positive'].includes(status)) throw bad('invalid status')
  need(ctx, status === 'false_positive' ? 'alert.false_positive' : 'alert.acknowledge', 'changing a finding')
  const note = str(b.note, 1000)
  if (status === 'false_positive' && note.length < 10) throw bad('Say why this is a false positive (at least 10 characters).')
  const r = await setDetectionStatus(int(b.id, 0, 0, 2 ** 31), status, ctx.user, note); if (!r) throw new ApiError('bad_request', 'finding not found', 404)
  await aud('TI_DETECTION_STATUS', ctx, { id: int(b.id, 0, 0, 2 ** 31), from: r.from, to: status })
  return reply(r.row)
}

export const scanNow: H = async (_b, ctx) => {
  need(ctx, 'threat_intel.manage', 'running a scan')
  limit(ctx, 'scan', 3)
  await aud('TI_SCAN_REQUESTED', ctx, {})
  const r = await runScan({ trigger: 'manual' })
  return reply(r)
}

export const rulesList: H = async () => { const rules = await effectiveRules(); return reply({ rules: RULES.map((r) => ({ id: r.id, name: r.name, category: r.category, enabled: rules.get(r.id)!.enabled, params: rules.get(r.id)!.params, defaults: defaultsFor(r), spec: r.params })) }) }
export const ruleUpdate: H = async (b, ctx) => {
  const id = str(b.id, 60), def = RULE[id]; if (!def) throw bad('unknown rule')
  const cur = (await effectiveRules()).get(id)!
  let enabled = cur.enabled, params = cur.params
  if (b.enabled != null) { need(ctx, 'detection.toggle', 'enabling or disabling a rule'); enabled = !!b.enabled }
  if (b.params != null) { need(ctx, 'detection.edit', 'editing thresholds'); try { params = validateParams(def, b.params, cur.params) } catch (e) { throw bad((e as Error).message) } }
  await saveRuleSettings(id, enabled, params as Record<string, unknown>, ctx.user)
  await aud('TI_RULES_UPDATED', ctx, { rule: id, enabled })
  return reply({ id, enabled, params })
}
export const ruleReset: H = async (b, ctx) => { need(ctx, 'detection.edit', 'resetting a rule'); const id = str(b.id, 60); if (!RULE[id]) throw bad('unknown rule'); await resetRuleSettings(id); await aud('TI_RULES_UPDATED', ctx, { rule: id, reset: true }); return reply({ id, reset: true }) }

// ================================================================ hosts
export const hostsList: H = async (b) => reply({ rows: await hosts.hostList(int(b.limit, 50, 1, 200), str(b.min_severity, 20) || 'low') })
export const hostProfile: H = (b, ctx) => hosts.hostProfile(b.ip, hosts.parseRange(b), ctx)   // already a Reply (with the ClickHouse query trace)
export const hostStatus: H = async (b, ctx) => { need(ctx, 'incident.update', 'changing a host\'s investigation status'); const ip = ipOf(b.ip); await hosts.setHostStatus(ip, str(b.status, 20), str(b.assignee, 60) || null, ctx.user); return reply({ ok: true }) }
export const hostNote: H = async (b, ctx) => { need(ctx, 'incident.comment', 'adding a note'); await hosts.addHostNote(ipOf(b.ip), ctx.user, str(b.body, 4000)); return reply({ ok: true }) }
export const hostVerdict: H = async (b, ctx) => {
  need(ctx, 'response.contain', 'recording a verdict on a host')
  const ip = ipOf(b.ip)
  await hosts.recordVerdict(ip, str(b.verdict, 30), str(b.basis, 2000), Array.isArray(b.evidence_ids) ? b.evidence_ids.map((x: unknown) => int(x, 0, 1, 2 ** 31)).filter(Boolean) : [], ctx.user)
  await aud('TI_HOST_VERDICT', ctx, { host: ip, verdict: str(b.verdict, 30) })
  if (str(b.verdict, 30) === 'confirmed_compromise') await sendTi({ dedupe: `ti:verdict:${ip}:${now()}`, event: 'high_risk_host', severity: 'critical', title: `${ip} confirmed compromised by ${ctx.user}`, summary: `An authorised analyst recorded a CONFIRMED COMPROMISE verdict. Basis: ${str(b.basis, 300)}`, facts: [], advisories: [], host: ip, bypassCap: true, alert: await notifyLib.hostAlertFor(ip, { level: 'CONFIRMED_COMPROMISE', label: 'Confirmed compromise', meaning: 'Supported by verified evidence and an authorized analyst verdict.', evidence: [`Analyst verdict recorded by ${ctx.user}: ${str(b.basis, 300)}`], analyst: { by: ctx.user, at: now(), basis: str(b.basis, 300) } }, await all<any>('SELECT id, rule, severity, confidence, indicator, peer_ip, direction, action, events, first_seen, last_seen FROM ti_detections WHERE host_ip = ? ORDER BY last_seen DESC LIMIT 30', ip)) })
  return reply({ ok: true })
}
export const hostVerdictClear: H = async (b, ctx) => { need(ctx, 'response.contain', 'withdrawing a verdict'); const ip = ipOf(b.ip); await hosts.clearVerdict(ip, ctx.user, str(b.reason, 500)); await aud('TI_HOST_VERDICT', ctx, { host: ip, verdict: 'withdrawn' }); return reply({ ok: true }) }

// ================================================================ hunts
export const huntMeta: H = async () => {
  const cfg = tiConfig(), av = await hunt.availableRange(), sets = await ioc.iocSummary()
  return reply({ max_days: cfg.huntMaxDays, available: av, available_days: av.oldest && av.newest ? Math.round(((av.newest - av.oldest) / 86400) * 100) / 100 : null, kinds: hunt.HUNT_KINDS.map((k) => ({ kind: k, ...hunt.HUNT_INFO[k] })), recommended_days: 90, indicators: sets.counts })
}
export const huntRun: H = async (b, ctx) => {
  limit(ctx, 'hunt', 6)
  const kinds = (Array.isArray(b.kinds) ? b.kinds : []).filter(hunt.isHuntKind)
  const r = await hunt.runHunt({ days: int(b.days, 7, 1, 366), kinds, params: b.params && typeof b.params === 'object' && !Array.isArray(b.params) ? b.params : {} }, ctx.user)
  await aud('TI_HUNT_RUN', ctx, { hunt: r.id, days: int(b.days, 7, 1, 366), kinds: kinds.join(','), status: r.status, events: r.events })
  return reply(r)
}
export const huntsList: H = async () => reply({ rows: await hunt.listHunts(30) })
export const huntGet: H = async (b) => { const h = await hunt.getHunt(int(b.id, 0, 0, 2 ** 31)); if (!h) throw new ApiError('bad_request', 'hunt not found', 404); return reply(h) }
export const huntPromote: H = async (b, ctx) => { need(ctx, 'threat_intel.manage', 'turning hunt results into findings'); const r = await hunt.promoteHunt(int(b.id, 0, 1, 2 ** 31)); await aud('TI_HUNT_RUN', ctx, { hunt: int(b.id, 0, 1, 2 ** 31), promoted: r.created }); return reply(r) }

// ================================================================ block safety
export const safetyAssess: H = async (b, ctx) => {
  limit(ctx, 'assess', 30)
  const cfg = tiConfig()
  const c = E.normaliseCandidate({ target: str(b.target, 80), direction: str(b.direction, 10) || 'both', ports: b.ports, protocol: b.protocol, ttl_hours: Number(b.ttl_hours ?? 24), reason: str(b.reason, 1000) || 'assessment only (no request is being made)'.padEnd(20, '.'), attest_not_shared: str(b.attest_not_shared, 500) || undefined } as any, ctx.user, cfg)
  return reply(await assessBlock(c, cfg))
}
export const safetyConfig: H = async () => {
  const cfg = tiConfig(), pr = providerRanges()
  const prot = await all<any>('SELECT id, kind, name, cidr, ports, reason, created_by, created_at, expires_at FROM ti_protected WHERE NOT deleted AND (expires_at IS NULL OR expires_at > ?) ORDER BY kind, name', now())
  return reply({ enforcement: { enabled: cfg.enforcementEnabled, mode: E.mode(cfg), require_second_approver: cfg.requireSecondApprover, min_block_hours: cfg.minBlockHours, max_block_hours: cfg.maxBlockHours }, protected: prot, health_targets: await H_.listTargets(), provider_ranges: { loaded: pr.ranges.length, operator_ranges: pr.operator_ranges, file: pr.file ? pr.file.split('/').pop() : null, error: pr.error, providers: [...new Set(pr.ranges.map((r) => `${r.provider} (${r.kind})`))].slice(0, 30) },
    policy: ['A block target is one address. Networks are refused unless every address in a /28 or smaller range is individually listed.', 'CDN and reverse-proxy ranges are never blocked. Cloud addresses need their own evidence and a person\'s review.', 'Cloud, CDN and hosting ownership is never evidence of malice.', 'Every rule expires. Every change is applied by a person, after a healthy pre-change check, and measured afterwards.'] })
}
export const protectedAdd: H = async (b, ctx) => {
  need(ctx, 'threat_intel.manage', 'editing the protection lists')
  const kind = b.kind === 'protected_service' ? 'protected_service' : b.kind === 'never_block' ? 'never_block' : null; if (!kind) throw bad('kind must be never_block or protected_service')
  const name = str(b.name, 100); if (!name) throw bad('a name is required')
  const raw = str(b.cidr, 80), withLen = /\//.test(raw) ? raw : raw.includes(':') ? `${raw}/128` : `${raw}/32`
  const c = parseCidr(withLen); if (!c.ok) throw bad('cidr must be an address or network')
  const ports = (Array.isArray(b.ports) ? b.ports : []).map(Number); if (ports.length > 30 || ports.some((p: number) => !Number.isInteger(p) || p < 1 || p > 65535)) throw bad('ports must be up to 30 values from 1 to 65535')
  const reason = str(b.reason, 300); if (reason.length < 5) throw bad('Give a reason.')
  const exp = b.days ? now() + int(b.days, 30, 1, 3650) * 86400 : null
  await run('INSERT INTO ti_protected (kind, name, cidr, ports, reason, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', kind, name, `${c.cidr.base}/${c.cidr.prefix}`, [...new Set<number>(ports)], reason, ctx.user, now(), exp)
  await aud('TI_SAFETY_LIST_CHANGED', ctx, { op: 'add', kind, cidr: `${c.cidr.base}/${c.cidr.prefix}` })
  return reply({ ok: true })
}
export const protectedRemove: H = async (b, ctx) => { need(ctx, 'threat_intel.manage', 'editing the protection lists'); const n = await run('UPDATE ti_protected SET deleted = TRUE WHERE id = ? AND NOT deleted', int(b.id, 0, 1, 2 ** 31)); await aud('TI_SAFETY_LIST_CHANGED', ctx, { op: 'remove', id: int(b.id, 0, 1, 2 ** 31) }); return reply({ removed: n }) }
export const providersReload: H = async (_b, ctx) => { need(ctx, 'settings.edit', 'reloading provider ranges'); resetProviderCache(); const p = providerRanges(); return reply({ loaded: p.ranges.length, operator_ranges: p.operator_ranges, error: p.error }) }

export const healthTargets: H = async () => reply({ targets: await H_.listTargets(), recent: await H_.recentChecks(60) })
export const healthTargetSave: H = async (b, ctx) => { need(ctx, 'settings.edit', 'editing health checks'); const t = H_.validateTarget(b); await H_.saveTarget(t as H_.HealthTarget, ctx.user); await aud('TI_HEALTH_TARGET_CHANGED', ctx, { id: t.id, op: 'save' }); return reply(t) }
export const healthTargetDelete: H = async (b, ctx) => { need(ctx, 'settings.edit', 'editing health checks'); const id = str(b.id, 60); await H_.deleteTarget(id); await aud('TI_HEALTH_TARGET_CHANGED', ctx, { id, op: 'delete' }); return reply({ deleted: id }) }
export const healthRun: H = async (_b, ctx) => { need(ctx, 'threat_intel.manage', 'running health checks'); limit(ctx, 'health', 6); return reply(await H_.runChecks('manual', null)) }

// ================================================================ enforcement workflow
export const enfList: H = async (b) => reply(await E.listRequests({ status: str(b.status, 20) || undefined, limit: int(b.limit, 50, 1, 200), offset: int(b.offset, 0, 0, 10_000) }))
export const enfGet: H = async (b) => {
  const r = await E.getRequest(str(b.id, 40)); if (!r) throw new ApiError('bad_request', 'request not found', 404)
  return reply({ ...r, audit: (await E.listAudit({ request_id: r.id, limit: 200 })).rows.reverse(), checks: await all<any>('SELECT ts, phase, target_name, ok, status_code, latency_ms, error FROM ti_health_checks WHERE request_id = ? ORDER BY id', r.id), evidence: await E.evidenceFor(r.id), incident: r.incident_id ? await get<any>('SELECT * FROM ti_incidents WHERE id = ?', r.incident_id) : null, mode: E.mode() })
}
export const enfCreate: H = async (b, ctx) => {
  need(ctx, 'threat_intel.manage', 'requesting a block'); limit(ctx, 'enf-create', 20)
  return reply(await E.createRequest({ target: str(b.target, 80), direction: str(b.direction, 10), ports: b.ports, protocol: b.protocol, ttl_hours: Number(b.ttl_hours), reason: str(b.reason, 1000), detection_ids: Array.isArray(b.detection_ids) ? b.detection_ids.map((x: unknown) => int(x, 0, 1, 2 ** 31)).filter(Boolean).slice(0, 50) : [], ioc_ids: Array.isArray(b.ioc_ids) ? b.ioc_ids.map((x: unknown) => int(x, 0, 1, 2 ** 31)).filter(Boolean).slice(0, 50) : [], attest_not_shared: str(b.attest_not_shared, 500) || undefined }, ctx.user))
}
export const enfSubmit: H = async (b, ctx) => { need(ctx, 'threat_intel.manage', 'submitting a request'); return reply(await E.submit(str(b.id, 40), ctx.user)) }
export const enfApprove: H = async (b, ctx) => reply(await E.approve(str(b.id, 40), approver(ctx), str(b.note, 1000)))
export const enfReject: H = async (b, ctx) => reply(await E.reject(str(b.id, 40), approver(ctx), str(b.note, 1000)))
export const enfCancel: H = async (b, ctx) => reply(await E.cancel(str(b.id, 40), approver(ctx), str(b.note, 500)))
export const enfExport: H = async (b, ctx) => reply(await E.exportChange(str(b.id, 40), approver(ctx)))
export const enfPrecheck: H = async (b, ctx) => { limit(ctx, 'enf-health', 12); return reply(await E.recordPreChange(str(b.id, 40), approver(ctx))) }
export const enfApply: H = async (b, ctx) => reply(await E.markApplied(str(b.id, 40), approver(ctx), str(b.change_ref, 120), str(b.note, 500)))
export const enfPostcheck: H = async (b, ctx) => { need(ctx, 'response.contain', 'running a post-change check'); limit(ctx, 'enf-health', 12); return reply(await E.postCheck(str(b.id, 40), ctx.user)) }
export const enfRollback: H = async (b, ctx) => reply(await E.confirmRollback(str(b.id, 40), approver(ctx), str(b.note, 500)))
export const enfAudit: H = async (b) => reply(await E.listAudit({ request_id: str(b.request_id, 40) || undefined, limit: int(b.limit, 100, 1, 500), offset: int(b.offset, 0, 0, 100_000) }))

// ================================================================ incident timeline
export const timeline: H = async (b) => {
  const to = int(b.to, now(), 1, 4e9), from = int(b.from, to - 7 * 86400, 0, to - 1)
  if (to - from > 31 * 86400) throw bad('The range is limited to 31 days.')
  const host = b.host_ip ? ipOf(b.host_ip) : null
  const hc = host ? ' AND (host_ip = ? OR peer_ip = ?)' : '', ha = host ? [host, host] : []
  const dets = await all<any>(`SELECT id, rule, category, severity, status, host_ip, host_name, peer_ip, indicator, direction, action, events, first_seen, last_seen FROM ti_detections WHERE last_seen >= ? AND first_seen <= ? AND severity <> 'informational'${hc} ORDER BY first_seen DESC LIMIT 300`, from, to, ...ha)
  const reqs = await all<any>('SELECT id, target, direction, status, requested_by, requested_at, approved_by, approved_at, applied_by, applied_at, health_verdict, incident_id FROM ti_block_requests WHERE requested_at >= ? AND requested_at <= ? ORDER BY requested_at DESC LIMIT 100', from, to)
  const incs = await all<any>('SELECT id, ts, severity, kind, title, request_id, status FROM ti_incidents WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT 50', from, to)
  const fails = await all<any>('SELECT ts, request_id, phase, target_name, status_code, error FROM ti_health_checks WHERE NOT ok AND ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT 200', from, to)
  const ml = await all<any>(`SELECT id, category, severity, status, src_ip, dst_ip, asset, first_seen, last_seen FROM ml_alerts WHERE last_seen >= ? AND first_seen <= ?${host ? ' AND (src_ip = ? OR dst_ip = ? OR asset = ?)' : ''} ORDER BY first_seen DESC LIMIT 100`, from, to, ...(host ? [host, host, host] : []))
  // outages: clusters of failing health checks; each lists the findings in the hour BEFORE it (a correlation in time, never a proven cause)
  const clusters: { at: number; last: number; targets: Set<string>; request_id: string | null }[] = []
  for (const f of [...fails].reverse()) { const c = clusters[clusters.length - 1]; if (c && f.ts - c.last <= 900) { c.last = f.ts; c.targets.add(f.target_name) } else clusters.push({ at: f.ts, last: f.ts, targets: new Set([f.target_name]), request_id: f.request_id }) }
  const outages = clusters.reverse().map((c) => ({ at: c.at, last: c.last, targets: [...c.targets], request_id: c.request_id, preceded_by: dets.filter((d: any) => d.first_seen <= c.at && d.last_seen >= c.at - 3600 && ['high', 'critical', 'medium'].includes(d.severity)).slice(0, 15).map((d: any) => ({ id: d.id, rule: d.rule, severity: d.severity, host_ip: d.host_ip, peer_ip: d.peer_ip })),
    note: 'Findings in the hour before the failure. Correlation in time only: it does not show they caused it, and a rule change is shown separately on this timeline.' }))
  const events = [
    ...dets.map((d: any) => ({ ts: d.first_seen, kind: 'finding', severity: d.severity, title: `${String(d.rule).replace(/_/g, ' ')}${d.indicator ? ` (${d.indicator})` : ''}`, detail: `${d.host_ip ?? d.peer_ip ?? ''} ${d.direction ?? ''} ${d.action ?? ''}, ${d.events} event(s)`.trim(), ref: `finding:${d.id}` })),
    ...ml.map((m: any) => ({ ts: m.first_seen, kind: 'incident', severity: m.severity, title: `ML incident: ${String(m.category).replace(/_/g, ' ')}`, detail: `${m.src_ip ?? ''} -> ${m.dst_ip ?? ''} (${m.status})`, ref: `ml:${m.id}` })),
    ...reqs.flatMap((r: any) => [{ ts: r.requested_at, kind: 'enforcement', severity: null, title: `Block request ${r.id} (${r.target})`, detail: `requested by ${r.requested_by}, now ${r.status}`, ref: `request:${r.id}` }, ...(r.applied_at ? [{ ts: r.applied_at, kind: 'change', severity: null, title: `Firewall change applied for ${r.id}`, detail: `by ${r.applied_by}; health: ${r.health_verdict ?? 'not yet measured'}`, ref: `request:${r.id}` }] : [])]),
    ...incs.map((i: any) => ({ ts: i.ts, kind: 'service_incident', severity: i.severity, title: i.title, detail: i.status, ref: `incident:${i.id}` })),
    ...outages.map((o) => ({ ts: o.at, kind: 'outage', severity: 'critical', title: `Website health failing: ${o.targets.join(', ')}`, detail: o.request_id ? `after change ${o.request_id}` : 'no firewall change involved', ref: `outage:${o.at}` })),
  ].sort((a, c) => c.ts - a.ts).slice(0, 400)
  return reply({ from, to, host_ip: host, events, outages, counts: { findings: dets.length, requests: reqs.length, incidents: incs.length, health_failures: fails.length, ml_incidents: ml.length } })
}
export const incidentsList: H = async () => reply({ rows: await E.incidents(60) })

// ================================================================ AI and notification settings
async function aiEnabled(): Promise<boolean> { try { const st = await aiStore.getState<any>('ollama'); return !!(st?.enabled ?? loadAiConfig().enabled) } catch { return loadAiConfig().enabled } }
export const aiExplain: H = async (b, ctx) => {
  const kind = str(b.kind, 20) as ai.Kind
  if (!ai.KINDS.includes(kind)) throw bad('kind must be host, detection or hunt')
  limit(ctx, 'ai', 20)
  let evidence: any, ref: string
  if (kind === 'host') { ref = ipOf(b.ref ?? b.ip); evidence = (await hosts.hostProfile(ref, hosts.parseRange(b, 31), ctx)).data }
  else if (kind === 'detection') { const d = await getDetection(int(b.ref, 0, 0, 2 ** 31)); if (!d) throw new ApiError('bad_request', 'finding not found', 404); ref = String(d.id); evidence = d }
  else { const h = await hunt.getHunt(int(b.ref, 0, 0, 2 ** 31)); if (!h) throw new ApiError('bad_request', 'hunt not found', 404); ref = String(h.id); evidence = h }
  return reply(await ai.enqueue(kind, ref, evidence, ctx.user, await aiEnabled(), b.refresh === true))
}
export const aiGet: H = async (b) => { const kind = str(b.kind, 20) as ai.Kind; if (!ai.KINDS.includes(kind)) throw bad('invalid kind'); return reply(await ai.view(kind, str(b.ref, 60), null, await aiEnabled())) }

export const notifyGet: H = async () => reply({ settings: await notifySettings(), defaults: DEFAULT_NOTIFY, note: 'Messages go through the existing notification channels (Notifications page). A channel receives a finding only if it is enabled, configured and its minimum severity allows it.' })
export const notifyUpdate: H = async (b, ctx) => {
  need(ctx, 'settings.edit', 'changing notification settings')
  const sev = ['low', 'medium', 'high', 'critical'], cur = await notifySettings()
  const next = { ...cur, ...(b.enabled != null ? { enabled: !!b.enabled } : {}), ...(sev.includes(b.min_ioc) ? { min_ioc: b.min_ioc } : {}), ...(sev.includes(b.min_outbound) ? { min_outbound: b.min_outbound } : {}), ...(sev.includes(b.min_other) ? { min_other: b.min_other } : {}), ...(b.max_per_hour != null ? { max_per_hour: int(b.max_per_hour, 20, 1, 500) } : {}) }
  await run('INSERT INTO ti_state (key, value, updated_at) VALUES (?, ?::jsonb, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at', 'notify', JSON.stringify(next), now())
  await aud('TI_NOTIFY_SETTINGS_UPDATED', ctx, {})
  return reply(next)
}
export const notifyTest: H = async (b, ctx) => {
  need(ctx, 'settings.edit', 'sending a test message'); limit(ctx, 'ti-test', 4)
  return reply(await sendTi({ dedupe: `ti:test:${now()}:${ctx.user}`, event: 'test', severity: 'high', title: 'CSIRT-Fin notification test', summary: 'This is a test message from the CSIRT-Fin module. No finding and no firewall change is involved.', facts: [['Sent by', ctx.user]], advisories: [], bypassCap: true }))
}
