// Notifier service: ClickHouse detections -> PostgreSQL alerts -> outbox -> providers. Runs as its own Deployment (same image as the API).
// Four independent passes per tick, each safe to repeat: sync, digest/escalation, delivery, mirror. A failure in one never blocks the others and is reported on /readyz.
import { createHash } from 'node:crypto'
import { all, get, now, run } from '../auth/db.ts'
import { query } from '../ch.ts'
import { config } from '../config.ts'
import { deliver, type Kind } from './channels.ts'
import { insertRows, writerConfigured } from './chwrite.ts'
import { buildPayload, type AlertSummary } from './payload.ts'
import { enforcementTick } from '../ti/enforce.ts'
import { tiTick } from '../ti/scan.ts'
import { computeBrief } from './brief.ts'
import { explain, shouldEscalate, channelsFor, isSeverity, sevRank, type Channel, type Severity } from './policy.ts'
import { mapTargets, riskOf, RISK } from './enrich.ts'
import { enrichInBackground, reputationFor } from '../intel/service.ts'
import { awsContext } from '../aws/context.ts'
import { logLookups } from '../aws/panel.ts'
import { loadIndex } from '../inventory/store.ts'
import type { TargetView } from '../inventory/targets.ts'
import { opsTick, writeHeartbeat } from './ops.ts'
import { rulesSyncTick } from './rules.ts'
import * as store from './store.ts'
import * as aiStore from '../ai/store.ts'
import { briefFrom } from '../ai/service.ts'
import { loadAiConfig } from '../ai/config.ts'

const PUBLIC_URL = () => process.env.PUBLIC_URL ?? 'http://localhost:8180'
const log = (level: string, msg: string, extra: Record<string, unknown> = {}) => console.log(JSON.stringify({ ts: new Date().toISOString(), level, component: 'ndr-notifier', msg, ...extra }))
const j = (s: unknown, d: any) => { try { return typeof s === 'string' ? JSON.parse(s) : (s ?? d) } catch { return d } }

const BRIEF_REFRESH_SEC = 600
const NEW_ACTIVITY_COOLDOWN_SEC = Math.max(60, Number(process.env.NOTIFY_NEW_ACTIVITY_COOLDOWN_MIN ?? 30) * 60)
/** Stable fingerprint of an incident's category set: the same set always yields the same notification key, so a restart or a repeated sync never sends it twice. */
export const categoryFingerprint = (cats: string[]) => createHash('sha256').update([...new Set(cats)].sort().join('|')).digest('hex').slice(0, 12)
async function newActivityDue(alertId: string): Promise<boolean> {
  const r = await get<{ ts: number | null }>("SELECT max(ts) AS ts FROM ml_alert_events WHERE alert_id = ? AND kind = 'new_activity'", alertId)
  return !r?.ts || now() - Number(r.ts) >= NEW_ACTIVITY_COOLDOWN_SEC
}

export const health = { started: Date.now(), lastTick: 0, lastSyncOk: 0, lastDeliveryOk: 0, errors: {} as Record<string, string>, delivered: 0, failed: 0, dead: 0, backlog: 0, mlTables: true as boolean, mirror: 'not run' as string }

/** One ClickHouse detection row -> the summary stored with the alert and used for every payload. */
export function summaryOf(r: Record<string, any>, relatedCount: number): AlertSummary {
  const observed = j(r.observed, {}), sc = j(r.score_components, {})
  const ts = (v: string) => Math.floor(Date.parse(String(v).replace(' ', 'T') + 'Z') / 1000)
  return {
    detection_id: r.detection_id, category: r.category, severity: isSeverity(r.severity) ? r.severity : 'informational', risk_score: Number(r.risk_score), direction: observed.direction ?? 'unknown',
    src_ip: r.src_ip, dst_ip: r.dst_ip, asset: r.asset, first_seen: ts(r.first_seen), last_seen: ts(r.last_seen), observations: Number(r.observations),
    observed: observed.peak ?? {}, baseline: j(r.baseline, {}), evidence: j(r.evidence, []), severity_reason: sc.severity_reason ?? '',
    model: r.model_name ? { name: r.model_name, version: r.model_version } : null, algorithms: sc.algorithms ?? [r.algorithm], rule_id: r.rule_id, investigation_id: r.investigation_id, related_count: relatedCount,
  }
}

/** An incident (one entity's correlated detections) -> the summary stored with its alert and used for every notification. The alert id is the incident id. */
export function summaryOfIncident(inv: Record<string, any>, dets: Record<string, any>[]): AlertSummary {
  const ts = (v: string) => Math.floor(Date.parse(String(v).replace(' ', 'T') + 'Z') / 1000)
  const ranked = [...dets].sort((a, b) => Number(b.risk_score) - Number(a.risk_score))
  const top = ranked[0] ?? {}
  const base = summaryOf({ ...top, detection_id: inv.investigation_id, severity: inv.severity, risk_score: inv.risk_score, first_seen: inv.first_seen, last_seen: inv.last_seen, investigation_id: inv.investigation_id, observations: dets.length || 1 }, Math.max(0, (inv.detection_ids?.length ?? dets.length) - 1))
  const obs = j(top.observed, {}), threat = obs.threat ?? {}
  const evidence: string[] = []
  for (const d of ranked.slice(0, 4)) for (const e of j(d.evidence, []).slice(0, 1)) if (!evidence.includes(e)) evidence.push(e)
  const cats: string[] = inv.categories ?? []
  return {
    ...base, category: top.category ?? cats[0] ?? 'incident', src_ip: inv.key_type === 'src' ? inv.key_value : (top.src_ip ?? ''), asset: top.asset || (inv.key_type === 'asset' ? inv.key_value : ''), evidence: evidence.length ? evidence : base.evidence,
    algorithms: [...new Set(ranked.flatMap((d) => j(d.score_components, {}).algorithms ?? [d.algorithm]))],
    threat: threat.names?.length || threat.actions?.length ? { names: threat.names ?? [], families: threat.families ?? [], actions: threat.actions ?? [], dst_ports: threat.dst_ports ?? [], interpretation: obs.fw?.interpretation ?? '' } : null,
    original_severity: inv.original_severity || '', incident: { detections: inv.detection_ids?.length ?? dets.length, categories: cats },
  }
}

if (RISK.problems.length) log('warn', 'risk configuration ignored', { problems: RISK.problems })
/** Stable key of a destination in an incident: the resolved server name when there is one, else the address pair. */
export const targetKey = (t: TargetView) => (t.status === 'resolved' && t.name ? `s:${t.name}` : `a:${t.published_ip || ''}>${t.internal_ip}`)

/** Map the incident's destinations through the server inventory and compute the calculated risk. Failure of either must never stop the alert: it falls back to "no mapping". */
export async function enrich(s: AlertSummary, dets: Record<string, any>[], prev: AlertSummary | null): Promise<void> {
  try {
    const ix = await loadIndex()
    s.inventory_configured = ix.size > 0
    s.targets_resolved = mapTargets(ix, s.brief, dets)
  } catch (e) { s.inventory_configured = false; s.targets_resolved = []; log('warn', 'target mapping failed', { incident: s.detection_id, error: (e as Error).message.slice(0, 200) }) }
  // Reputation of the source: CACHE ONLY here, so an AbuseIPDB outage or a slow lookup can never delay an alert. A miss warms the cache in the background; the next update,
  // escalation or AI follow-up for this incident then carries it. Failure of any of this leaves the alert exactly as it was.
  try {
    if (s.src_ip) { s.reputation = await reputationFor(s.src_ip); if (s.reputation?.status === 'not_checked') enrichInBackground(s.src_ip, 'alert') }
  } catch (e) { s.reputation = null; log('warn', 'reputation read failed', { incident: s.detection_id, error: (e as Error).message.slice(0, 200) }) }
  // AWS range context for the public source and destination: in-memory feed only, so it cannot delay or fail an alert, and it is never an input to the risk below.
  try {
    const c = awsContext({ source: s.src_ip, destination: s.dst_ip })
    s.aws = c.brief
    if (c.lookups.length) void logLookups(c.lookups, 'alert', 'notifier')
  } catch (e) { s.aws = []; log('warn', 'aws context failed', { incident: s.detection_id, error: (e as Error).message.slice(0, 200) }) }
  const seen = new Set(prev?.seen_targets ?? [])
  for (const t of s.targets_resolved ?? []) seen.add(targetKey(t))
  s.seen_targets = [...seen].slice(-100)
  const mlStrength = Math.max(0, ...dets.map((d) => Number(j(d.score_components, {}).components?.ml?.value ?? 0)))
  s.risk = riskOf({ severity: s.severity, events: s.brief?.threat_events || s.observations || 0, outcome_state: s.brief?.outcome_state ?? null, confidence: s.brief?.confidence ?? null, algorithms: s.algorithms, mlStrength, targets: s.targets_resolved ?? [], hasAsset: !!s.asset })
}

export async function syncDetections(): Promise<number> {
  const cursor = await store.getSync('detections_cursor')
  if (!cursor) { await store.setSync('detections_cursor', new Date().toISOString().replace('T', ' ').slice(0, 23)); log('info', 'first run: notifications start from now, history is not replayed'); return 0 }
  let rows: Record<string, any>[]
  try {
    rows = (await query(`SELECT * FROM \`${config.database}\`.ndr_ml_investigations FINAL WHERE day >= today() - 7 AND updated_at >= parseDateTime64BestEffort({c:String}, 3, 'UTC') ORDER BY updated_at LIMIT 200`, { c: cursor })).rows
    health.mlTables = true
  } catch (e) {
    if (/UNKNOWN_TABLE|Unknown table|doesn't exist|Code: 60/.test((e as Error).message)) { health.mlTables = false; return 0 }
    throw e
  }
  const settings = await store.getSettings(), channels = await store.listChannels()
  let last = cursor
  for (const inv of rows) {
    const ids: string[] = inv.detection_ids ?? []
    const dets = ids.length ? (await query(`SELECT * FROM \`${config.database}\`.ndr_ml_detections FINAL WHERE detection_id IN {ids:Array(String)} AND day >= today() - 400`, { ids: `[${ids.map((x) => `'${String(x).replace(/[^A-Za-z0-9_-]/g, '')}'`).join(',')}]` })).rows : []
    const s = summaryOfIncident(inv, dets)
    // the alert never waits for the model: attach an analysis only if one already exists, otherwise state its status
    try { const cfg = loadAiConfig(); const done = await aiStore.latestFor(inv.investigation_id); const b = done?.status === 'completed' ? briefFrom(done) : null; if (b) { s.ai = b; s.ai_status = 'completed' } else s.ai_status = cfg.enabled ? 'pending' : 'not_configured' } catch { /* the AI tables are optional */ }
    const suppressed = dets.length > 0 && dets.every((d) => d.status === 'suppressed')
    // The brief (outcome, compromise status, next action) comes from exact firewall-event aggregates. It is recomputed when the incident is new, its severity changed, it gained a
    // detection category, or the stored one is older than BRIEF_REFRESH_SEC; otherwise the stored one is reused so a busy incident does not cost queries on every tick.
    const prevRow = await get<{ summary: AlertSummary }>('SELECT summary FROM ml_alerts WHERE id = ?', inv.investigation_id)
    const prevS = prevRow?.summary ?? null
    const cats = s.incident?.categories ?? [], prevCats = prevS?.incident?.categories ?? []
    const newCats = prevS ? cats.filter((c) => !prevCats.includes(c)) : []
    if (!prevS?.brief || prevS.severity !== s.severity || newCats.length || (prevS.incident?.detections ?? 0) !== (s.incident?.detections ?? 0) || now() - prevS.brief.at > BRIEF_REFRESH_SEC) {
      try { s.brief = await computeBrief(inv, dets, now()) } catch (e) { s.brief = prevS?.brief ?? null; log('warn', 'brief not computed', { incident: inv.investigation_id, error: (e as Error).message.slice(0, 200) }) }
    } else s.brief = prevS.brief
    await enrich(s, dets, prevS)
    const { row, created, severityUp } = await store.upsertAlert(s, suppressed)
    // Notification routing uses the calculated priority, which can only be HIGHER than the detection severity (never lower). The detection severity itself is untouched.
    const routing = s.risk?.routing_severity ?? row.severity
    const prevRouting = prevS ? (prevS.risk?.routing_severity ?? prevS.severity) : null
    const routingUp = !!prevRouting && sevRank(routing) > sevRank(prevRouting)
    const decision = explain({ id: row.id, severity: routing, status: row.status, suppressed: row.suppressed, first_seen: row.first_seen, category: s.category, direction: s.direction, asset: s.asset, src_ip: s.src_ip, dst_ip: s.dst_ip }, settings, channels, now())
    const jobs = decision.plans
    // a qualifying alert is never dropped silently: when nothing is sent, the reason is recorded on the alert (once per creation or severity change)
    if (!jobs.length && (created || severityUp || routingUp)) await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, to_value, comment) VALUES (?, ?, ?, ?, ?, ?)', row.id, now(), 'notifier', 'not_notified', routing, decision.reason.slice(0, 300))
    if (s.risk?.escalated && (created || routingUp)) await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, from_value, to_value, comment) VALUES (?, ?, ?, ?, ?, ?, ?)', row.id, now(), 'notifier', 'priority_raised', row.severity, routing, s.risk.explanation.slice(0, 300))
    // A new detection CATEGORY on an incident that was already notified is new information, not a repeat: it is sent once (fingerprinted by the category set) with a cooldown, and
    // counts toward the per-channel throttle. More of the same activity only raises the counts shown in the console; it does not page again.
    const newTargets = prevS ? (s.targets_resolved ?? []).filter((t) => !(prevS.seen_targets ?? []).includes(targetKey(t))) : []
    const newActivity = !created && !severityUp && !routingUp && (newCats.length > 0 || (prevS?.seen_targets && newTargets.length > 0)) && row.first_notified_at != null && await newActivityDue(row.id)
    const ready = []
    for (const p of jobs) {
      if (await store.recentImmediateCount(p.channel) >= settings.throttle.max_immediate_per_channel_per_hour) {
        await run('UPDATE ml_alerts SET digest_pending = TRUE WHERE id = ?', row.id)
        await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, to_value) VALUES (?, ?, ?, ?, ?)', row.id, now(), 'notifier', 'throttled', p.channel)
        continue
      }
      const payload = buildPayload(s, PUBLIC_URL())
      if (newActivity) payload.new_activity = { categories: newCats, targets: newTargets.map((t) => t.name ?? t.internal_ip).slice(0, 5) }
      if (!created && row.first_notified_at != null && (severityUp || routingUp)) payload.update = { kind: 'severity_increase', from: prevRouting ?? row.severity, to: routing }
      ready.push({ dedupe: newActivity ? `${p.dedupe}:c:${categoryFingerprint([...cats, ...(s.seen_targets ?? [])])}` : p.dedupe, kind: 'alert' as const, alertId: row.id, channel: p.channel, severity: routing, payload })
    }
    const queued = await store.enqueue(ready, settings.delivery.max_attempts)
    if (queued) await run('UPDATE ml_alerts SET first_notified_at = COALESCE(first_notified_at, ?) WHERE id = ?', now(), row.id)
    if (queued && newActivity) await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, to_value, comment) VALUES (?, ?, ?, ?, ?, ?)', row.id, now(), 'notifier', 'new_activity', [...newCats, ...newTargets.map((t) => t.name ?? t.internal_ip)].join(','), `new evidence on an already-notified incident: ${[...newCats, ...newTargets.map((t) => t.name ?? t.internal_ip)].join(', ')}`.slice(0, 300))
    last = String(inv.updated_at)
  }
  if (rows.length) await store.setSync('detections_cursor', last)
  health.lastSyncOk = Date.now()
  return rows.length
}

export async function digestTick(): Promise<void> {
  const settings = await store.getSettings(), channels = await store.listChannels()
  for (const c of channels) {
    if (!c.enabled || !c.configured) continue
    const sevs = (['critical', 'high', 'medium', 'low'] as Severity[]).filter((s) => settings.routing[s].mode === 'digest' && channelsFor(s, settings, [c]).length)
    const minutes = Math.min(...sevs.map((s) => settings.routing[s].digest_minutes ?? 60), 1440)
    const lastTs = Number(await store.getSync(`digest:${c.id}`) ?? now())
    if (sevs.length === 0 && !(await get('SELECT 1 FROM ml_alerts WHERE digest_pending LIMIT 1'))) continue
    if (now() - lastTs < minutes * 60) { if (!(await store.getSync(`digest:${c.id}`))) await store.setSync(`digest:${c.id}`, String(lastTs)); continue }
    const rows = await all<any>(`SELECT id, severity, category, asset, risk, summary FROM ml_alerts WHERE status = 'new' AND NOT suppressed AND (digest_pending OR (severity = ANY(?) AND created_at > ? AND first_notified_at IS NULL)) ORDER BY risk DESC LIMIT 200`, `{${sevs.join(',')}}`, lastTs)
    await store.setSync(`digest:${c.id}`, String(now()))
    if (!rows.length) continue
    const items = rows.slice(0, 15).map((r: any) => ({ alert_id: r.id, severity: r.severity, category: r.category, asset: r.asset || null, risk_score: r.risk, link: `${PUBLIC_URL().replace(/\/$/, '')}/ml/alerts/${encodeURIComponent(r.id)}` }))
    await store.enqueue([{ dedupe: `digest:${c.id}:${Math.floor(now() / (minutes * 60))}`, kind: 'digest', channel: c.id, payload: { items, total: rows.length, hours: Math.max(1, Math.round((now() - lastTs) / 3600)) } }], settings.delivery.max_attempts)
    await run('UPDATE ml_alerts SET digest_pending = FALSE WHERE id = ANY(?)', rows.map((r: any) => r.id))
  }
}

export async function escalationTick(): Promise<void> {
  const settings = await store.getSettings(), channels = await store.listChannels()
  const rows = await all<any>("SELECT * FROM ml_alerts WHERE status = 'new' AND NOT escalated AND first_notified_at IS NOT NULL AND severity IN ('critical','high')")
  for (const r of rows) {
    if (!shouldEscalate({ severity: r.severity, status: r.status, notified_at: r.first_notified_at, escalated: r.escalated }, settings, now())) continue
    const targets = channels.filter((c: Channel) => c.enabled && c.configured && (settings.escalation.channels.includes('*') || settings.escalation.channels.includes(c.id)))
    // an escalation is sent minutes later: use whatever reputation the cache holds NOW (cache only), not the state at first notification
    const payload = buildPayload({ ...(r.summary as AlertSummary), reputation: (await reputationFor((r.summary as AlertSummary).src_ip)) ?? (r.summary as AlertSummary).reputation ?? null }, PUBLIC_URL())
    payload.note = `ESCALATION: this ${r.severity} alert has not been acknowledged after ${settings.routing[r.severity as Severity].escalate_after_min} minutes. ${payload.note}`
    await store.enqueue(targets.map((c: Channel) => ({ dedupe: `esc:${r.id}:${c.id}`, kind: 'escalation' as const, alertId: r.id, channel: c.id, severity: r.severity, payload })), settings.delivery.max_attempts)
    await run('UPDATE ml_alerts SET escalated = TRUE WHERE id = ?', r.id)
    await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, to_value, comment) VALUES (?, ?, ?, ?, ?, ?)', r.id, now(), 'notifier', 'escalated', targets.map((c: Channel) => c.id).join(','), targets.length ? '' : 'no channel is enabled: the escalation is visible in-app only')
  }
}

/** `kinds` restricts what this caller may deliver (the watchdog delivers only operational notices, so it never competes with the notifier for security alerts). */
export async function deliveryTick(limit = 10, kinds?: string[]): Promise<number> {
  const settings = await store.getSettings()
  const jobs = await store.claim(limit, settings.delivery.timeout_sec * 3 + 30, kinds)
  for (const job of jobs) {
    const ch = await get<{ kind: Kind; enabled: boolean }>('SELECT kind, enabled FROM notif_channels WHERE id = ?', job.channel_id)
    if (!ch || (!ch.enabled && job.kind !== 'test')) { await store.cancel(job.id, 'channel is disabled'); continue }
    if (job.alert_id && (job.kind === 'alert' || job.kind === 'escalation' || job.kind === 'analysis')) {
      const a = await get<{ status: string; suppressed: boolean }>('SELECT status, suppressed FROM ml_alerts WHERE id = ?', job.alert_id)
      if (!a || a.status !== 'new' || a.suppressed) { await store.cancel(job.id, 'alert is no longer new'); continue }
    }
    const t0 = Date.now()
    const res = await deliver(ch.kind, { id: job.id, kind: job.kind, payload: job.payload }, settings.delivery.timeout_sec)
    await store.recordAttempt(job.id, res.ok, res.status, res.detail, Date.now() - t0)
    if (res.ok) { await store.markSent(job.id, res.detail); health.delivered++; health.lastDeliveryOk = Date.now(); continue }
    health.failed++
    const outcome = await store.markFailed(job, res.detail, settings.delivery, res.retryAfterSec)
    log('warn', 'delivery failed', { job: job.id, channel: job.channel_id, attempt: job.attempts, outcome, detail: res.detail })
    if (outcome === 'dead') await onDead(job, settings.delivery.max_attempts)
  }
  return jobs.length
}

/** A job exhausted its retries: flag the alert (visible in the Alert Center), and try the other enabled channels once so the page is not lost. */
async function onDead(job: store.Claimed, maxAttempts: number) {
  health.dead++
  if (!job.alert_id) return
  await run('UPDATE ml_alerts SET delivery_failed = TRUE WHERE id = ?', job.alert_id)
  await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, from_value, comment) VALUES (?, ?, ?, ?, ?, ?)', job.alert_id, now(), 'notifier', 'delivery_failed', job.channel_id, `gave up after ${job.attempts} attempts`)
  const a = await get<any>('SELECT status, summary FROM ml_alerts WHERE id = ?', job.alert_id)
  if (!a || a.status !== 'new') return
  const others = (await store.listChannels()).filter((c) => c.enabled && c.configured && c.id !== job.channel_id)
  await store.enqueue(others.map((c) => ({ dedupe: `fb:${job.alert_id}:${c.id}`, kind: 'escalation' as const, alertId: job.alert_id!, channel: c.id, severity: job.severity ?? undefined,
    payload: { ...job.payload, note: `FALLBACK: delivery to "${job.channel_id}" failed after ${job.attempts} attempts. ${job.payload?.note ?? ''}` } })), maxAttempts)
}

export async function mirrorTick(): Promise<void> {
  if (!writerConfigured()) { health.mirror = 'not configured (CH_ML_API_WRITER_*): analyst feedback stays in PostgreSQL only'; return }
  const fb = await all<any>('SELECT * FROM ml_feedback_queue WHERE NOT mirrored ORDER BY ts LIMIT 100')
  const cmd = await all<any>('SELECT * FROM ml_command_queue WHERE NOT mirrored ORDER BY ts LIMIT 20')
  const dt = (s: number) => new Date(s * 1000).toISOString().replace('T', ' ').slice(0, 23)
  if (fb.length) {
    await insertRows('ndr_ml_feedback', fb.map((r: any) => ({ feedback_id: r.id, created_at: dt(r.ts), detection_id: r.alert_id, actor: r.actor, action: r.action, status: r.status, scope: JSON.stringify(r.scope), expires_at: r.expires_at ? dt(r.expires_at).slice(0, 19) : null, comment: r.comment })))
    await run('UPDATE ml_feedback_queue SET mirrored = TRUE WHERE id = ANY(?)', fb.map((r: any) => r.id))
  }
  if (cmd.length) {
    await insertRows('ndr_ml_commands', cmd.map((r: any) => ({ command_id: r.id, created_at: dt(r.ts), actor: r.actor, command: r.command, params: JSON.stringify(r.params) })))
    await run('UPDATE ml_command_queue SET mirrored = TRUE WHERE id = ANY(?)', cmd.map((r: any) => r.id))
  }
  health.mirror = 'ok'
}

/**
 * The CSIRT-Fin scan and its post-change health checks can take longer than a notifier tick. They run in the BACKGROUND (one at a time each), so a slow ClickHouse query can never delay
 * alert delivery or the heartbeat. A failure is recorded in health.errors under the name given here (not the start-pass name) and clears itself when the next run succeeds.
 */
const running = new Set<string>()
function background(name: string, fn: () => Promise<unknown>): void {
  if (running.has(name)) return
  running.add(name)
  fn().then(() => { delete health.errors[name] }, (e) => { health.errors[name] = (e as Error).message.slice(0, 300); log('error', `${name} failed`, { error: health.errors[name] }) }).finally(() => running.delete(name))
}

export async function tick(): Promise<void> {
  health.lastTick = Date.now()
  for (const [name, fn] of [['sync', syncDetections], ['digest', digestTick], ['escalation', escalationTick], ['delivery', () => deliveryTick()], ['mirror', mirrorTick], ['rules', rulesSyncTick], ['ops', () => opsTick(PUBLIC_URL())], ['ti-start', () => background('ti-scan', tiTick)], ['ti-enforcement-start', () => background('ti-enforcement', enforcementTick)]] as const) {
    try { await (fn as () => Promise<unknown>)(); delete health.errors[name] } catch (e) { health.errors[name] = (e as Error).message.slice(0, 300); log('error', `${name} failed`, { error: health.errors[name] }) }
  }
  // heartbeat last, with what this tick saw: the independent watchdog and the API read it from PostgreSQL
  try { await writeHeartbeat(health.errors) } catch (e) { log('error', 'heartbeat failed', { error: (e as Error).message.slice(0, 200) }) }
  health.backlog = (await get<{ n: number }>("SELECT count(*) AS n FROM notif_outbox WHERE status IN ('pending','sending')"))?.n ?? 0
}
