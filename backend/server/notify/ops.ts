// Operational monitoring: does the NDR still SEE, PROCESS and TELL? Everything here is about the platform's own health, never about traffic.
//   evaluate()   pure: a snapshot of measurements -> the conditions that are currently true (no I/O, unit-tested)
//   classify()   pure: separates "nothing suspicious" from "no telemetry", "processing failed" and "notification failed"
//   reconcile()  pure: open / remind / resolve decisions with flap damping
//   collect*/apply*  the I/O: measurements from ClickHouse and PostgreSQL, state in ops_alerts, jobs in the existing durable outbox (kind 'ops')
// A healthy state is never reported when a measurement could not be taken: an unreadable source is "unknown", not "ok".
import { all, get, now, run } from '../auth/db.ts'
import { query } from '../ch.ts'
import { config } from '../config.ts'
import { kafkaStats } from '../ndr.ts'
import { buildOpsPayload } from './payload.ts'
import { isSeverity, sevRank, type Channel, type Severity } from './policy.ts'
import * as store from './store.ts'

export interface OpsSettings {
  enabled: boolean
  channels: string[]                 // '*' or channel ids
  min_severity: Severity             // below this a finding stays in-app (visible on Data Health), it is never silently dropped
  renotify_hours: number             // reminder while a condition stays open; 0 = never
  send_recovery: boolean
  resolve_after_sec: number          // a condition must stay clear this long before it is resolved (flap damping)
  thresholds: {
    traffic_stale_sec: number        // traffic logs normally arrive every second
    threat_stale_sec: number         // 0 = not monitored: threat events are sparse by nature
    kafka_poll_stale_sec: number
    scorer_stale_sec: number         // no successful scoring run
    detection_lag_sec: number        // processing lag of the scorer
    backlog_max: number              // pending notifications
    backlog_age_sec: number          // oldest pending notification
    dead_recent_sec: number
    channel_fail_consecutive: number
    heartbeat_stale_sec: number      // notifier heartbeat (checked by the independent watchdog)
  }
}
export const DEFAULT_OPS: OpsSettings = {
  enabled: true, channels: ['*'], min_severity: 'medium', renotify_hours: 6, send_recovery: true, resolve_after_sec: 180,
  thresholds: { traffic_stale_sec: 600, threat_stale_sec: 0, kafka_poll_stale_sec: 300, scorer_stale_sec: 900, detection_lag_sec: 1800, backlog_max: 200, backlog_age_sec: 900, dead_recent_sec: 3600, channel_fail_consecutive: 3, heartbeat_stale_sec: 180 },
}

export function validateOps(input: any, channelIds: string[]): OpsSettings {
  const bad = (m: string): never => { throw new Error(m) }
  const out = structuredClone(DEFAULT_OPS)
  const num = (v: unknown, lo: number, hi: number, what: string) => { const n = Number(v); if (!Number.isFinite(n) || n < lo || n > hi) bad(`${what} must be between ${lo} and ${hi}`); return Math.round(n) }
  if (input?.enabled != null) out.enabled = !!input.enabled
  if (input?.channels != null) {
    if (!Array.isArray(input.channels) || input.channels.length > 20) bad('channels must be a list')
    for (const c of input.channels) if (c !== '*' && !channelIds.includes(String(c))) bad(`unknown channel ${String(c).slice(0, 40)}`)
    out.channels = input.channels.map(String)
  }
  if (input?.min_severity != null) { if (!isSeverity(input.min_severity)) bad('min_severity is invalid'); out.min_severity = input.min_severity }
  if (input?.renotify_hours != null) out.renotify_hours = num(input.renotify_hours, 0, 168, 'renotify_hours')
  if (input?.send_recovery != null) out.send_recovery = !!input.send_recovery
  if (input?.resolve_after_sec != null) out.resolve_after_sec = num(input.resolve_after_sec, 30, 3600, 'resolve_after_sec')
  const t = input?.thresholds ?? {}
  const T = out.thresholds
  const rng: Record<keyof OpsSettings['thresholds'], [number, number]> = { traffic_stale_sec: [60, 86400], threat_stale_sec: [0, 604800], kafka_poll_stale_sec: [60, 86400], scorer_stale_sec: [120, 86400], detection_lag_sec: [120, 86400],
    backlog_max: [1, 100000], backlog_age_sec: [60, 86400], dead_recent_sec: [300, 604800], channel_fail_consecutive: [1, 50], heartbeat_stale_sec: [60, 3600] }
  for (const k of Object.keys(rng) as Array<keyof typeof rng>) if (t[k] != null) T[k] = num(t[k], rng[k][0], rng[k][1], `thresholds.${k}`)
  return out
}

// ------------------------------------------------------------------ snapshot and evaluation (pure)
export interface OpsSnapshot {
  at: number
  clickhouse: { ok: boolean; error?: string }
  traffic: { ageSec: number | null } | null            // null: could not be measured. ageSec null: no events at all in the lookback
  threat: { ageSec: number | null } | null
  kafka: { error?: string; consumers: Array<{ table: string; lastPollAgeSec: number | null; exceptionAgeSec: number | null; exceptionText: string | null }> } | null
  scorer: { tablesPresent: boolean; everRan: boolean; lastOkAgeSec: number | null; failedRecent: number; lagSec: number | null } | null
  notifier: { heartbeatAgeSec: number | null; passErrors: Record<string, string>; backlog: number; oldestPendingAgeSec: number | null; deadRecent: number }
  channels: Array<{ id: string; enabled: boolean; configured: boolean; consecutiveFailures: number; lastOkAgeSec: number | null }>
}
export interface Finding { key: string; category: 'telemetry' | 'pipeline' | 'detection' | 'ml' | 'notification' | 'watchdog'; severity: 'critical' | 'high' | 'medium' | 'low'; title: string; detail: string }

const fmt = (s: number) => (s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 129600 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} d`)

export function evaluate(x: OpsSnapshot, cfg: OpsSettings): Finding[] {
  const T = cfg.thresholds, f: Finding[] = []
  const add = (key: string, category: Finding['category'], severity: Finding['severity'], title: string, detail: string) => f.push({ key, category, severity, title, detail })

  if (!x.clickhouse.ok) add('clickhouse_unreachable', 'pipeline', 'critical', 'ClickHouse is unreachable', `Detection, the console and notifications from telemetry cannot work. ${x.clickhouse.error ?? ''}`.trim())

  const kafkaBad = (x.kafka?.consumers ?? []).some((c) => (c.lastPollAgeSec == null || c.lastPollAgeSec > T.kafka_poll_stale_sec) || (c.exceptionAgeSec != null && c.exceptionAgeSec < 3600))
  const stale = (kind: 'traffic' | 'threat', m: { ageSec: number | null } | null, limit: number) => {
    if (!m || limit <= 0) return
    if (m.ageSec != null && m.ageSec <= limit) return
    add(`telemetry_stale:${kind}`, 'telemetry', kind === 'traffic' && kafkaBad ? 'high' : kind === 'traffic' ? 'high' : 'medium', `${kind === 'traffic' ? 'Traffic' : 'Threat'} telemetry is stale`,
      (m.ageSec == null ? `No ${kind} events were stored in the last 24 hours.` : `The newest ${kind} event is ${fmt(m.ageSec)} old (limit ${fmt(limit)}).`)
      + (kafkaBad ? ' A Kafka consumer is also unhealthy, so the pipeline is the likely cause.' : ' The Kafka consumers look healthy, so the source (the firewall or log shipper) may have stopped sending. This is not proof.')
      + ' Until it recovers, "no alerts" does NOT mean "no suspicious activity".')
  }
  if (x.clickhouse.ok) { stale('traffic', x.traffic, T.traffic_stale_sec); stale('threat', x.threat, T.threat_stale_sec) }

  if (x.kafka?.error) add('kafka_state_unreadable', 'pipeline', 'low', 'Kafka consumer state cannot be read', x.kafka.error)
  for (const c of x.kafka?.consumers ?? []) {
    if (c.lastPollAgeSec == null || c.lastPollAgeSec > T.kafka_poll_stale_sec) add(`kafka_consumer_stalled:${c.table}`, 'pipeline', 'high', `Kafka consumer ${c.table} is not polling`, c.lastPollAgeSec == null ? 'The consumer has never polled.' : `The consumer last polled ${fmt(c.lastPollAgeSec)} ago (limit ${fmt(T.kafka_poll_stale_sec)}).`)
    if (c.exceptionAgeSec != null && c.exceptionAgeSec < 3600) add(`kafka_consumer_exception:${c.table}`, 'pipeline', 'medium', `Kafka consumer ${c.table} reported an error`, `${fmt(c.exceptionAgeSec)} ago: ${c.exceptionText ?? 'no text'}. Rows may be skipped or delayed.`)
  }

  const s = x.scorer
  if (s?.tablesPresent && s.everRan) {
    if (s.lastOkAgeSec == null || s.lastOkAgeSec > T.scorer_stale_sec) add('scorer_stalled', 'detection', 'high', 'The detection scorer has not completed a run', `${s.lastOkAgeSec == null ? 'No successful scoring run in the last 24 hours.' : `The last successful scoring run was ${fmt(s.lastOkAgeSec)} ago (limit ${fmt(T.scorer_stale_sec)}).`} ML and rule detections are not being produced meanwhile; firewall threat events still reach the console.`)
    else if (s.failedRecent >= 3) add('scorer_failing', 'ml', 'medium', 'Scoring runs are failing', `${s.failedRecent} failed scoring runs in the last 30 minutes (the last success was ${fmt(s.lastOkAgeSec)} ago).`)
    if (s.lagSec != null && s.lagSec > T.detection_lag_sec) add('detection_latency', 'detection', 'medium', 'Detection latency is high', `The scorer is ${fmt(s.lagSec)} behind real time (limit ${fmt(T.detection_lag_sec)}). Detections are late, not missing.`)
  }

  const n = x.notifier
  if (n.heartbeatAgeSec == null || n.heartbeatAgeSec > T.heartbeat_stale_sec) add('notifier_heartbeat_lost', 'watchdog', 'high', 'The notifier is not running', n.heartbeatAgeSec == null ? 'The notifier has never reported a heartbeat.' : `No notifier heartbeat for ${fmt(n.heartbeatAgeSec)} (limit ${fmt(T.heartbeat_stale_sec)}). New alerts are not being created or sent; pending notifications wait in the durable outbox.`)
  for (const [pass, err] of Object.entries(n.passErrors)) add(`notifier_pass_failing:${pass}`, pass === 'sync' || pass === 'delivery' ? 'notification' : 'pipeline', pass === 'sync' || pass === 'delivery' ? 'high' : 'medium', `Notifier pass "${pass}" is failing`, err)
  if (n.backlog > T.backlog_max) add('notification_backlog', 'notification', 'medium', 'Notification backlog is large', `${n.backlog} notifications are waiting (limit ${T.backlog_max}).`)
  if (n.oldestPendingAgeSec != null && n.oldestPendingAgeSec > T.backlog_age_sec) add('notification_stalled', 'notification', 'high', 'Notifications are not being delivered', `The oldest pending notification has waited ${fmt(n.oldestPendingAgeSec)} (limit ${fmt(T.backlog_age_sec)}).`)
  if (n.deadRecent > 0) add('notification_dead_jobs', 'notification', 'medium', 'Notifications failed permanently', `${n.deadRecent} notification(s) exhausted their retries in the last ${fmt(T.dead_recent_sec)}. They are flagged on their alerts and can be retried from the Notifications page.`)
  for (const c of x.channels) {
    if (!c.enabled) continue
    if (!c.configured) add(`channel_not_configured:${c.id}`, 'notification', 'medium', `Channel ${c.id} is enabled but has no secret`, 'The environment variable holding its webhook or credentials is missing, so nothing can be sent to it.')
    else if (c.consecutiveFailures >= T.channel_fail_consecutive) add(`channel_delivery_failing:${c.id}`, 'notification', 'high', `Delivery to ${c.id} keeps failing`, `${c.consecutiveFailures} consecutive failed attempts${c.lastOkAgeSec != null ? `; last confirmed delivery ${fmt(c.lastOkAgeSec)} ago` : '; no confirmed delivery on record'}.`)
  }
  return f
}

export type PipelineState = 'no_suspicious_activity' | 'no_telemetry' | 'processing_failed' | 'notification_failed' | 'unknown'
/** The four situations an analyst must not confuse, plus "unknown". The first matching rule wins, worst first. */
export function classify(x: OpsSnapshot, findings: Finding[]): { state: PipelineState; headline: string; reasons: string[] } {
  const by = (cats: Finding['category'][]) => findings.filter((f) => cats.includes(f.category))
  if (!x.clickhouse.ok) return { state: 'unknown', headline: 'The telemetry store cannot be read', reasons: ['ClickHouse is unreachable, so neither data nor detections can be checked.'] }
  const tele = findings.filter((f) => f.key.startsWith('telemetry_stale') || f.key.startsWith('kafka_consumer'))
  if (tele.length) return { state: 'no_telemetry', headline: 'No (or stale) telemetry is arriving', reasons: tele.map((f) => f.title + ': ' + f.detail) }
  if (x.traffic == null) return { state: 'unknown', headline: 'Telemetry freshness could not be measured', reasons: ['The freshness query failed, so a quiet network cannot be told from a broken pipeline.'] }
  const proc = by(['detection', 'ml', 'pipeline']).filter((f) => !f.key.startsWith('kafka_state'))
  if (proc.length || x.notifier.passErrors.sync) return { state: 'processing_failed', headline: 'Telemetry is arriving but detection or processing is failing', reasons: proc.map((f) => f.title + ': ' + f.detail).concat(x.notifier.passErrors.sync ? [`Alert sync: ${x.notifier.passErrors.sync}`] : []) }
  const notif = by(['notification', 'watchdog'])
  if (notif.length) return { state: 'notification_failed', headline: 'Detections may be succeeding but notifications are failing', reasons: notif.map((f) => f.title + ': ' + f.detail) }
  return { state: 'no_suspicious_activity', headline: 'Telemetry is flowing and processed; the absence of alerts means no detection fired', reasons: ['Detection coverage is limited to the telemetry listed in docs/DETECTION_COVERAGE.md.'] }
}

// ------------------------------------------------------------------ state machine (pure)
export interface OpsRow { key: string; category: string; severity: string; title: string; detail: string; status: 'open' | 'resolved'; opened_at: number; last_seen: number; episode: number; notified_at: number | null; last_notified_at: number | null; resolved_at: number | null; resolved_notified: boolean }
export interface Step { upsert: Finding[]; resolve: string[]; notify: Array<{ key: string; state: 'open' | 'reminder' | 'resolved' }> }

export function reconcile(rows: OpsRow[], findings: Finding[], cfg: OpsSettings, t: number): Step {
  const step: Step = { upsert: [], resolve: [], notify: [] }
  const byKey = new Map(rows.map((r) => [r.key, r]))
  const active = new Set(findings.map((f) => f.key))
  const loud = (sev: string) => sevRank(sev) >= sevRank(cfg.min_severity)
  for (const f of findings) {
    step.upsert.push(f)
    const r = byKey.get(f.key)
    if (!loud(f.severity)) continue
    if (!r || r.status === 'resolved') { step.notify.push({ key: f.key, state: 'open' }); continue }
    if (r.notified_at == null || sevRank(f.severity) > sevRank(r.severity)) { step.notify.push({ key: f.key, state: 'open' }); continue }
    if (cfg.renotify_hours > 0 && t - (r.last_notified_at ?? r.notified_at) >= cfg.renotify_hours * 3600) step.notify.push({ key: f.key, state: 'reminder' })
  }
  for (const r of rows) {
    if (r.status !== 'open' || active.has(r.key)) continue
    if (t - r.last_seen < cfg.resolve_after_sec) continue
    step.resolve.push(r.key)
    if (cfg.send_recovery && r.notified_at != null) step.notify.push({ key: r.key, state: 'resolved' })
  }
  return step
}

/** Channels an operational notice may use: enabled, configured, allowed by the ops policy, not the channel the finding is about, and not a channel that is itself failing
 *  (sending a failure notice into a failing channel would only add to its backlog). When nothing remains the notice stays visible in-app. */
export function opsTargets(key: string, severity: string, cfg: OpsSettings, channels: Channel[], failing: Set<string>): Channel[] {
  const about = key.startsWith('channel_delivery_failing:') || key.startsWith('channel_not_configured:') ? key.split(':')[1] : null
  return channels.filter((c) => c.enabled && c.configured && c.id !== about && !failing.has(c.id) && (cfg.channels.includes('*') || cfg.channels.includes(c.id)))
}

// ------------------------------------------------------------------ I/O
const ident = (s: string) => s.replace(/[^A-Za-z0-9_.-]/g, '')
export async function getOpsSettings(): Promise<OpsSettings> {
  const r = await get<{ value: Partial<OpsSettings> }>('SELECT value FROM notif_settings WHERE key = ?', 'ops')
  return { ...DEFAULT_OPS, ...(r?.value ?? {}), thresholds: { ...DEFAULT_OPS.thresholds, ...(r?.value?.thresholds ?? {}) } }
}
export const saveOpsSettings = (s: OpsSettings, by: string) => run('INSERT INTO notif_settings (key, value, updated_at, updated_by) VALUES (?, ?::jsonb, ?, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by', 'ops', JSON.stringify(s), now(), by)

/** The notifier records what it sees about itself every tick; the watchdog and the API read it from here, so neither depends on the notifier being alive to be told. */
export async function writeHeartbeat(errors: Record<string, string>) {
  await store.setSync('notifier_heartbeat', String(now()))
  await store.setSync('notifier_errors', JSON.stringify(errors).slice(0, 4000))
}

async function age(sql: string, p: Record<string, string | number> = {}): Promise<number | null> {
  const r = (await query(sql, p)).rows[0]
  const t = Number(r?.t)
  return t > 86400 ? Math.max(0, now() - t) : null
}

/** All measurements. Each ClickHouse probe is independent: a failed one becomes `null` (unknown), never a healthy default. */
export async function collectSnapshot(opts: { clickhouse?: boolean } = {}): Promise<OpsSnapshot> {
  const t = now()
  const snap: OpsSnapshot = { at: t, clickhouse: { ok: true }, traffic: null, threat: null, kafka: null, scorer: null, notifier: { heartbeatAgeSec: null, passErrors: {}, backlog: 0, oldestPendingAgeSec: null, deadRecent: 0 }, channels: [] }
  const cfg = await getOpsSettings()
  const hb = await store.getSync('notifier_heartbeat')
  snap.notifier.heartbeatAgeSec = hb ? Math.max(0, t - Number(hb)) : null
  try { snap.notifier.passErrors = JSON.parse((await store.getSync('notifier_errors')) ?? '{}') } catch { /* unreadable: treated as none, the heartbeat check still covers a dead notifier */ }
  const q = (await get<any>("SELECT count(*) FILTER (WHERE status IN ('pending','sending')) AS backlog, min(created_at) FILTER (WHERE status IN ('pending','sending') AND next_attempt_at <= ?) AS oldest, count(*) FILTER (WHERE status = 'dead' AND created_at > ?) AS dead FROM notif_outbox", t, t - cfg.thresholds.dead_recent_sec))
  snap.notifier.backlog = Number(q?.backlog ?? 0); snap.notifier.oldestPendingAgeSec = q?.oldest ? Math.max(0, t - Number(q.oldest)) : null; snap.notifier.deadRecent = Number(q?.dead ?? 0)
  const ch = await store.listChannels(), hl = await store.channelHealth()
  snap.channels = ch.map((c) => { const h = hl.find((x: any) => x.channel_id === c.id); return { id: c.id, enabled: c.enabled, configured: c.configured, consecutiveFailures: Number(h?.consecutive_failures ?? 0), lastOkAgeSec: h?.last_sent ? Math.max(0, t - Number(h.last_sent)) : null } })
  if (opts.clickhouse === false) return snap

  try { await query('SELECT 1') } catch (e) { snap.clickhouse = { ok: false, error: (e as Error).message.slice(0, 200) }; return snap }
  const db = ident(config.database)
  try { snap.traffic = { ageSec: await age(`SELECT toUnixTimestamp(max(event_time)) AS t FROM \`${db}\`.\`${ident(config.table)}\` WHERE event_time >= now() - INTERVAL 1 DAY`) } } catch { snap.traffic = null }
  try { snap.threat = { ageSec: await age(`SELECT toUnixTimestamp(max(event_time)) AS t FROM \`${db}\`.\`${ident(process.env.CH_THREAT_TABLE ?? 'threat_logs')}\` WHERE event_time >= now() - INTERVAL 7 DAY`) } } catch { snap.threat = null }
  try {
    const k = await kafkaStats()
    snap.kafka = { ...(k.error ? { error: k.error } : {}), consumers: k.stats.map((s) => ({ table: s.table, lastPollAgeSec: s.lastPoll ? Math.max(0, t - s.lastPoll) : null, exceptionAgeSec: s.lastException ? Math.max(0, t - s.lastException.at) : null, exceptionText: s.lastException?.text ?? null })) }
  } catch (e) { snap.kafka = { error: (e as Error).message.slice(0, 200), consumers: [] } }
  try {
    const r = (await query(`SELECT toUnixTimestamp(maxIf(finished_at, ok = 1 AND kind = 'score')) AS last_ok, countIf(ok = 0 AND kind = 'score' AND started_at >= now() - INTERVAL 30 MINUTE) AS failed,
        argMaxIf(lag_sec, finished_at, ok = 1 AND kind = 'score') AS lag, count() AS n FROM \`${db}\`.ndr_ml_runs WHERE started_at >= now() - INTERVAL 1 DAY`)).rows[0]
    snap.scorer = { tablesPresent: true, everRan: Number(r?.n) > 0, lastOkAgeSec: Number(r?.last_ok) > 86400 ? Math.max(0, t - Number(r.last_ok)) : null, failedRecent: Number(r?.failed ?? 0), lagSec: r?.lag == null ? null : Number(r.lag) }
  } catch (e) { snap.scorer = /UNKNOWN_TABLE|Unknown table|doesn't exist|Code: 60/.test((e as Error).message) ? { tablesPresent: false, everRan: false, lastOkAgeSec: null, failedRecent: 0, lagSec: null } : null }
  return snap
}

export async function listOps(): Promise<OpsRow[]> {
  return all<OpsRow>('SELECT key, category, severity, title, detail, status, opened_at, last_seen, episode, notified_at, last_notified_at, resolved_at, resolved_notified FROM ops_alerts ORDER BY (status = \'open\') DESC, last_seen DESC LIMIT 500')
}

/** Applies one evaluation: updates ops_alerts and enqueues notices in the durable outbox. `scope` limits which stored rows this caller owns (the watchdog owns only its own keys). */
export async function applyOps(findings: Finding[], opts: { source: 'notifier' | 'watchdog'; owns: (key: string) => boolean; publicUrl: string }): Promise<Step> {
  const cfg = await getOpsSettings(), t = now()
  const rows = (await listOps()).filter((r) => opts.owns(r.key))
  const step = reconcile(rows, findings.filter((f) => opts.owns(f.key)), cfg, t)
  const byKey = new Map(rows.map((r) => [r.key, r]))
  const fresh = new Map(findings.map((f) => [f.key, f]))
  for (const f of step.upsert) {
    const r = byKey.get(f.key)
    if (!r) await run('INSERT INTO ops_alerts (key, category, severity, title, detail, opened_at, last_seen, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', f.key, f.category, f.severity, f.title, f.detail, t, t, opts.source)
    else if (r.status === 'resolved') await run("UPDATE ops_alerts SET status = 'open', category = ?, severity = ?, title = ?, detail = ?, opened_at = ?, last_seen = ?, episode = episode + 1, occurrences = 1, notified_at = NULL, last_notified_at = NULL, resolved_at = NULL, resolved_notified = FALSE WHERE key = ?", f.category, f.severity, f.title, f.detail, t, t, f.key)
    else await run('UPDATE ops_alerts SET category = ?, severity = ?, title = ?, detail = ?, last_seen = ?, occurrences = occurrences + 1 WHERE key = ?', f.category, f.severity, f.title, f.detail, t, f.key)
  }
  if (!cfg.enabled) { for (const k of step.resolve) await run("UPDATE ops_alerts SET status = 'resolved', resolved_at = ? WHERE key = ?", t, k); return step }
  const channels = await store.listChannels()
  const failing = new Set<string>((await store.channelHealth()).filter((h: any) => Number(h.consecutive_failures) >= cfg.thresholds.channel_fail_consecutive).map((h: any) => h.channel_id as string))
  const settings = await store.getSettings()
  for (const k of step.resolve) await run("UPDATE ops_alerts SET status = 'resolved', resolved_at = ? WHERE key = ?", t, k)
  for (const n of step.notify) {
    const cur = fresh.get(n.key) ?? rows.find((r) => r.key === n.key)!
    const row = (await get<OpsRow>('SELECT * FROM ops_alerts WHERE key = ?', n.key))!
    const targets = opsTargets(n.key, cur.severity, cfg, channels, failing)
    const bucket = n.state === 'reminder' ? Math.floor(t / (Math.max(1, cfg.renotify_hours) * 3600)) : 0
    const payload = buildOpsPayload({ key: n.key, category: cur.category, severity: cur.severity, title: cur.title, detail: cur.detail, opened_at: row.opened_at }, n.state, opts.publicUrl)
    await store.enqueue(targets.map((c) => ({ dedupe: `ops:${n.key}:${row.episode}:${n.state}:${sevRank(cur.severity)}:${bucket}:${c.id}`, kind: 'ops' as const, channel: c.id, severity: cur.severity, payload })), settings.delivery.max_attempts)
    if (n.state === 'resolved') await run('UPDATE ops_alerts SET resolved_notified = TRUE WHERE key = ?', n.key)
    else await run('UPDATE ops_alerts SET notified_at = COALESCE(notified_at, ?), last_notified_at = ? WHERE key = ?', t, t, n.key)
  }
  return step
}

/** The notifier's own pass: everything measurable, applied to the keys the watchdog does not own. */
export const NOTIFIER_OWNS = (key: string) => !key.startsWith('wd:')
export async function opsTick(publicUrl: string): Promise<Step> {
  const snap = await collectSnapshot()
  // a notifier cannot report itself dead; that is the watchdog's job
  return applyOps(evaluate(snap, await getOpsSettings()).filter((f) => f.key !== 'notifier_heartbeat_lost'), { source: 'notifier', owns: NOTIFIER_OWNS, publicUrl })
}

/** Independent watchdog (its own process, CronJob): reports a dead notifier, and while the notifier is silent also checks telemetry freshness itself, because nothing else will. */
export async function watchdogRun(publicUrl: string): Promise<{ findings: Finding[]; step: Step }> {
  const cfg = await getOpsSettings()
  const snap = await collectSnapshot()
  const hbLost = snap.notifier.heartbeatAgeSec == null || snap.notifier.heartbeatAgeSec > cfg.thresholds.heartbeat_stale_sec
  const all_ = evaluate(snap, cfg)
  const mine = all_.filter((f) => f.key === 'notifier_heartbeat_lost' || (hbLost && (f.key.startsWith('telemetry_stale:') || f.key === 'clickhouse_unreachable' || f.key.startsWith('kafka_consumer_stalled:'))))
    .map((f) => ({ ...f, key: f.key === 'notifier_heartbeat_lost' ? 'wd:notifier_heartbeat_lost' : `wd:${f.key}` }))
  const step = await applyOps(mine, { source: 'watchdog', owns: (k) => k.startsWith('wd:'), publicUrl })
  return { findings: mine, step }
}
