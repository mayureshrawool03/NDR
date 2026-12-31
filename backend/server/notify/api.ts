// Analyst and administrator endpoints for ML alerts and notifications. Reached through the v4 route table, so authentication, CSRF, the base permission and
// rate limits are already applied; actions that need a stronger permission check it here. No secret is ever returned: channels show only whether their
// secret exists. Every analyst action and every settings change is written to the audit trail (metadata contains no credentials).
import { randomUUID } from 'node:crypto'
import { audit } from '../auth/audit.ts'
import { all, get, now, run } from '../auth/db.ts'
import { hit } from '../auth/rateLimit.ts'
import { ApiError } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import type { H } from '../v4/explore.ts'
import { buildPayload, testSummary } from './payload.ts'
import { ALERT_STATUSES, SEVERITIES, isSeverity, validateSettings } from './policy.ts'
import * as store from './store.ts'
import { queueUpdate } from './adminApi.ts'

type Body = Record<string, any>
const bad = (m: string) => new ApiError('bad_request', m, 400)
const forbid = (m = 'You do not have permission for this action.') => new ApiError('forbidden', m, 403)
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const lim = (v: unknown, d: number, max: number) => Math.min(max, Math.max(1, Math.floor(Number(v)) || d))
const need = (ctx: Ctx, p: string) => { if (!ctx.permissions.has(p)) throw forbid() }
const id = (v: unknown) => { if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(v)) throw bad('invalid id'); return v }
const strs = (v: unknown, allowed: readonly string[], what: string) => { if (v == null) return []; if (!Array.isArray(v) || v.some((x) => !allowed.includes(x))) throw bad(`invalid ${what}`); return v as string[] }
const PUBLIC_URL = () => process.env.PUBLIC_URL ?? 'http://localhost:8180'

export const alertsList: H = async (b: Body) => {
  const where: string[] = [], args: unknown[] = []
  const st = strs(b.status, ALERT_STATUSES, 'status'), sv = strs(b.severity, SEVERITIES, 'severity')
  if (st.length) { where.push('status = ANY(?)'); args.push(`{${st.join(',')}}`) }
  if (sv.length) { where.push('severity = ANY(?)'); args.push(`{${sv.join(',')}}`) }
  if (b.assignee) { const a = String(b.assignee).trim().toLowerCase().slice(0, 64); if (a === '__none__') where.push('assignee IS NULL'); else { where.push('lower(assignee) = ?'); args.push(a) } }
  if (b.direction) { if (!['inbound', 'outbound', 'east_west', 'unknown'].includes(b.direction)) throw bad('invalid direction'); where.push('direction = ?'); args.push(b.direction) }
  if (b.q) { const q = String(b.q).trim().slice(0, 64); where.push('(src_ip = ? OR dst_ip = ? OR asset = ? OR category ILIKE ? OR id = ?)'); args.push(q, q, q, `%${q.replace(/[%_\\]/g, '\\$&')}%`, q) }
  // inventory-based filters: a server name, an environment, or destinations the inventory could not name
  if (b.server) { where.push("EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(summary->'targets_resolved', '[]'::jsonb)) t WHERE t->>'name' ILIKE ?)"); args.push(`%${String(b.server).trim().slice(0, 64).replace(/[%_\\]/g, '\\$&')}%`) }
  if (b.environment) { if (!['production', 'staging', 'development', 'other'].includes(b.environment)) throw bad('invalid environment'); where.push("EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(summary->'targets_resolved', '[]'::jsonb)) t WHERE t->>'environment' = ?)"); args.push(b.environment) }
  if (b.unmapped === true) where.push("EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(summary->'targets_resolved', '[]'::jsonb)) t WHERE t->>'status' = 'unknown')")
  if (Number.isFinite(Number(b.from))) { where.push('last_seen >= ?'); args.push(Math.floor(Number(b.from))) }
  if (Number.isFinite(Number(b.to))) { where.push('first_seen <= ?'); args.push(Math.floor(Number(b.to))) }
  const w = where.length ? `WHERE ${where.join(' AND ')}` : ''
  const order = ({ risk: 'risk DESC', last_seen: 'last_seen DESC', severity: "array_position(ARRAY['critical','high','medium','low','informational'], severity), risk DESC" } as Record<string, string>)[b.sort ?? 'last_seen'] ?? 'last_seen DESC'
  const rows = await all<any>(`SELECT id, investigation_id, category, severity, risk, status, suppressed, src_ip, dst_ip, asset, direction, first_seen, last_seen, observations, first_notified_at, escalated, delivery_failed, status_by, status_at, assignee, assigned_at,
      summary->'model' AS model, summary->>'severity_reason' AS severity_reason, (summary->'evidence'->>0) AS headline,
      (summary->'targets_resolved') AS targets, (summary->'risk'->>'score')::float AS calc_risk, (summary->'risk'->>'level') AS calc_level, (summary->'risk'->>'routing_severity') AS routing_severity FROM ml_alerts ${w} ORDER BY ${order} LIMIT ? OFFSET ?`, ...args, lim(b.limit, 50, 200), Math.min(10_000, Math.max(0, Math.floor(Number(b.offset)) || 0)))
  const total = (await get<{ n: number }>(`SELECT count(*) AS n FROM ml_alerts ${w}`, ...args))!.n
  const counts = await all<any>('SELECT status, severity, count(*) AS n FROM ml_alerts GROUP BY status, severity')
  return reply({ rows, total, counts })
}

export const alertGet: H = async (b: Body) => {
  const a = await get<any>('SELECT * FROM ml_alerts WHERE id = ?', id(b.id))
  if (!a) throw new ApiError('bad_request', 'Alert not found', 404)
  const events = await all<any>('SELECT ts, actor, kind, from_value, to_value, comment FROM ml_alert_events WHERE alert_id = ? ORDER BY id', a.id)
  const jobs = await all<any>(`SELECT o.id, o.kind, o.channel_id, o.severity, o.status, o.attempts, o.max_attempts, o.created_at, o.sent_at, o.next_attempt_at, o.last_error, o.provider_detail,
      (SELECT json_agg(json_build_object('ts', t.ts, 'ok', t.ok, 'http_status', t.http_status, 'detail', t.detail) ORDER BY t.id) FROM notif_attempts t WHERE t.outbox_id = o.id) AS attempts_log
    FROM notif_outbox o WHERE o.alert_id = ? ORDER BY o.id`, a.id)
  const notes = await all<any>('SELECT id, ts, author, body FROM ml_alert_notes WHERE alert_id = ? ORDER BY id', a.id)
  const related = await all<any>('SELECT id, category, severity, risk, status, first_seen, last_seen FROM ml_alerts WHERE investigation_id = ? AND id <> ? ORDER BY risk DESC LIMIT 50', a.investigation_id, a.id)
  return reply({ alert: a, events, notes, deliveries: jobs, related, facts_vs_assessment: { observed_facts: 'summary.observed, summary.baseline', model_assessment: 'summary.evidence, summary.severity_reason, risk', analyst_conclusion: 'status and events with an actor other than engine' } })
}

const ACTIONS: Record<string, { status: string; perm: string; feedback?: string }> = {
  acknowledge: { status: 'acknowledged', perm: 'alert.acknowledge' },
  investigate: { status: 'investigating', perm: 'alert.acknowledge' },
  resolve: { status: 'resolved', perm: 'alert.acknowledge' },
  reopen: { status: 'new', perm: 'alert.acknowledge' },
  false_positive: { status: 'false_positive', perm: 'alert.false_positive', feedback: 'false_positive' },
  confirm_suspicious: { status: 'investigating', perm: 'alert.acknowledge', feedback: 'suspicious' },
  confirm_attack: { status: 'investigating', perm: 'alert.escalate', feedback: 'confirmed_attack' },
  benign_anomaly: { status: 'resolved', perm: 'alert.acknowledge', feedback: 'benign_anomaly' },
}

export const alertAct: H = async (b: Body, ctx: Ctx) => {
  const act = ACTIONS[String(b.action)]
  if (!act) throw bad('unknown action')
  need(ctx, act.perm)
  const aid = id(b.id)
  const comment = String(b.comment ?? '').slice(0, 1000)
  if (act.feedback === 'false_positive' && comment.trim().length < 3) throw bad('A false-positive disposition needs a short reason.')
  const r = await store.setStatus(aid, act.status, ctx.user, comment)
  if (!r) throw new ApiError('bad_request', 'Alert not found', 404)
  if (act.feedback) {
    // scoped, expiring and auditable: it covers this entity and category only, never "this IP is always fine"
    const days = Math.min(180, Math.max(1, Math.floor(Number(b.expires_days)) || 30))
    const expires = act.feedback === 'false_positive' || act.feedback === 'benign_anomaly' ? now() + days * 86400 : null
    const s = r.row.summary
    await run('INSERT INTO ml_feedback_queue (id, ts, alert_id, actor, action, status, scope, expires_at, comment) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?)', randomUUID(), now(), aid, ctx.user, act.feedback, act.status,
      JSON.stringify({ entity: s.asset || s.src_ip, entity_type: s.asset ? 'asset' : 'src', category: s.category, expires_days: expires ? days : null }), expires, comment)
  }
  if (act.status === 'resolved' && r.from !== 'resolved') await queueUpdate(r.row as any, 'resolved', ctx.user, null, comment, (st) => st.updates.on_resolve, `resolve:${aid}:${now()}`)
  await audit({ type: 'ML_ALERT_STATUS', actor: null, target: null, meta: { actor_login: ctx.user, alert_id: aid, action: String(b.action), from: r.from, to: act.status } })
  return reply({ alert: r.row })
}

// -------------------------------------------------------------- notifications
export const notifySettings: H = async (_b: Body, ctx: Ctx) => {
  need(ctx, 'settings.view')
  return reply({ channels: await store.listChannels(), settings: await store.getSettings(), health: await store.channelHealth(), secrets_note: 'Webhook URLs, SMTP passwords and tokens live in Kubernetes Secrets and are never shown here. Only whether each exists is reported.' })
}

export const notifySettingsUpdate: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'settings.edit')
  const channels = await store.listChannels()
  const changed: string[] = []
  const settings = b.settings ? (() => { try { return validateSettings(b.settings, channels.map((c) => c.id)) } catch (e) { throw bad((e as Error).message) } })() : null
  for (const c of b.channels ?? []) {
    const cur = channels.find((x) => x.id === c.id)
    if (!cur) throw bad('unknown channel')
    if (c.min_severity != null && !isSeverity(c.min_severity)) throw bad('invalid min_severity')
    if (c.enabled === true && !cur.configured) throw bad(`${cur.name} cannot be enabled: its secret is not configured in the environment`)
  }
  for (const c of b.channels ?? []) {
    await run('UPDATE notif_channels SET enabled = COALESCE(?, enabled), min_severity = COALESCE(?, min_severity), updated_at = ?, updated_by = ? WHERE id = ?', typeof c.enabled === 'boolean' ? c.enabled : null, c.min_severity ?? null, now(), ctx.user, c.id)
    changed.push(`channel:${c.id}`)
  }
  if (settings) { await store.saveSettings(settings, ctx.user); changed.push('settings') }
  await audit({ type: 'NOTIFY_SETTINGS_UPDATED', meta: { actor_login: ctx.user, changed: changed.join(',') } })
  return notifySettings({}, ctx)
}

export const notifyTest: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'settings.edit')
  const g = hit(`notify-test:${ctx.user}`, 3, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many test messages. Try again in ${g.retryAfter} s.`, 429)
  const ch = (await store.listChannels()).find((c) => c.id === b.channel)
  if (!ch) throw bad('unknown channel')
  if (!ch.configured) throw bad('this channel has no secret configured in the environment')
  const settings = await store.getSettings()
  await store.enqueue([{ dedupe: `test:${ch.id}:${randomUUID()}`, kind: 'test', channel: ch.id, severity: 'low', payload: buildPayload(testSummary(), PUBLIC_URL(), true) }], settings.delivery.max_attempts)
  await audit({ type: 'NOTIFY_TEST_SENT', meta: { actor_login: ctx.user, channel: ch.id } })
  return reply({ queued: true, note: 'The test is queued and sent by the notifier. Its real outcome appears under delivery history; nothing is reported as delivered until the provider confirms.' })
}

export const notifyOutbox: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'alerts.view')
  const st = strs(b.status, ['pending', 'sending', 'sent', 'dead', 'cancelled'], 'status')
  const rows = await all<any>(`SELECT o.id, o.kind, o.alert_id, o.channel_id, o.severity, o.status, o.attempts, o.max_attempts, o.created_at, o.sent_at, o.next_attempt_at, o.last_error, o.provider_detail
    FROM notif_outbox o ${st.length ? 'WHERE o.status = ANY(?)' : ''} ORDER BY o.id DESC LIMIT ?`, ...(st.length ? [`{${st.join(',')}}`] : []), lim(b.limit, 50, 200))
  return reply({ rows, health: await store.channelHealth() })
}

export const notifyRetry: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'settings.edit')
  const n = Math.floor(Number(b.id))
  if (!Number.isFinite(n) || n < 1) throw bad('invalid id')
  const ok = await store.requeueDead(n)
  if (ok) await audit({ type: 'NOTIFY_RETRY', meta: { actor_login: ctx.user, outbox_id: n } })
  return reply({ requeued: ok })
}

export const mlRetrain: H = async (_b: Body, ctx: Ctx) => {
  need(ctx, 'settings.edit')
  const g = hit('ml-retrain', 1, 600)
  if (!g.ok) throw new ApiError('rate_limited', `A retrain was requested recently. Try again in ${g.retryAfter} s.`, 429)
  const cid = randomUUID()
  await run('INSERT INTO ml_command_queue (id, ts, actor, command, params) VALUES (?, ?, ?, ?, ?::jsonb)', cid, now(), ctx.user, 'retrain', '{}')
  await audit({ type: 'ML_RETRAIN_REQUESTED', meta: { actor_login: ctx.user, command_id: cid } })
  return reply({ requested: true, note: 'The training job picks this up, trains a candidate, evaluates it, and promotes it only if it passes. The active model keeps scoring meanwhile.' })
}

const ROLLBACK_MODELS = /^(?:(?:asset_out|asset_in|asset_ew|src_scan)(?:_cluster)?|attack_classifier)$/
const MODEL_VERSION = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/

/** Request a model rollback. The API never touches models: it validates, audits and queues a command; the ML worker re-verifies the artifact hash, refuses if no verified
 * retired model exists, and records the outcome (shown on the Model health page). */
export const mlRollback: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'settings.edit')
  const model = String(b.model ?? ''), version = b.version == null || b.version === '' ? '' : String(b.version)
  if (!ROLLBACK_MODELS.test(model)) throw bad('invalid model')
  if (version && !MODEL_VERSION.test(version)) throw bad('invalid version')
  const reason = String(b.reason ?? '').trim().slice(0, 300)
  if (reason.length < 5) throw bad('a reason of at least 5 characters is required')
  const g = hit(`ml-rollback:${ctx.user}`, 3, 600)
  if (!g.ok) throw new ApiError('rate_limited', `Too many rollback requests. Try again in ${g.retryAfter} s.`, 429)
  const cid = randomUUID()
  await run('INSERT INTO ml_command_queue (id, ts, actor, command, params) VALUES (?, ?, ?, ?, ?::jsonb)', cid, now(), ctx.user, 'rollback', JSON.stringify({ model, version: version || null, reason }))
  await audit({ type: 'ML_ROLLBACK_REQUESTED', meta: { actor_login: ctx.user, command_id: cid, model, version: version || null, reason } })
  return reply({ requested: true, command_id: cid, note: 'The ML worker verifies the target artifact and switches the active model only if a verified retired version exists. The outcome appears under Model health.' })
}
