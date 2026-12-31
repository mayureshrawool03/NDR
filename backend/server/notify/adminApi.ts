// Analyst ownership and notes, operational health, and detection-rule administration. Reached through the v4 route table (session, CSRF, base permission and rate limit
// already applied); actions needing a stronger permission check it here. Every change is audited; no secret is ever returned.
import { audit } from '../auth/audit.ts'
import { all, get, now, run } from '../auth/db.ts'
import { hit } from '../auth/rateLimit.ts'
import { ApiError } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import type { H } from '../v4/explore.ts'
import { classify, collectSnapshot, evaluate, getOpsSettings, listOps, saveOpsSettings, validateOps } from './ops.ts'
import { buildUpdatePayload } from './payload.ts'
import * as rules from './rules.ts'
import * as store from './store.ts'

type Body = Record<string, any>
const bad = (m: string) => new ApiError('bad_request', m, 400)
const forbid = (m = 'You do not have permission for this action.') => new ApiError('forbidden', m, 403)
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const need = (ctx: Ctx, ...p: string[]) => { for (const x of p) if (!ctx.permissions.has(x)) throw forbid() }
const id = (v: unknown) => { if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(v)) throw bad('invalid id'); return v }
const PUBLIC_URL = () => process.env.PUBLIC_URL ?? 'http://localhost:8180'
const safe = async <T,>(fn: () => Promise<T>): Promise<T> => { try { return await fn() } catch (e) { if (e instanceof ApiError) throw e; throw bad((e as Error).message) } }

// ------------------------------------------------------------------ ownership and notes
/** Active console users an alert can be assigned to. Names and roles only: no e-mail address, no status detail. */
export const assignees: H = async () => reply({ rows: await all<any>("SELECT login_id, full_name, role FROM users WHERE status = 'ACTIVE' ORDER BY lower(login_id) LIMIT 500") })

export const alertAssign: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'alert.assign')
  const aid = id(b.id)
  const to = b.assignee == null || b.assignee === '' ? null : String(b.assignee).trim().toLowerCase().slice(0, 64)
  const comment = String(b.comment ?? '').slice(0, 300)
  if (to) { const u = await get<any>("SELECT login_id FROM users WHERE lower(login_id) = ? AND status = 'ACTIVE'", to); if (!u) throw bad('that user does not exist or is not active') }
  const a = await get<any>('SELECT id, severity, category, asset, src_ip, assignee FROM ml_alerts WHERE id = ?', aid)
  if (!a) throw new ApiError('bad_request', 'Alert not found', 404)
  if ((a.assignee ?? null) === to) return reply({ unchanged: true })
  const t = now()
  await run('UPDATE ml_alerts SET assignee = ?, assigned_at = ?, assigned_by = ?, updated_at = ? WHERE id = ?', to, to ? t : null, ctx.user, t, aid)
  await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, from_value, to_value, comment) VALUES (?, ?, ?, ?, ?, ?, ?)', aid, t, ctx.user, 'assigned', a.assignee ?? null, to, comment)
  await audit({ type: 'ML_ALERT_ASSIGNED', meta: { actor_login: ctx.user, alert_id: aid, from: a.assignee ?? null, to } })
  if (to) await queueUpdate(a, 'assigned', ctx.user, to, comment, (s) => s.updates.on_assign, `assign:${aid}:${to}:${t}`)
  return reply({ assignee: to })
}

export const alertNote: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'incident.comment')
  const aid = id(b.id)
  const body = String(b.note ?? '').trim()
  if (body.length < 1 || body.length > 4000) throw bad('a note must be between 1 and 4000 characters')
  if (!(await get('SELECT 1 FROM ml_alerts WHERE id = ?', aid))) throw new ApiError('bad_request', 'Alert not found', 404)
  const g = hit(`note:${ctx.user}`, 30, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many notes. Try again in ${g.retryAfter} s.`, 429)
  const t = now()
  const r = await get<any>('INSERT INTO ml_alert_notes (alert_id, ts, author, body) VALUES (?, ?, ?, ?) RETURNING id', aid, t, ctx.user, body)
  await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, comment) VALUES (?, ?, ?, ?, ?)', aid, t, ctx.user, 'note', body.slice(0, 120))
  await audit({ type: 'ML_ALERT_NOTE', meta: { actor_login: ctx.user, alert_id: aid, note_id: Number(r?.id ?? 0) } })
  return reply({ id: r?.id, ts: t })
}

/** A short follow-up message to the channels the updates policy names. Off by default; never blocks the analyst action that triggered it. */
export async function queueUpdate(a: { id: string; severity: string; category: string; asset?: string | null; src_ip?: string | null }, event: 'resolved' | 'assigned', actor: string, assignee: string | null, comment: string, enabled: (s: Awaited<ReturnType<typeof store.getSettings>>) => boolean, dedupe: string) {
  try {
    const s = await store.getSettings()
    if (!enabled(s)) return
    const chans = (await store.listChannels()).filter((c) => c.enabled && c.configured && (s.updates.channels.includes('*') || s.updates.channels.includes(c.id)))
    await store.enqueue(chans.map((c) => ({ dedupe: `upd:${dedupe}:${c.id}`, kind: 'update' as const, alertId: a.id, channel: c.id, severity: a.severity, payload: buildUpdatePayload(a, event, actor, assignee, comment, PUBLIC_URL()) })), s.delivery.max_attempts)
  } catch (e) { console.warn('update notification not queued:', (e as Error).message) }
}

// ------------------------------------------------------------------ operational health
export const opsStatus: H = async (_b: Body, ctx: Ctx) => {
  need(ctx, 'dashboard.view')
  const cfg = await getOpsSettings()
  const snap = await collectSnapshot()
  const findings = evaluate(snap, cfg)
  const state = classify(snap, findings)
  const stored = await listOps()
  const [alerts] = await all<any>("SELECT count(*) FILTER (WHERE status = 'new') AS new_alerts, count(*) FILTER (WHERE status = 'new' AND severity IN ('critical','high')) AS new_high, count(*) FILTER (WHERE delivery_failed) AS delivery_failed FROM ml_alerts")
  return reply({ state, findings, stored, settings: cfg, alerts, snapshot: { at: snap.at, clickhouse: snap.clickhouse, traffic: snap.traffic, threat: snap.threat, kafka: snap.kafka, scorer: snap.scorer, notifier: snap.notifier, channels: snap.channels },
    note: 'Conditions are measured now and recorded in ops_alerts. A condition that could not be measured is shown as unknown, never as healthy.' })
}

export const opsSettingsUpdate: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'settings.edit')
  const channels = await store.listChannels()
  const next = await safe(async () => validateOps(b.settings, channels.map((c) => c.id)))
  await saveOpsSettings(next, ctx.user)
  await audit({ type: 'OPS_SETTINGS_UPDATED', meta: { actor_login: ctx.user } })
  return reply({ settings: next })
}

// ------------------------------------------------------------------ detection rules
export const rulesList: H = async (_b, ctx) => { need(ctx, 'detection.view'); return reply({ rules: await rules.listRules(), allow_active: (await rules.listAllow()).length, note: 'Changes are applied by the scorer within about two minutes (the notifier mirrors them to ClickHouse, the scorer reloads them every minute). Bounds are enforced here and again in the scorer.' }) }

export const ruleUpdate: H = async (b: Body, ctx: Ctx) => {
  const ch = await safe(async () => rules.validateRuleChange(String(b.rule_id), { enabled: b.enabled, params: b.params }))
  if (ch.params && Object.keys(ch.params).length) need(ctx, 'detection.edit')
  if (ch.enabled != null) need(ctx, 'detection.toggle')
  const r = await safe(() => rules.changeRule(ctx.user, String(b.rule_id), ch, String(b.reason ?? '')))
  await audit({ type: 'DETECTION_RULE_UPDATED', meta: { actor_login: ctx.user, rule_id: String(b.rule_id), action: 'update', enabled: r.after.enabled, params: JSON.stringify(r.after.params).slice(0, 400) } })
  return reply({ rule: (await rules.listRules()).find((x) => x.id === b.rule_id) })
}
export const ruleReset: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'detection.edit', 'detection.toggle')
  const rid = String(b.rule_id)
  const r = await safe(() => rules.changeRule(ctx.user, rid, { enabled: true, params: {}, reset: true }, String(b.reason ?? 'reset to defaults')))
  await audit({ type: 'DETECTION_RULE_UPDATED', meta: { actor_login: ctx.user, rule_id: rid, action: 'reset', enabled: r.after.enabled } })
  return reply({ rule: (await rules.listRules()).find((x) => x.id === rid) })
}
export const ruleHistory: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'detection.view')
  if (!rules.RULE_IDS.has(String(b.rule_id))) throw bad('unknown rule')
  return reply({ rows: await rules.ruleHistory(String(b.rule_id), Number(b.limit) || 50) })
}

export const allowList: H = async (b: Body, ctx: Ctx) => { need(ctx, 'detection.view'); return reply({ rows: await rules.listAllow(!!b.include_inactive), note: 'Exceptions are scoped to a rule (or all rules), need a reason and always expire. A matching detection is kept and marked suppressed: visible and searchable, never notified.' }) }
export const allowAdd: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'detection.edit')
  const v = await safe(async () => rules.validateAllow(b as any))
  const aid = await safe(() => rules.addAllow(ctx.user, v))
  await audit({ type: 'DETECTION_ALLOWLIST_CHANGED', meta: { actor_login: ctx.user, action: 'add', allow_id: aid, rule_id: v.rule_id, entity_type: v.entity_type, entity: v.entity, days: v.days } })
  return reply({ id: aid })
}
export const allowRemove: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'detection.edit')
  const aid = id(b.id)
  const ok = await rules.removeAllow(ctx.user, aid)
  if (ok) await audit({ type: 'DETECTION_ALLOWLIST_CHANGED', meta: { actor_login: ctx.user, action: 'remove', allow_id: aid } })
  return reply({ removed: ok })
}

export const backtestRequest: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'detection.test')
  const g = hit(`backtest:${ctx.user}`, 3, 600)
  if (!g.ok) throw new ApiError('rate_limited', `Backtests are heavy. Try again in ${g.retryAfter} s.`, 429)
  const req = await safe(async () => rules.validateBacktest(b as any))
  const bid = await rules.requestBacktest(ctx.user, req)
  await audit({ type: 'DETECTION_BACKTEST_REQUESTED', meta: { actor_login: ctx.user, rule_id: req.rule_id, backtest_id: bid, hours: req.hours } })
  return reply({ id: bid, note: 'Queued. The scorer replays stored history in memory with the current and the proposed configuration and reports the difference; nothing is written to detections.' })
}
export const backtestList: H = async (b: Body, ctx: Ctx) => { need(ctx, 'detection.view'); return reply({ rows: await rules.listBacktests(Number(b.limit) || 20) }) }
