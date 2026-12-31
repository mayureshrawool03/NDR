// Detection rule management: tunable thresholds, enable/disable, scoped allow-list, backtests. The scorer (Python) is the only thing that applies them.
//   * What may be tuned is rules.catalog.json (bounds per parameter). It is validated here AND again in the scorer, so a bad row can never widen a threshold beyond its bounds.
//   * State lives in PostgreSQL with a full change history; the notifier mirrors it to ClickHouse with its insert-only identity (the API holds no ClickHouse write credential).
//   * Nothing here changes severity floors, scoring guards or the firewall's own severity, and nothing blocks, isolates or changes any network device.
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { all, get, now, run } from '../auth/db.ts'
import { query } from '../ch.ts'
import { config } from '../config.ts'
import { insertRows, writerConfigured } from './chwrite.ts'
import { isAddrOrCidr } from './policy.ts'

export interface ParamSpec { key: string; target: 'rules' | 'campaign'; label: string; type: 'int' | 'float'; default: number; min: number; max: number; unit?: string; note?: string }
export interface RuleSpec { id: string; name: string; group: 'traffic' | 'threat'; category: string; description: string; required_telemetry: string[]; params: ParamSpec[]; severity_note: string; limitations: string }
export const CATALOG: RuleSpec[] = JSON.parse(readFileSync(new URL('./rules.catalog.json', import.meta.url), 'utf8')).rules
export const RULE_IDS = new Set(CATALOG.map((r) => r.id))
const byId = new Map(CATALOG.map((r) => [r.id, r]))

export const RULES_SCHEMA = `
CREATE TABLE IF NOT EXISTS detection_rules (
  rule_id TEXT PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT TRUE, params JSONB NOT NULL DEFAULT '{}'::jsonb, version BIGINT NOT NULL,
  updated_by TEXT NOT NULL, updated_at BIGINT NOT NULL, reason TEXT NOT NULL DEFAULT '', mirrored_version BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS detection_rule_history (
  id BIGSERIAL PRIMARY KEY, rule_id TEXT NOT NULL, ts BIGINT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, before JSONB, after JSONB, reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS detection_rule_history_rule ON detection_rule_history (rule_id, id DESC);
CREATE TABLE IF NOT EXISTS detection_allowlist (
  id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, entity_type TEXT NOT NULL CHECK (entity_type IN ('src','asset','cidr')), entity TEXT NOT NULL, reason TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, deleted BOOLEAN NOT NULL DEFAULT FALSE, deleted_by TEXT, deleted_at BIGINT,
  version BIGINT NOT NULL, mirrored_version BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS detection_allowlist_active ON detection_allowlist (deleted, expires_at);
CREATE TABLE IF NOT EXISTS detection_backtests (
  id TEXT PRIMARY KEY, requested_by TEXT NOT NULL, ts BIGINT NOT NULL, rule_id TEXT NOT NULL, request JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','done','partial','rejected','unsupported','failed','timeout')), result JSONB, finished_at BIGINT
);
`

const bad = (m: string): never => { throw new Error(m) }

/** Validates a change to one rule. Returns only the whitelisted, bounded, correctly typed parameters. Throws a message safe to show the user. */
export function validateRuleChange(ruleId: string, input: { enabled?: unknown; params?: unknown }): { enabled: boolean | null; params: Record<string, number> | null } {
  const rule = byId.get(ruleId)
  if (!rule) bad('unknown rule')
  const spec = new Map(rule!.params.map((p) => [p.key, p]))
  let params: Record<string, number> | null = null
  if (input.params != null) {
    if (typeof input.params !== 'object' || Array.isArray(input.params)) bad('params must be an object')
    params = {}
    for (const [k, v] of Object.entries(input.params as Record<string, unknown>)) {
      const p = spec.get(k)
      if (!p) bad(`${ruleId} has no tunable parameter "${k.slice(0, 40)}"`)
      if (typeof v !== 'number' || !Number.isFinite(v)) bad(`${k} must be a number`)
      const n = v as number
      if (p!.type === 'int' && !Number.isInteger(n)) bad(`${k} must be a whole number`)
      if (n < p!.min || n > p!.max) bad(`${k} must be between ${p!.min} and ${p!.max}`)
      params[k] = n
    }
  }
  if (input.enabled != null && typeof input.enabled !== 'boolean') bad('enabled must be true or false')
  if (params == null && input.enabled == null) bad('nothing to change')
  return { enabled: (input.enabled as boolean | undefined) ?? null, params }
}

export interface RuleView extends RuleSpec { enabled: boolean; params_effective: Record<string, number>; overridden: boolean; version: number | null; updated_by: string | null; updated_at: number | null; reason: string; mirrored: boolean }
export async function listRules(): Promise<RuleView[]> {
  const rows = await all<any>('SELECT rule_id, enabled, params, version, updated_by, updated_at, reason, mirrored_version FROM detection_rules')
  const m = new Map<string, any>(rows.map((r: any) => [r.rule_id as string, r]))
  return CATALOG.map((r) => {
    const o = m.get(r.id)
    const eff = Object.fromEntries(r.params.map((p) => [p.key, o?.params?.[p.key] ?? p.default]))
    return { ...r, enabled: o ? o.enabled : true, params_effective: eff, overridden: !!o && (!o.enabled || Object.keys(o.params ?? {}).length > 0), version: o ? Number(o.version) : null, updated_by: o?.updated_by ?? null, updated_at: o ? Number(o.updated_at) : null, reason: o?.reason ?? '', mirrored: o ? Number(o.mirrored_version) >= Number(o.version) : true }
  })
}

/** Writes the change, its history row and the audit input in one place. `reset` removes every override (defaults, enabled). */
export async function changeRule(actor: string, ruleId: string, change: { enabled: boolean | null; params: Record<string, number> | null; reset?: boolean }, reason: string): Promise<{ before: any; after: any }> {
  if (!byId.has(ruleId)) bad('unknown rule')
  if (reason.trim().length < 3) bad('a short reason is required')
  const cur = await get<any>('SELECT enabled, params FROM detection_rules WHERE rule_id = ?', ruleId)
  const before = cur ? { enabled: cur.enabled, params: cur.params } : { enabled: true, params: {} }
  const after = change.reset ? { enabled: true, params: {} } : { enabled: change.enabled ?? before.enabled, params: change.params ? { ...before.params, ...change.params } : before.params }
  const t = now(), version = Date.now()
  await run(`INSERT INTO detection_rules (rule_id, enabled, params, version, updated_by, updated_at, reason) VALUES (?, ?, ?::jsonb, ?, ?, ?, ?)
             ON CONFLICT (rule_id) DO UPDATE SET enabled = EXCLUDED.enabled, params = EXCLUDED.params, version = EXCLUDED.version, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at, reason = EXCLUDED.reason`,
    ruleId, after.enabled, JSON.stringify(after.params), version, actor, t, reason.slice(0, 300))
  await run('INSERT INTO detection_rule_history (rule_id, ts, actor, action, before, after, reason) VALUES (?, ?, ?, ?, ?::jsonb, ?::jsonb, ?)', ruleId, t, actor, change.reset ? 'reset' : 'update', JSON.stringify(before), JSON.stringify(after), reason.slice(0, 300))
  return { before, after }
}
export const ruleHistory = (ruleId: string, limit = 50) => all<any>('SELECT ts, actor, action, before, after, reason FROM detection_rule_history WHERE rule_id = ? ORDER BY id DESC LIMIT ?', ruleId, Math.min(200, Math.max(1, limit)))

// ------------------------------------------------------------------ allow-list
export interface AllowInput { rule_id: unknown; entity_type: unknown; entity: unknown; reason: unknown; expires_days: unknown }
const CATEGORIES = new Set(CATALOG.map((r) => r.category))
export const MAX_ACTIVE_ALLOW = 500
export function validateAllow(i: AllowInput): { rule_id: string; entity_type: 'src' | 'asset' | 'cidr'; entity: string; reason: string; days: number } {
  const rule_id = String(i.rule_id ?? '*').trim()
  if (rule_id !== '*' && !RULE_IDS.has(rule_id) && !CATEGORIES.has(rule_id)) bad('rule must be a known rule id, a detection category, or *')
  const et = String(i.entity_type)
  if (!['src', 'asset', 'cidr'].includes(et)) bad('entity_type must be src, asset or cidr')
  const entity = String(i.entity ?? '').trim()
  if (!isAddrOrCidr(entity)) bad('entity must be an IPv4 address or CIDR')
  if (et === 'cidr') {
    if (!entity.includes('/')) bad('a cidr entry needs a prefix length, for example 10.20.0.0/24')
    const bits = Number(entity.split('/')[1])
    if (bits < 16 || (rule_id === '*' && bits < 24)) bad(rule_id === '*' ? 'an all-rules exception may not cover a network larger than /24' : 'an exception may not cover a network larger than /16')
  } else if (entity.includes('/')) bad(`${et} entries are single addresses; use cidr for a network`)
  const reason = String(i.reason ?? '').trim()
  if (reason.length < 5) bad('a reason of at least 5 characters is required')
  const days = Math.floor(Number(i.expires_days))
  if (!Number.isFinite(days) || days < 1 || days > 365) bad('expires_days is required and must be between 1 and 365: there are no permanent exceptions')
  return { rule_id, entity_type: et as 'src', entity, reason: reason.slice(0, 300), days }
}
export async function addAllow(actor: string, v: ReturnType<typeof validateAllow>): Promise<string> {
  const n = (await get<{ n: number }>('SELECT count(*) AS n FROM detection_allowlist WHERE NOT deleted AND expires_at > ?', now()))!.n
  if (Number(n) >= MAX_ACTIVE_ALLOW) bad(`at most ${MAX_ACTIVE_ALLOW} active exceptions: remove expired or unneeded ones first`)
  const id = randomUUID(), t = now()
  await run('INSERT INTO detection_allowlist (id, rule_id, entity_type, entity, reason, created_by, created_at, expires_at, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', id, v.rule_id, v.entity_type, v.entity, v.reason, actor, t, t + v.days * 86400, Date.now())
  return id
}
export async function removeAllow(actor: string, id: string): Promise<boolean> {
  return (await run('UPDATE detection_allowlist SET deleted = TRUE, deleted_by = ?, deleted_at = ?, version = ? WHERE id = ? AND NOT deleted', actor, now(), Date.now(), id)) > 0
}
export const listAllow = (includeInactive = false) => all<any>(`SELECT id, rule_id, entity_type, entity, reason, created_by, created_at, expires_at, deleted, deleted_by, deleted_at FROM detection_allowlist ${includeInactive ? '' : 'WHERE NOT deleted AND expires_at > ?'} ORDER BY created_at DESC LIMIT 500`, ...(includeInactive ? [] : [now()]))

// ------------------------------------------------------------------ backtests
export function validateBacktest(i: { rule_id?: unknown; enabled?: unknown; params?: unknown; hours?: unknown }) {
  const ch = validateRuleChange(String(i.rule_id), { enabled: i.enabled, params: i.params ?? {} })
  const hours = i.hours == null ? 24 : Math.floor(Number(i.hours))
  if (!Number.isFinite(hours) || hours < 1 || hours > 24) bad('hours must be between 1 and 24')
  return { rule_id: String(i.rule_id), enabled: ch.enabled ?? true, params: ch.params ?? {}, hours }
}
export async function requestBacktest(actor: string, req: ReturnType<typeof validateBacktest>): Promise<string> {
  const id = randomUUID(), t = now()
  await run('INSERT INTO detection_backtests (id, requested_by, ts, rule_id, request) VALUES (?, ?, ?, ?, ?::jsonb)', id, actor, t, req.rule_id, JSON.stringify(req))
  await run('INSERT INTO ml_command_queue (id, ts, actor, command, params) VALUES (?, ?, ?, ?, ?::jsonb)', id, t, actor, 'backtest', JSON.stringify({ id, ...req }))
  return id
}
export const listBacktests = (limit = 20) => all<any>('SELECT id, requested_by, ts, rule_id, request, status, result, finished_at FROM detection_backtests ORDER BY ts DESC LIMIT ?', Math.min(100, Math.max(1, limit)))

// ------------------------------------------------------------------ notifier pass: mirror to ClickHouse, collect backtest results
const dt = (s: number) => new Date(s * 1000).toISOString().replace('T', ' ').slice(0, 19)
const dtm = (s: number) => new Date(s * 1000).toISOString().replace('T', ' ').slice(0, 23)
export const BACKTEST_TIMEOUT_SEC = 40 * 60

export async function rulesSyncTick(): Promise<{ rules: number; allow: number; backtests: number }> {
  const out = { rules: 0, allow: 0, backtests: 0 }
  if (writerConfigured()) {
    const rules = await all<any>('SELECT * FROM detection_rules WHERE version > mirrored_version ORDER BY version LIMIT 100')
    if (rules.length) {
      await insertRows('ndr_ml_rule_overrides', rules.map((r: any) => ({ rule_id: r.rule_id, enabled: r.enabled ? 1 : 0, params: JSON.stringify(r.params ?? {}), version: Number(r.version), updated_by: r.updated_by, updated_at: dtm(Number(r.updated_at)), reason: r.reason })))
      for (const r of rules) await run('UPDATE detection_rules SET mirrored_version = ? WHERE rule_id = ? AND version = ?', r.version, r.rule_id, r.version)
      out.rules = rules.length
    }
    const al = await all<any>('SELECT * FROM detection_allowlist WHERE version > mirrored_version ORDER BY version LIMIT 200')
    if (al.length) {
      await insertRows('ndr_ml_allowlist', al.map((a: any) => ({ allow_id: a.id, rule_id: a.rule_id, entity_type: a.entity_type, entity: a.entity, reason: a.reason, expires_at: dt(Number(a.expires_at)), created_by: a.created_by, created_at: dtm(Number(a.created_at)), deleted: a.deleted ? 1 : 0, version: Number(a.version) })))
      for (const a of al) await run('UPDATE detection_allowlist SET mirrored_version = ? WHERE id = ? AND version = ?', a.version, a.id, a.version)
      out.allow = al.length
    }
  }
  const pending = await all<any>("SELECT id, ts FROM detection_backtests WHERE status = 'queued' ORDER BY ts LIMIT 10")
  for (const b of pending) {
    let v: string | undefined, unreadable = false
    try { v = (await query(`SELECT v FROM \`${config.database}\`.ndr_ml_state FINAL WHERE component = 'backtest' AND k = {k:String} LIMIT 1`, { k: b.id })).rows[0]?.v as string | undefined } catch { unreadable = true }   // retried next tick, but the timeout below still applies
    if (v) {
      let res: any
      try { res = JSON.parse(v) } catch { res = { status: 'failed', reason: 'the result could not be read' } }
      const st = ['done', 'partial', 'rejected', 'unsupported', 'failed'].includes(res.status) ? res.status : 'failed'
      await run('UPDATE detection_backtests SET status = ?, result = ?::jsonb, finished_at = ? WHERE id = ?', st, JSON.stringify(res), now(), b.id); out.backtests++
    } else if (now() - Number(b.ts) > BACKTEST_TIMEOUT_SEC) {
      await run("UPDATE detection_backtests SET status = 'timeout', result = ?::jsonb, finished_at = ? WHERE id = ?", JSON.stringify({ status: 'timeout', reason: (unreadable ? 'The result store (ClickHouse) could not be read, and no result arrived in time. ' : '') + 'The scorer did not return a result in time. Check that it is running, that the rule-tuning tables are migrated (V013), and that the notifier can mirror commands (CH_ML_API_WRITER_*).' }), now(), b.id); out.backtests++
    }
  }
  return out
}
