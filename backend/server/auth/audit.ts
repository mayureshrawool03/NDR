import { all, get, now, run } from './db.ts'

export type AuditType =
  | 'LOGIN_SUCCESS' | 'LOGIN_FAILED' | 'LOGOUT' | 'SESSION_CREATED' | 'SESSION_EXPIRED' | 'SESSION_REVOKED' | 'SESSION_REFRESHED'
  | 'PASSWORD_CHANGED' | 'PASSWORD_RESET' | 'PASSWORD_RESET_REQUESTED' | 'PASSWORD_FORCE_CHANGE'
  | 'ACCOUNT_CREATED' | 'ACCOUNT_UPDATED' | 'ACCOUNT_DISABLED' | 'ACCOUNT_ENABLED' | 'ACCOUNT_LOCKED' | 'ACCOUNT_UNLOCKED' | 'ACCOUNT_DELETED'
  | 'ROLE_UPDATED' | 'SECURITY_SETTINGS_UPDATED' | 'AUTHORIZATION_DENIED'
  | 'HUNT_EXECUTED' | 'DATA_EXPORTED'
  | 'ML_ALERT_STATUS' | 'ML_FEEDBACK' | 'ML_RETRAIN_REQUESTED' | 'ML_ROLLBACK_REQUESTED' | 'AI_ANALYSIS_REQUESTED' | 'NOTIFY_SETTINGS_UPDATED' | 'NOTIFY_TEST_SENT' | 'NOTIFY_RETRY'
  | 'ML_ALERT_ASSIGNED' | 'ML_ALERT_BULK_ASSIGN' | 'ML_ALERT_NOTE' | 'OPS_SETTINGS_UPDATED' | 'DETECTION_RULE_UPDATED' | 'DETECTION_ALLOWLIST_CHANGED' | 'DETECTION_BACKTEST_REQUESTED'
  | 'INVENTORY_IMPORTED' | 'INVENTORY_DELETED' | 'INTEL_LOOKUP_REFRESHED' | 'AWS_RANGES_REFRESHED'
  | 'TI_IOC_IMPORTED' | 'TI_IOC_REVIEWED' | 'TI_RULES_UPDATED' | 'TI_HUNT_RUN' | 'TI_HOST_VERDICT' | 'TI_SAFETY_LIST_CHANGED' | 'TI_HEALTH_TARGET_CHANGED' | 'TI_NOTIFY_SETTINGS_UPDATED' | 'TI_SCAN_REQUESTED' | 'TI_DETECTION_STATUS'

export const LOGIN_EVENTS: AuditType[] = ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGOUT', 'SESSION_CREATED', 'SESSION_EXPIRED', 'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED']

const FORBIDDEN = /pass|token|hash|secret|link|cookie|csrf|url/i
const LOGIN_ID = /^[a-z0-9._@-]{1,64}$/

export interface AuditInput {
  type: AuditType; actor?: string | null; target?: string | null
  ctx?: { ip: string; ua: string } | null
  /** the Login ID that was presented, for events where no user row is involved (failed sign-in for an unknown account) */
  loginId?: string | null
  status?: 'success' | 'failure' | 'denied'; meta?: Record<string, string | number | boolean | null>
}

/**
 * Append-only audit trail. Metadata keys that could carry a credential (password, token, hash, secret, link, cookie, csrf, url) are refused
 * outright, so a future caller cannot leak one by accident. A presented Login ID is stored only if it looks like one.
 */
export async function audit(e: AuditInput): Promise<void> {
  for (const k of Object.keys(e.meta ?? {})) if (FORBIDDEN.test(k)) throw new Error(`audit metadata key "${k}" is not allowed`)
  const lid = e.loginId ? String(e.loginId).trim().toLowerCase() : null
  await run('INSERT INTO audit_events (ts, event_type, actor_user_id, target_user_id, source_ip, user_agent, login_id, status, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    now(), e.type, e.actor ?? null, e.target ?? null, e.ctx?.ip ?? null, e.ctx?.ua ? e.ctx.ua.slice(0, 300) : null, lid && LOGIN_ID.test(lid) ? lid : null, e.status ?? 'success', e.meta ? JSON.stringify(e.meta) : null)
}

export interface AuditRow {
  id: number; event_id: string; ts: number; timestamp: string; event_type: string; user_id: string | null; login_id: string | null
  actor_user_id: string | null; target_user_id: string | null; actor: string | null; target: string | null
  source_ip: string | null; user_agent: string | null; status: string; metadata: Record<string, unknown> | null
}

export async function listAudit(opts: { limit: number; offset: number; type?: string; types?: string[]; userId?: string; status?: string }): Promise<{ rows: AuditRow[]; total: number }> {
  const where: string[] = []; const args: (string | number)[] = []
  if (opts.type) { where.push('a.event_type = ?'); args.push(opts.type) }
  if (opts.types?.length) { where.push(`a.event_type IN (${opts.types.map(() => '?').join(',')})`); args.push(...opts.types) }
  if (opts.status) { where.push('a.status = ?'); args.push(opts.status) }
  // "this user's events": ones they did, ones done to them, and failed sign-ins that named their Login ID
  if (opts.userId) { where.push('(a.actor_user_id = ? OR a.target_user_id = ? OR a.login_id = (SELECT login_id FROM users WHERE id = ?))'); args.push(opts.userId, opts.userId, opts.userId) }
  const w = where.length ? `WHERE ${where.join(' AND ')}` : ''
  const total = (await get<{ n: number }>(`SELECT count(*) AS n FROM audit_events a ${w}`, ...args))!.n
  const rows = await all<Record<string, any>>(`SELECT a.*, ua.login_id AS actor, ut.login_id AS target FROM audit_events a LEFT JOIN users ua ON ua.id = a.actor_user_id LEFT JOIN users ut ON ut.id = a.target_user_id ${w} ORDER BY a.id DESC LIMIT ? OFFSET ?`, ...args, opts.limit, opts.offset)
  return {
    total,
    rows: rows.map((r) => ({
      id: r.id, event_id: r.event_id, ts: r.ts, timestamp: new Date(r.ts * 1000).toISOString(), event_type: r.event_type,
      user_id: r.target_user_id ?? r.actor_user_id, login_id: r.login_id ?? r.target ?? r.actor,
      actor_user_id: r.actor_user_id, target_user_id: r.target_user_id, actor: r.actor, target: r.target,
      source_ip: r.source_ip, user_agent: r.user_agent, status: r.status, metadata: r.metadata ? JSON.parse(r.metadata) : null,
    })),
  }
}
