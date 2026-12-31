import crypto from 'node:crypto'
import { ApiError } from '../ch.ts'
import { audit, type AuditType } from './audit.ts'
import { hashPassword, newId, newToken, tokenHash, verifyPassword } from './crypto.ts'
import { all, get, now, run, tx } from './db.ts'
import { mailConfigured, sendMail } from './mailer.ts'
import { checkPolicy, reusesRecent, type PolicyContext } from './passwords.ts'
import { DEFAULT_ROLES, isPermission, PERMISSIONS, type Permission } from './permissions.ts'
import { getProvider, pendingFactors, type Ctx } from './providers.ts'
import { hit } from './rateLimit.ts'
import { getSettings, saveSettings, validateSettingsPatch, type SecuritySettings } from './settings.ts'

export type { Ctx } from './providers.ts'
export type UserStatus = 'ACTIVE' | 'DISABLED' | 'LOCKED' | 'PENDING'
export interface UserRow {
  id: string; login_id: string; full_name: string; email: string; department: string; role: string; status: UserStatus; password_hash: string
  password_changed_at: number | null; password_change_required: boolean; failed_login_attempts: number; locked_until: number
  last_login_at: number | null; last_login_ip: string | null; created_at: number; updated_at: number | null; created_by: string | null
}
export interface SessionRow {
  id: string; user_id: string; csrf_token: string; created_at: number; last_seen_at: number; expires_at: number; revoked_at: number | null
  ip: string | null; user_agent: string | null; auth_method: string; device: string | null; revoked_reason: string | null
}
export interface Principal { user: UserRow; session: SessionRow; permissions: Set<Permission> }

const err = (kind: ConstructorParameters<typeof ApiError>[0], msg: string, status: number) => new ApiError(kind, msg, status)
export const GENERIC_LOGIN = 'Invalid Login ID or password.'
export const SESSION_EXPIRED = 'Your session has expired. Please sign in again.'
const RESET_FAILED = 'This link is invalid or has expired. Request a new one.'
const SETUP_LINK_HOURS = 72
const WINDOW = 15 * 60

const limit = (key: string, max: number, windowSec: number) => {
  const r = hit(key, max, windowSec)
  if (!r.ok) throw err('rate_limited', `Too many attempts. Try again in ${Math.ceil(r.retryAfter / 60) || 1} minute(s).`, 429)
}

// ---------------------------------------------------------------- identity helpers
export const normalizeLoginId = (s: unknown) => String(s ?? '').trim().toLowerCase()
const LOGIN_ID = /^[a-z0-9][a-z0-9._@-]{2,63}$/
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

export const userById = (id: string) => get<UserRow>('SELECT * FROM users WHERE id = ?', id)
export const userByLogin = (s: string) => get<UserRow>('SELECT * FROM users WHERE lower(login_id) = ?', normalizeLoginId(s))
const userByEmail = (s: string) => get<UserRow>('SELECT * FROM users WHERE lower(email) = lower(?)', s)

/** A LOCKED row whose lock has run out is, for every purpose, ACTIVE. */
const effectiveStatus = (u: UserRow): UserStatus => (u.status === 'LOCKED' && u.locked_until <= now() ? 'ACTIVE' : u.status)

export function publicUser(u: UserRow) {
  return {
    id: u.id, login_id: u.login_id, full_name: u.full_name, email: u.email, department: u.department, role: u.role, status: effectiveStatus(u),
    password_change_required: u.password_change_required, password_changed_at: u.password_changed_at,
    last_login_at: u.last_login_at, last_login_ip: u.last_login_ip, locked_until: u.status === 'LOCKED' && u.locked_until > now() ? u.locked_until : null,
    created_at: u.created_at, updated_at: u.updated_at,
  }
}

export function deviceOf(ua: string): string {
  const browser = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /curl|python|node|go-http/i.test(ua) ? 'API client' : 'Unknown browser'
  const os = /Windows/.test(ua) ? 'Windows' : /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X|Macintosh/.test(ua) ? 'macOS' : /Linux|X11/.test(ua) ? 'Linux' : 'unknown OS'
  return `${browser} on ${os}`
}

// ---------------------------------------------------------------- roles / permissions
export const roleKeys = async () => (await all<{ key: string }>('SELECT key FROM roles')).map((r) => r.key)
export async function rolePermissions(role: string): Promise<Set<Permission>> {
  if (role === 'super_admin') return new Set(PERMISSIONS) // Super Admin always holds every permission, including ones added later
  const r = await get<{ permissions: string }>('SELECT permissions FROM roles WHERE key = ?', role)
  return new Set(r ? (JSON.parse(r.permissions) as string[]).filter(isPermission) : [])
}
const isSubset = (a: Set<Permission>, of: Set<Permission>) => [...a].every((p) => of.has(p))
/** An actor may only act on, or grant, roles whose permissions they already hold: no privilege escalation through user management. */
const canManageRole = async (actor: Principal, role: string) => isSubset(await rolePermissions(role), actor.permissions)

// ---------------------------------------------------------------- sessions
export async function createSession(u: UserRow, ctx: Ctx, method = 'password'): Promise<{ token: string; session: SessionRow }> {
  const token = newToken(); const s = await getSettings(); const t = now()
  const row: SessionRow = { id: tokenHash(token), user_id: u.id, csrf_token: newToken(), created_at: t, last_seen_at: t, expires_at: t + s.session_lifetime_hours * 3600, revoked_at: null, ip: ctx.ip, user_agent: ctx.ua.slice(0, 300), auth_method: method, device: deviceOf(ctx.ua), revoked_reason: null }
  await run('INSERT INTO sessions (id, user_id, csrf_token, created_at, last_seen_at, expires_at, revoked_at, ip, user_agent, auth_method, device) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)', row.id, row.user_id, row.csrf_token, row.created_at, row.last_seen_at, row.expires_at, row.ip, row.user_agent, row.auth_method, row.device)
  return { token, session: row }
}

type Resolved = { principal: Principal } | { principal: null; reason: 'none' | 'invalid' | 'revoked' | 'expired' | 'idle' | 'user' }

/**
 * Resolves a cookie token. Expiry is decided here, on the server, from two clocks: the absolute lifetime (expires_at) and the idle
 * timeout (last_seen_at, advanced only by real activity, see touch()). An expired session is revoked and audited exactly once.
 */
export async function resolveSession(token: string | undefined, ctx?: Ctx): Promise<Resolved> {
  if (!token) return { principal: null, reason: 'none' }
  const s = await get<SessionRow>('SELECT * FROM sessions WHERE id = ?', tokenHash(token))
  if (!s) return { principal: null, reason: 'invalid' }
  if (s.revoked_at) return { principal: null, reason: 'revoked' }
  const settings = await getSettings(); const t = now()
  const reason = s.expires_at <= t ? 'expired' : t - s.last_seen_at > settings.session_idle_minutes * 60 ? 'idle' : null
  if (reason) {
    if (await run("UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL", t, reason, s.id))
      await audit({ type: 'SESSION_EXPIRED', actor: s.user_id, target: s.user_id, ctx, status: 'success', meta: { reason } })
    return { principal: null, reason }
  }
  const user = await userById(s.user_id)
  if (!user || effectiveStatus(user) !== 'ACTIVE') return { principal: null, reason: 'user' }
  return { principal: { user, session: s, permissions: await rolePermissions(user.role) } }
}
export async function authenticate(token: string | undefined): Promise<Principal | null> { return (await resolveSession(token)).principal }

/** Marks real user activity. Background polling must not call this, or an unattended browser tab would never go idle. */
export async function touch(p: Principal) { const t = now(); await run('UPDATE sessions SET last_seen_at = ? WHERE id = ?', t, p.session.id); p.session.last_seen_at = t }

export async function revokeSessions(userId: string, exceptId?: string, reason = 'revoked'): Promise<number> {
  return run('UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE user_id = ? AND revoked_at IS NULL AND id != ?', now(), reason, userId, exceptId ?? '')
}

const activeSql = (idle: number) => `s.revoked_at IS NULL AND s.expires_at > ? AND s.last_seen_at > ? - ${Math.floor(idle) * 60}`
const shape = (s: SessionRow & { login_id?: string; full_name?: string }, currentId?: string) => ({
  id: s.id.slice(0, 16), current: s.id === currentId, user_id: s.user_id, login_id: s.login_id, full_name: s.full_name, created_at: s.created_at, last_seen_at: s.last_seen_at,
  expires_at: s.expires_at, ip: s.ip, user_agent: s.user_agent, device: s.device, auth_method: s.auth_method,
})

export async function listSessions(p: Principal) {
  const idle = (await getSettings()).session_idle_minutes
  const rows = await all<SessionRow>(`SELECT s.* FROM sessions s WHERE s.user_id = ? AND ${activeSql(idle)} ORDER BY s.last_seen_at DESC`, p.user.id, now(), now())
  return rows.map((s) => shape(s, p.session.id))
}

/** Every active session in the system, for Security administrators. */
export async function listAllSessions(p: Principal, ctx: Ctx, userId?: string) {
  await need(p, 'sessions.view', ctx)
  const idle = (await getSettings()).session_idle_minutes
  const rows = await all<SessionRow & { login_id: string; full_name: string }>(`SELECT s.*, u.login_id, u.full_name FROM sessions s JOIN users u ON u.id = s.user_id WHERE ${activeSql(idle)} ${userId ? 'AND s.user_id = ?' : ''} ORDER BY s.last_seen_at DESC LIMIT 1000`, now(), now(), ...(userId ? [userId] : []))
  return rows.map((s) => shape(s, p.session.id))
}

async function findSession(shortId: string): Promise<SessionRow> {
  if (!/^[0-9a-f]{16}$/.test(shortId)) throw err('not_found', 'Session not found.', 404)
  const rows = await all<SessionRow>("SELECT * FROM sessions WHERE revoked_at IS NULL AND id LIKE ? ESCAPE '\\'", `${shortId}%`)
  if (rows.length !== 1) throw err('not_found', 'Session not found.', 404)
  return rows[0]
}
export async function revokeOwnSession(p: Principal, shortId: string, ctx: Ctx) {
  const s = await findSession(shortId)
  if (s.user_id !== p.user.id) throw err('not_found', 'Session not found.', 404)
  if (s.id === p.session.id) throw err('bad_request', 'Use sign out to end the current session.', 400)
  await run("UPDATE sessions SET revoked_at = ?, revoked_reason = 'revoked' WHERE id = ?", now(), s.id)
  await audit({ type: 'SESSION_REVOKED', actor: p.user.id, target: p.user.id, ctx, meta: { scope: 'one' } })
}
/** Security administrators end any user's session (never one belonging to a more privileged user). */
export async function adminRevokeSession(p: Principal, shortId: string, ctx: Ctx) {
  await need(p, 'sessions.revoke', ctx)
  const s = await findSession(shortId)
  const owner = await userById(s.user_id)
  if (owner && owner.id !== p.user.id && !(await canManageRole(p, owner.role))) throw err('forbidden', 'You cannot manage a user with greater privileges than your own.', 403)
  await run("UPDATE sessions SET revoked_at = ?, revoked_reason = 'revoked' WHERE id = ?", now(), s.id)
  await audit({ type: 'SESSION_REVOKED', actor: p.user.id, target: s.user_id, ctx, meta: { scope: 'one' } })
  return { revoked: 1, current: s.id === p.session.id }
}

// ---------------------------------------------------------------- login
const failedLogin = async (ctx: Ctx, loginId: string, userId: string | null, reason: string): Promise<never> => {
  await audit({ type: 'LOGIN_FAILED', target: userId, loginId, ctx, status: 'failure', meta: { reason } })
  throw err('unauthorized', GENERIC_LOGIN, 401)
}

export async function login(input: Record<string, unknown> | string, passwordArg: string | Ctx, ctxArg?: Ctx, providerId = 'password') {
  // login(loginId, password, ctx) is kept as a convenience for callers and tests
  const [body, ctx] = typeof input === 'string' ? [{ login_id: input, password: passwordArg as string }, ctxArg!] : [input, passwordArg as Ctx]
  const s = await getSettings()
  limit(`login:ip:${ctx.ip}`, 20, 60)
  const loginId = normalizeLoginId(body.login_id)
  const password = body.password
  if (typeof body.login_id !== 'string' || typeof password !== 'string' || !loginId || !password || loginId.length > 254 || password.length > 1024) throw err('bad_request', 'Login ID and password are required.', 400)
  const provider = getProvider(providerId)
  if (!provider?.enabled()) throw err('bad_request', 'That sign-in method is not available.', 400)
  const r = await provider.authenticate({ login_id: loginId, password }, ctx)
  if (!r.ok) {
    if (r.reason === 'unknown') return failedLogin(ctx, loginId, null, 'unknown')
    const u = (await userById(r.userId!))!
    const st = effectiveStatus(u)
    if (st === 'LOCKED') return failedLogin(ctx, loginId, u.id, 'locked') // already locked: do not count, do not reveal
    if (st !== 'ACTIVE') return failedLogin(ctx, loginId, u.id, st.toLowerCase())
    const lockedNow = u.status === 'LOCKED' // lock expired: fall through to count this attempt on a fresh slate
    const n = (lockedNow ? 0 : u.failed_login_attempts) + 1
    if (n >= s.max_failed_logins) {
      await run("UPDATE users SET status = 'LOCKED', failed_login_attempts = 0, locked_until = ?, updated_at = ? WHERE id = ?", now() + s.lockout_minutes * 60, now(), u.id)
      await audit({ type: 'ACCOUNT_LOCKED', target: u.id, loginId, ctx, status: 'failure', meta: { attempts: n, minutes: s.lockout_minutes } })
    } else await run("UPDATE users SET failed_login_attempts = ?, status = 'ACTIVE', locked_until = 0 WHERE id = ?", n, u.id)
    return failedLogin(ctx, loginId, u.id, 'bad_credentials')
  }
  let u = r.user
  let st = effectiveStatus(u)
  if (u.status === 'LOCKED' && st === 'LOCKED') return failedLogin(ctx, loginId, u.id, 'locked')
  if (st !== 'ACTIVE') return failedLogin(ctx, loginId, u.id, st.toLowerCase())
  if (u.status === 'LOCKED') await audit({ type: 'ACCOUNT_UNLOCKED', target: u.id, loginId, ctx, meta: { reason: 'lock expired' } })
  // Fail closed: when a second factor (TOTP, WebAuthn...) is registered for this account, a password alone must never produce a session.
  if ((await pendingFactors(u)).length) throw err('unauthorized', 'A second authentication factor is required but is not supported by this server.', 401)
  await run("UPDATE users SET status = 'ACTIVE', failed_login_attempts = 0, locked_until = 0, last_login_at = ?, last_login_ip = ? WHERE id = ?", now(), ctx.ip, u.id)
  u = (await userById(u.id))!
  const { token, session } = await createSession(u, ctx, r.method)
  await audit({ type: 'LOGIN_SUCCESS', actor: u.id, target: u.id, loginId: u.login_id, ctx, meta: { method: r.method } })
  await audit({ type: 'SESSION_CREATED', actor: u.id, target: u.id, loginId: u.login_id, ctx, meta: { device: session.device ?? '' } })
  return { token, session, user: u }
}

export async function logout(p: Principal, ctx: Ctx) {
  await run("UPDATE sessions SET revoked_at = ?, revoked_reason = 'logout' WHERE id = ?", now(), p.session.id)
  await audit({ type: 'LOGOUT', actor: p.user.id, target: p.user.id, loginId: p.user.login_id, ctx })
}
export async function logoutAll(p: Principal, ctx: Ctx) {
  const n = await revokeSessions(p.user.id, undefined, 'logout_all')
  await audit({ type: 'SESSION_REVOKED', actor: p.user.id, target: p.user.id, loginId: p.user.login_id, ctx, meta: { scope: 'all', count: n } })
  return { revoked: n }
}

export async function me(p: Principal) {
  const s = await getSettings()
  return {
    user: publicUser(p.user), permissions: [...p.permissions].sort(), csrf_token: p.session.csrf_token, password_change_required: p.user.password_change_required,
    session_expires_at: p.session.expires_at,
    session: { expires_at: p.session.expires_at, idle_timeout_seconds: s.session_idle_minutes * 60, idle_expires_at: Math.min(p.session.expires_at, p.session.last_seen_at + s.session_idle_minutes * 60), auth_method: p.session.auth_method, created_at: p.session.created_at },
  }
}

/** Own sign-in history (successes, failures against this account, sessions), for the Security activity tab. */
export async function myActivity(p: Principal) {
  const rows = await all<Record<string, any>>("SELECT * FROM audit_events WHERE (target_user_id = ? OR actor_user_id = ?) AND event_type IN ('LOGIN_SUCCESS','LOGIN_FAILED','LOGOUT','SESSION_EXPIRED','ACCOUNT_LOCKED','ACCOUNT_UNLOCKED','PASSWORD_CHANGED','PASSWORD_RESET','SESSION_REVOKED') ORDER BY id DESC LIMIT 50", p.user.id, p.user.id)
  return rows.map((r) => ({ id: r.id, ts: r.ts, event_type: r.event_type, source_ip: r.source_ip, user_agent: r.user_agent, status: r.status }))
}

// ---------------------------------------------------------------- passwords
const policyWho = (u: { login_id: string; email: string; full_name: string }): PolicyContext => ({ loginId: u.login_id, email: u.email, fullName: u.full_name })
function enforcePolicy(password: unknown, s: SecuritySettings, who: PolicyContext) {
  const problems = checkPolicy(password, s, who)
  if (problems.length) throw err('bad_request', problems.join(' '), 400)
}

/** Replaces the hash, records the old one in history (bounded), and applies the flags. Runs inside the caller's transaction. */
async function applyPassword(u: UserRow, password: string, keep: number, flags: { required: boolean; status?: UserStatus }) {
  const t = now()
  await run('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)', u.id, u.password_hash, t)
  await run('DELETE FROM password_history WHERE user_id = ? AND id NOT IN (SELECT id FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT ?)', u.id, u.id, Math.max(keep, 1))
  await run('UPDATE users SET password_hash = ?, password_changed_at = ?, password_change_required = ?, status = ?, failed_login_attempts = 0, locked_until = 0, updated_at = ? WHERE id = ?',
    hashPassword(password), t, flags.required, flags.status ?? effectiveStatus(u), t, u.id)
}

export async function changePassword(p: Principal, b: Record<string, unknown>, ctx: Ctx) {
  limit(`pwchange:user:${p.user.id}`, 10, WINDOW)
  const s = await getSettings(); const u = (await userById(p.user.id))!
  const forced = u.password_change_required
  const current = b.current_password; const next = b.new_password
  if (typeof next !== 'string') throw err('bad_request', 'New password is required.', 400)
  // The forced first-login screen asks only for the new password: this session was just created with the current one.
  if (!forced && (typeof current !== 'string' || !verifyPassword(current, u.password_hash))) {
    await audit({ type: 'PASSWORD_CHANGED', actor: u.id, target: u.id, loginId: u.login_id, ctx, status: 'failure', meta: { reason: 'current password wrong' } })
    throw err('bad_request', 'Current password is incorrect.', 400)
  }
  if (b.confirm_password !== undefined && b.confirm_password !== next) throw err('bad_request', 'New password and confirmation do not match.', 400)
  enforcePolicy(next, s, policyWho(u))
  if (verifyPassword(next, u.password_hash) || (await reusesRecent(u.id, u.password_hash, next, s.password_history))) throw err('bad_request', `Choose a password you have not used recently (last ${Math.max(s.password_history, 1)}).`, 400)
  await tx(async () => { await applyPassword(u, next, s.password_history, { required: false }) })
  // Session security policy: every other session of this account ends; the current one continues.
  const n = await revokeSessions(u.id, p.session.id, 'password_changed')
  await audit({ type: 'PASSWORD_CHANGED', actor: u.id, target: u.id, loginId: u.login_id, ctx, meta: { forced, other_sessions_revoked: n } })
  return { changed: true, other_sessions_revoked: n }
}

type TokenPurpose = 'reset' | 'setup'
/** Issues a single-use token. Any earlier unused token for the user is voided. Only the SHA-256 of the token is stored. */
async function issueToken(userId: string, purpose: TokenPurpose, lifetimeSec: number, createdBy: string | null, ip: string | null) {
  const raw = newToken(); const t = now()
  await run('UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL', t, userId)
  await run('INSERT INTO password_reset_tokens (token_hash, user_id, purpose, created_at, expires_at, created_by, requested_ip) VALUES (?, ?, ?, ?, ?, ?, ?)', tokenHash(raw), userId, purpose, t, t + lifetimeSec, createdBy, ip)
  return { raw, expires_at: t + lifetimeSec }
}
const linkFor = (raw: string) => `${(process.env.PUBLIC_URL ?? '').replace(/\/$/, '')}/reset-password?token=${encodeURIComponent(raw)}`

async function deliver(u: UserRow, purpose: TokenPurpose, raw: string, expiresAt: number): Promise<'email' | 'unconfigured' | 'failed'> {
  if (!mailConfigured() || !process.env.PUBLIC_URL) return 'unconfigured'
  const mins = Math.max(1, Math.round((expiresAt - now()) / 60))
  const when = mins >= 120 ? `${Math.round(mins / 60)} hours` : `${mins} minutes`
  try {
    await sendMail(u.email, purpose === 'setup' ? 'Set up your NDR account' : 'Reset your NDR password',
      `Hello ${u.full_name},\n\n${purpose === 'setup' ? `An NDR account (Login ID: ${u.login_id}) was created for you.` : `A password reset was requested for your NDR account (Login ID: ${u.login_id}).`}\nChoose a password using this one-time link (valid for ${when}):\n\n${linkFor(raw)}\n\nIf you did not expect this message, ignore it; nothing changes until the link is used.\n`)
    return 'email'
  } catch (e) { console.error('Could not send password e-mail:', (e as Error).message); return 'failed' }
}

/** Public. Always answers the same way, whether or not the account exists. */
export async function forgotPassword(b: Record<string, unknown>, ctx: Ctx) {
  const generic = { message: 'If that account exists and has an e-mail address on file, a reset link has been sent.' }
  limit(`forgot:ip:${ctx.ip}`, 5, WINDOW)
  const loginId = normalizeLoginId(b.login_id)
  if (!loginId || loginId.length > 254) throw err('bad_request', 'Enter your Login ID.', 400)
  limit(`forgot:id:${loginId}`, 3, WINDOW)
  const u = await userByLogin(loginId); const s = await getSettings()
  if (!u || !['ACTIVE', 'PENDING', 'LOCKED'].includes(u.status) || !u.email) {
    newToken(); tokenHash('x') // comparable work for unknown / ineligible accounts
    await audit({ type: 'PASSWORD_RESET_REQUESTED', target: u?.id ?? null, loginId, ctx, status: 'failure', meta: { reason: !u ? 'unknown' : 'ineligible' } })
    return generic
  }
  const tok = await issueToken(u.id, u.status === 'PENDING' ? 'setup' : 'reset', s.reset_token_lifetime_min * 60, null, ctx.ip)
  const delivery = await deliver(u, u.status === 'PENDING' ? 'setup' : 'reset', tok.raw, tok.expires_at)
  await audit({ type: 'PASSWORD_RESET_REQUESTED', target: u.id, loginId, ctx, meta: { delivery } })
  return generic
}

/** Public. Consumes a one-time token and sets the password. */
export async function resetPassword(b: Record<string, unknown>, ctx: Ctx) {
  limit(`reset:ip:${ctx.ip}`, 10, WINDOW)
  const token = b.token; const next = b.new_password
  if (typeof token !== 'string' || token.length < 20 || token.length > 200 || typeof next !== 'string') throw err('bad_request', RESET_FAILED, 400)
  if (b.confirm_password !== undefined && b.confirm_password !== next) throw err('bad_request', 'New password and confirmation do not match.', 400)
  const th = tokenHash(token); const t = now()
  const row = await get<{ user_id: string; purpose: string; expires_at: number; used_at: number | null }>('SELECT * FROM password_reset_tokens WHERE token_hash = ?', th)
  const u = row && !row.used_at && row.expires_at > t ? await userById(row.user_id) : undefined
  if (!row || !u || u.status === 'DISABLED') { await audit({ type: 'PASSWORD_RESET', target: u?.id ?? null, ctx, status: 'failure', meta: { reason: 'invalid token' } }); throw err('bad_request', RESET_FAILED, 400) }
  const s = await getSettings()
  enforcePolicy(next, s, policyWho(u))
  if (await reusesRecent(u.id, u.password_hash, next, Math.max(s.password_history, 1))) throw err('bad_request', `Choose a password you have not used recently (last ${Math.max(s.password_history, 1)}).`, 400)
  await tx(async () => {
    // single use: only one request can flip used_at from NULL
    if (!(await run('UPDATE password_reset_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?', t, th, t))) throw err('bad_request', RESET_FAILED, 400)
    await applyPassword(u, next, s.password_history, { required: false, status: 'ACTIVE' })
    await revokeSessions(u.id, undefined, 'password_reset')
  })
  await audit({ type: 'PASSWORD_RESET', actor: u.id, target: u.id, loginId: u.login_id, ctx, meta: { via: row.purpose } })
  return { reset: true }
}

// ---------------------------------------------------------------- administration
const need = async (p: Principal, perm: Permission, ctx: Ctx, tgt?: string) => {
  if (!p.permissions.has(perm)) { await audit({ type: 'AUTHORIZATION_DENIED', actor: p.user.id, target: tgt ?? null, ctx, status: 'denied', meta: { permission: perm } }); throw err('forbidden', 'You do not have permission to do that.', 403) }
}
export const requirePermission = need
async function target(p: Principal, id: string, ctx: Ctx, perm: Permission): Promise<UserRow> {
  await need(p, perm, ctx, id)
  const u = await userById(id)
  if (!u) throw err('not_found', 'User not found.', 404)
  if (u.id !== p.user.id && !(await canManageRole(p, u.role))) { await audit({ type: 'AUTHORIZATION_DENIED', actor: p.user.id, target: u.id, ctx, status: 'denied', meta: { permission: perm, reason: 'target has greater privileges' } }); throw err('forbidden', 'You cannot manage a user with greater privileges than your own.', 403) }
  return u
}
const activeSuperAdmins = async () => (await get<{ n: number }>("SELECT count(*) AS n FROM users WHERE role = 'super_admin' AND status = 'ACTIVE'"))!.n

export async function listUsers(p: Principal, ctx: Ctx, qs = '', status = '') {
  await need(p, 'users.view', ctx)
  const like = `%${qs.replace(/[%_\\]/g, '')}%`
  const rows = await all<UserRow>('SELECT * FROM users WHERE (login_id ILIKE ? OR email ILIKE ? OR full_name ILIKE ? OR department ILIKE ?) ORDER BY lower(login_id)', like, like, like, like)
  return rows.map(publicUser).filter((u) => !status || u.status === status.toUpperCase())
}

export async function getUser(p: Principal, id: string, ctx: Ctx) {
  await need(p, 'users.view', ctx)
  const u = await userById(id)
  if (!u) throw err('not_found', 'User not found.', 404)
  const idle = (await getSettings()).session_idle_minutes
  const sessions = (await get<{ n: number }>(`SELECT count(*) AS n FROM sessions s WHERE s.user_id = ? AND ${activeSql(idle)}`, id, now(), now()))!.n
  const creator = u.created_by ? await userById(u.created_by) : undefined
  return { ...publicUser(u), active_sessions: sessions, created_by: creator?.login_id ?? null }
}

const trimText = (v: unknown, max: number) => String(v ?? '').trim().slice(0, max)

export async function createUser(p: Principal, b: Record<string, unknown>, ctx: Ctx) {
  await need(p, 'users.create', ctx)
  const loginId = normalizeLoginId(b.login_id), email = trimText(b.email, 254), name = trimText(b.full_name, 100) || loginId, role = String(b.role ?? ''), dept = trimText(b.department, 100)
  if (!LOGIN_ID.test(loginId)) throw err('bad_request', 'Login ID must be 3-64 characters: lower-case letters, digits, dot, underscore, hyphen, @; no spaces.', 400)
  if (!EMAIL.test(email)) throw err('bad_request', 'Enter a valid email address.', 400)
  if (!(await roleKeys()).includes(role)) throw err('bad_request', 'Unknown role.', 400)
  if (!(await canManageRole(p, role))) throw err('forbidden', 'You cannot grant a role with greater privileges than your own.', 403)
  if ((await userByLogin(loginId)) || (await userByEmail(email))) throw err('conflict', 'A user with that Login ID or email already exists.', 409)
  const s = await getSettings()
  const initial = b.password
  const hasPassword = typeof initial === 'string' && initial.length > 0
  if (hasPassword) enforcePolicy(initial, s, { loginId, email, fullName: name })
  const id = newId(); const t = now()
  // No password given: the account starts PENDING with an unusable hash, and the person chooses their own through a one-time link.
  const hash = hashPassword(hasPassword ? (initial as string) : crypto.randomBytes(32).toString('base64url'))
  let link: { raw: string; expires_at: number } | null = null
  try {
    await tx(async () => {
      await run('INSERT INTO users (id, login_id, full_name, email, department, role, password_hash, password_changed_at, password_change_required, status, created_at, updated_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        id, loginId, name, email, dept, role, hash, hasPassword ? t : null, hasPassword, hasPassword ? 'ACTIVE' : 'PENDING', t, t, p.user.id)
      if (!hasPassword) link = await issueToken(id, 'setup', SETUP_LINK_HOURS * 3600, p.user.id, ctx.ip)
    })
  } catch (e) { if ((e as { code?: string }).code === '23505') throw err('conflict', 'A user with that Login ID or email already exists.', 409); throw e }
  const created = (await userById(id))!
  const delivery = link ? await deliver(created, 'setup', (link as { raw: string }).raw, (link as { expires_at: number }).expires_at) : null
  await audit({ type: 'ACCOUNT_CREATED', actor: p.user.id, target: id, loginId, ctx, meta: { role, mode: hasPassword ? 'initial_password' : 'setup_link' } })
  return { user: publicUser(created), ...(link ? { setup_url: linkFor((link as { raw: string }).raw), expires_at: (link as { expires_at: number }).expires_at, delivery } : {}) }
}

export async function updateUser(p: Principal, id: string, b: Record<string, unknown>, ctx: Ctx) {
  const u = await target(p, id, ctx, 'users.update')
  if (b.login_id !== undefined && normalizeLoginId(b.login_id) !== u.login_id) throw err('bad_request', 'A Login ID cannot be changed.', 400)
  const sets: string[] = []; const args: (string | number)[] = []
  if (b.full_name !== undefined) { const n = trimText(b.full_name, 100); if (!n) throw err('bad_request', 'Name cannot be empty.', 400); sets.push('full_name = ?'); args.push(n) }
  if (b.department !== undefined) { sets.push('department = ?'); args.push(trimText(b.department, 100)) }
  if (b.email !== undefined) {
    const e = trimText(b.email, 254)
    if (!EMAIL.test(e)) throw err('bad_request', 'Enter a valid email address.', 400)
    const o = await userByEmail(e); if (o && o.id !== u.id) throw err('conflict', 'That email is already in use.', 409)
    sets.push('email = ?'); args.push(e)
  }
  if (b.role !== undefined && b.role !== u.role) {
    const role = String(b.role)
    if (!(await roleKeys()).includes(role)) throw err('bad_request', 'Unknown role.', 400)
    if (!(await canManageRole(p, role))) throw err('forbidden', 'You cannot grant a role with greater privileges than your own.', 403)
    if (u.id === p.user.id) throw err('bad_request', 'You cannot change your own role.', 400)
    if (u.role === 'super_admin' && (await activeSuperAdmins()) <= 1) throw err('conflict', 'At least one active Super Admin is required.', 409)
    sets.push('role = ?'); args.push(role)
  }
  if (!sets.length) throw err('bad_request', 'Nothing to update.', 400)
  await run(`UPDATE users SET ${sets.join(', ')}, updated_at = ? WHERE id = ?`, ...args, now(), id)
  if (sets.some((x) => x.startsWith('role'))) await revokeSessions(id, id === p.user.id ? p.session.id : undefined, 'role_changed')
  await audit({ type: 'ACCOUNT_UPDATED', actor: p.user.id, target: id, loginId: u.login_id, ctx, meta: { fields: sets.map((x) => x.split(' ')[0]).join(',') } })
  return publicUser((await userById(id))!)
}

export async function adminRevokeSessions(p: Principal, id: string, ctx: Ctx) {
  const u = await target(p, id, ctx, 'users.revoke_sessions')
  const n = await revokeSessions(u.id, undefined, 'revoked')
  await audit({ type: 'SESSION_REVOKED', actor: p.user.id, target: u.id, loginId: u.login_id, ctx, meta: { scope: 'all', count: n } })
  return { revoked: n }
}

export async function setStatus(p: Principal, id: string, enable: boolean, ctx: Ctx) {
  const u = await target(p, id, ctx, 'users.disable')
  if (!enable) {
    if (u.id === p.user.id) throw err('bad_request', 'You cannot disable your own account.', 400)
    if (u.role === 'super_admin' && u.status === 'ACTIVE' && (await activeSuperAdmins()) <= 1) throw err('conflict', 'At least one active Super Admin is required.', 409)
  }
  // enabling restores ACTIVE, or PENDING if this person never chose a password
  const next: UserStatus = enable ? (u.password_changed_at ? 'ACTIVE' : 'PENDING') : 'DISABLED'
  await run('UPDATE users SET status = ?, failed_login_attempts = 0, locked_until = 0, updated_at = ? WHERE id = ?', next, now(), u.id)
  if (!enable) await revokeSessions(u.id, undefined, 'disabled')
  await audit({ type: enable ? (u.status === 'LOCKED' ? 'ACCOUNT_UNLOCKED' : 'ACCOUNT_ENABLED') : 'ACCOUNT_DISABLED', actor: p.user.id, target: u.id, loginId: u.login_id, ctx })
  return publicUser((await userById(u.id))!)
}

/** Unlocks a locked account without touching anything else. */
export async function unlockUser(p: Principal, id: string, ctx: Ctx) {
  const u = await target(p, id, ctx, 'users.disable')
  if (effectiveStatus(u) === 'LOCKED') {
    await run("UPDATE users SET status = 'ACTIVE', failed_login_attempts = 0, locked_until = 0, updated_at = ? WHERE id = ?", now(), u.id)
    await audit({ type: 'ACCOUNT_UNLOCKED', actor: p.user.id, target: u.id, loginId: u.login_id, ctx })
  }
  return publicUser((await userById(u.id))!)
}

export async function deleteUser(p: Principal, id: string, ctx: Ctx) {
  const u = await target(p, id, ctx, 'users.delete')
  if (u.id === p.user.id) throw err('bad_request', 'You cannot delete your own account.', 400)
  if (u.role === 'super_admin' && u.status === 'ACTIVE' && (await activeSuperAdmins()) <= 1) throw err('conflict', 'At least one active Super Admin is required.', 409)
  await audit({ type: 'ACCOUNT_DELETED', actor: p.user.id, target: null, loginId: u.login_id, ctx, meta: { role: u.role } })
  await run('DELETE FROM users WHERE id = ?', u.id)
}

/** Administrator-initiated reset: the administrator never sees or chooses the password. They get a one-time link to hand over (and it is e-mailed when SMTP is configured). */
export async function adminResetPassword(p: Principal, id: string, ctx: Ctx) {
  const u = await target(p, id, ctx, 'users.reset_password')
  if (u.id === p.user.id) throw err('bad_request', 'Use Change Password for your own account.', 400)
  if (u.status === 'DISABLED') throw err('conflict', 'Enable the account before resetting its password.', 409)
  const s = await getSettings()
  const purpose: TokenPurpose = u.password_changed_at ? 'reset' : 'setup'
  const tok = await tx(async () => {
    const t = await issueToken(u.id, purpose, (purpose === 'setup' ? SETUP_LINK_HOURS * 3600 : s.reset_token_lifetime_min * 60), p.user.id, ctx.ip)
    if (s.force_change_after_admin_reset) {
      // the old password stops working now and every session ends; the person must choose a new one through the link
      await run("UPDATE users SET password_hash = ?, status = 'PENDING', locked_until = 0, failed_login_attempts = 0, updated_at = ? WHERE id = ?", hashPassword(crypto.randomBytes(32).toString('base64url')), now(), u.id)
      await run('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)', u.id, u.password_hash, now())
      await revokeSessions(u.id, undefined, 'password_reset')
    }
    return t
  })
  const delivery = await deliver(u, purpose, tok.raw, tok.expires_at)
  await audit({ type: 'PASSWORD_RESET', actor: p.user.id, target: u.id, loginId: u.login_id, ctx, meta: { mode: 'admin', delivery } })
  return { setup_url: linkFor(tok.raw), expires_at: tok.expires_at, delivery }
}

export async function forcePasswordChange(p: Principal, id: string, ctx: Ctx) {
  const u = await target(p, id, ctx, 'users.force_password_change')
  await run('UPDATE users SET password_change_required = TRUE, updated_at = ? WHERE id = ?', now(), u.id)
  await audit({ type: 'PASSWORD_FORCE_CHANGE', actor: p.user.id, target: u.id, loginId: u.login_id, ctx })
  return publicUser((await userById(u.id))!)
}

// ---------------------------------------------------------------- roles & settings
export async function listRoles(p: Principal, ctx: Ctx) {
  if (!p.permissions.has('roles.view') && !p.permissions.has('users.view')) await need(p, 'roles.view', ctx)
  const rows = await all<{ key: string; label: string; description: string; builtin: number; permissions: string }>('SELECT * FROM roles ORDER BY builtin DESC, label')
  const counts = new Map((await all<{ role: string; n: number }>('SELECT role, count(*) AS n FROM users GROUP BY role')).map((r) => [r.role, r.n]))
  const order = new Map(DEFAULT_ROLES.map((r, i) => [r.key, i]))
  return rows.map((r) => ({ key: r.key, label: r.label, description: r.description, builtin: !!r.builtin, permissions: r.key === 'super_admin' ? [...PERMISSIONS] : (JSON.parse(r.permissions) as string[]), users: counts.get(r.key) ?? 0 }))
    .sort((a, b) => (order.get(a.key) ?? 99) - (order.get(b.key) ?? 99))
}

export async function updateRolePermissions(p: Principal, key: string, perms: unknown, ctx: Ctx) {
  await need(p, 'roles.manage', ctx)
  if (!Array.isArray(perms) || !perms.every(isPermission)) throw err('bad_request', 'permissions must be a list of known permissions.', 400)
  if (!(await get('SELECT 1 FROM roles WHERE key = ?', key))) throw err('not_found', 'Role not found.', 404)
  if (key === 'super_admin') throw err('conflict', 'Super Admin always holds every permission.', 409)
  if (p.user.role === key) throw err('conflict', 'You cannot edit your own role.', 409)
  const next = new Set(perms as Permission[])
  if (!isSubset(next, p.permissions)) throw err('forbidden', 'You cannot grant permissions you do not hold.', 403)
  await run('UPDATE roles SET permissions = ? WHERE key = ?', JSON.stringify([...next]), key)
  await audit({ type: 'ROLE_UPDATED', actor: p.user.id, ctx, meta: { role: key, permission_count: next.size } })
}

export async function getSecuritySettings(p: Principal, ctx: Ctx) { await need(p, 'security.settings', ctx); return getSettings() }
export async function updateSecuritySettings(p: Principal, b: Record<string, unknown>, ctx: Ctx): Promise<SecuritySettings> {
  await need(p, 'security.settings', ctx)
  let patch: Partial<SecuritySettings>
  try { patch = validateSettingsPatch(b) } catch (e) { throw err('bad_request', (e as Error).message, 400) }
  await saveSettings(patch)
  await audit({ type: 'SECURITY_SETTINGS_UPDATED', actor: p.user.id, ctx, meta: { fields: Object.keys(patch).join(',') } })
  return getSettings()
}

// ---------------------------------------------------------------- bootstrap
/**
 * Creates the first Super Admin from NDR_INITIAL_ADMIN_LOGIN_ID / NDR_INITIAL_ADMIN_PASSWORD when the user table is empty (race-safe across
 * replicas). The password must satisfy the password policy and the account is flagged so it must be changed at first sign-in.
 */
export async function bootstrapAdmin(loginIdIn: string, email: string, password: string): Promise<boolean> {
  const loginId = normalizeLoginId(loginIdIn)
  if (!LOGIN_ID.test(loginId)) throw new Error('Initial admin Login ID must be 3-64 characters: letters, digits, dot, underscore, hyphen.')
  const problems = checkPolicy(password, await getSettings(), { loginId, email })
  if (problems.length) throw new Error(`Initial admin password rejected: ${problems.join(' ')}`)
  const hash = hashPassword(password)
  return tx(async () => {
    await run('SELECT pg_advisory_xact_lock(7471002)')
    if ((await get<{ n: number }>('SELECT count(*) AS n FROM users'))!.n > 0) return false
    const t = now()
    await run("INSERT INTO users (id, login_id, full_name, email, role, password_hash, password_changed_at, password_change_required, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'super_admin', ?, ?, TRUE, 'ACTIVE', ?, ?)", newId(), loginId, loginId, email, hash, t, t, t)
    await audit({ type: 'ACCOUNT_CREATED', loginId, status: 'success', meta: { role: 'super_admin', mode: 'bootstrap' } })
    return true
  })
}

export type { AuditType }
