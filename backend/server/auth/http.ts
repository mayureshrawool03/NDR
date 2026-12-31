import type http from 'node:http'
import { ApiError } from '../ch.ts'
import { listAudit, LOGIN_EVENTS } from './audit.ts'
import { interactiveProviders, type Ctx } from './providers.ts'
import * as svc from './service.ts'
import { getSettings } from './settings.ts'
import type { Principal } from './service.ts'

export const COOKIE = 'ndr_session'
const trustProxy = () => process.env.TRUST_PROXY === '1'

export function ctxOf(req: http.IncomingMessage): Ctx {
  // Behind N trusted proxies each one appends the address it saw, so the client is the Nth entry from the END; earlier entries are
  // client-supplied and spoofable. TRUSTED_PROXY_HOPS defaults to 1 (the gateway / nginx directly in front of this API).
  const hops = Math.max(1, Number(process.env.TRUSTED_PROXY_HOPS ?? 1))
  const parts = trustProxy() ? String(req.headers['x-forwarded-for'] ?? '').split(',').map((x) => x.trim()).filter(Boolean) : []
  const fwd = parts.length ? parts[Math.max(0, parts.length - hops)] : ''
  return { ip: fwd || req.socket.remoteAddress || 'unknown', ua: String(req.headers['user-agent'] ?? '') }
}
const isHttps = (req: http.IncomingMessage) => (trustProxy() ? req.headers['x-forwarded-proto'] === 'https' : !!(req.socket as { encrypted?: boolean }).encrypted)
/** Production cookies are always Secure (NODE_ENV=production or COOKIE_SECURE=1); otherwise Secure follows the connection. */
const secureCookies = (req: http.IncomingMessage) => isHttps(req) || process.env.COOKIE_SECURE === '1' || process.env.NODE_ENV === 'production'

function cookieOf(req: http.IncomingMessage, name: string): string | undefined {
  for (const part of String(req.headers.cookie ?? '').split(';')) { const i = part.indexOf('='); if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim()) }
}
const setCookie = (res: http.ServerResponse, req: http.IncomingMessage, value: string, maxAge: number) =>
  res.setHeader('Set-Cookie', `${COOKIE}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secureCookies(req) ? '; Secure' : ''}`)

/** Browsers always send Origin on cross-site POSTs. Reject a mismatch; SameSite=Strict plus the CSRF header cover the rest. No CORS headers are ever sent. */
function sameOrigin(req: http.IncomingMessage) {
  const o = req.headers.origin
  if (!o) return true
  try {
    const host = String(trustProxy() ? (req.headers['x-forwarded-host'] ?? req.headers.host) : req.headers.host)
    const allowed = (process.env.PUBLIC_URL ? new URL(process.env.PUBLIC_URL).host : null)
    return new URL(o).host === host || new URL(o).host === allowed || new URL(o).host.replace(/^localhost:\d+$/, 'localhost') === host.replace(/^localhost:\d+$/, 'localhost') && process.env.NODE_ENV !== 'production'
  } catch { return false }
}

export function principalOf(req: http.IncomingMessage): Promise<Principal | null> { return svc.authenticate(cookieOf(req, COOKIE)) }

/**
 * Used for every non-public API route: a valid session, CSRF on state-changing methods, and (unless `allowPasswordChange`) no pending
 * forced password change. An expired or idle session is reported as such so the UI can say so.
 */
export async function requireSession(req: http.IncomingMessage, opts: { allowPasswordChange?: boolean } = {}): Promise<Principal> {
  const r = await svc.resolveSession(cookieOf(req, COOKIE), ctxOf(req))
  if (!r.principal) throw new ApiError('unauthorized', r.reason === 'expired' || r.reason === 'idle' ? svc.SESSION_EXPIRED : 'Sign in to continue.', 401)
  const p = r.principal
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    if (!sameOrigin(req)) throw new ApiError('forbidden', 'Cross-origin request blocked.', 403)
    if (req.headers['x-csrf-token'] !== p.session.csrf_token) throw new ApiError('forbidden', 'Missing or invalid CSRF token.', 403)
  }
  if (p.user.password_change_required && !opts.allowPasswordChange) throw new ApiError('forbidden', 'You must change your password before continuing.', 403)
  return p
}

type Body = Record<string, unknown>
type Json = (status: number, body: unknown) => void

const num = (url: URL, k: string, d: number, hi: number) => Math.min(hi, Math.max(0, Math.floor(Number(url.searchParams.get(k) ?? d)) || d))

/** Returns true when the request was an auth / user / role / security route (handled here). */
export async function handleAuthRoutes(req: http.IncomingMessage, res: http.ServerResponse, url: URL, readBody: () => Promise<Body>, send: Json): Promise<boolean> {
  const path = url.pathname.replace(/\/+$/, '')
  if (!path.startsWith('/api/auth/') && path !== '/api/users' && !path.startsWith('/api/users/') && !path.startsWith('/api/roles') && !path.startsWith('/api/security/')) return false
  const m = req.method ?? 'GET'
  const ctx = ctxOf(req)
  const ok = (data: unknown, status = 200) => send(status, { data })
  const notFound = () => new ApiError('not_found', `No route ${m} ${path}`, 404)

  // ---------- public
  if (path.startsWith('/api/auth/')) {
    if (m === 'GET' && path === '/api/auth/providers') { ok({ local: true, sso: interactiveProviders(), password_policy: { min_length: (await getSettings()).password_min_length } }); return true }
    if (m === 'POST' && (path === '/api/auth/login' || path === '/api/auth/forgot-password' || path === '/api/auth/reset-password')) {
      if (!sameOrigin(req)) throw new ApiError('forbidden', 'Cross-origin request blocked.', 403)
      const b = await readBody()
      if (path === '/api/auth/forgot-password') { ok(await svc.forgotPassword(b, ctx)); return true }
      if (path === '/api/auth/reset-password') { ok(await svc.resetPassword(b, ctx)); return true }
      const r = await svc.login({ login_id: b.login_id ?? b.username, password: b.password }, ctx)
      setCookie(res, req, r.token, Math.max(60, r.session.expires_at - Math.floor(Date.now() / 1000)))
      const p = (await svc.authenticate(r.token))!
      ok(await svc.me(p)); return true
    }
    // ---------- authenticated self-service that works even while a password change is pending
    if (m === 'GET' && (path === '/api/auth/me' || path === '/api/auth/session')) {
      const p = await requireSession(req, { allowPasswordChange: true }); const me = await svc.me(p)
      ok(path === '/api/auth/me' ? me : { ...me.session, id: p.session.id.slice(0, 16), ip: p.session.ip, device: p.session.device, user_agent: p.session.user_agent }); return true
    }
    if (m === 'POST' && path === '/api/auth/logout') {
      const r = await svc.resolveSession(cookieOf(req, COOKIE), ctx)
      if (r.principal) { await requireSession(req, { allowPasswordChange: true }); await svc.logout(r.principal, ctx) }
      setCookie(res, req, '', 0); ok({ message: 'Signed out.' }); return true
    }
    if (m === 'POST' && path === '/api/auth/change-password') { const p = await requireSession(req, { allowPasswordChange: true }); ok(await svc.changePassword(p, await readBody(), ctx)); return true }
    if (m === 'POST' && path === '/api/auth/refresh') {
      // user-activity heartbeat: moves the idle window, never the absolute lifetime
      const p = await requireSession(req, { allowPasswordChange: true }); await svc.touch(p); ok((await svc.me(p)).session); return true
    }
    if (!(path === '/api/auth/sessions' || path === '/api/auth/sessions/revoke' || path === '/api/auth/logout-all' || path === '/api/auth/activity')) throw notFound()
    const p = await requireSession(req)
    if (m !== 'GET') await svc.touch(p)
    if (path === '/api/auth/sessions' && m === 'GET') { ok(await svc.listSessions(p)); return true }
    if (path === '/api/auth/activity' && m === 'GET') { ok(await svc.myActivity(p)); return true }
    if (path === '/api/auth/logout-all' && m === 'POST') { const r = await svc.logoutAll(p, ctx); setCookie(res, req, '', 0); ok(r); return true }
    if (path === '/api/auth/sessions/revoke' && m === 'POST') {
      const b = await readBody()
      if (b.all_others === true) { const n = await svc.revokeSessions(p.user.id, p.session.id); ok({ revoked: n }); return true }
      await svc.revokeOwnSession(p, String(b.id ?? ''), ctx); ok({ revoked: 1 }); return true
    }
    throw notFound()
  }

  // ---------- administration (the same permission checks are repeated in the service layer, per target)
  const p = await requireSession(req)
  if (m !== 'GET') await svc.touch(p)
  const seg = path.split('/').slice(2) // after /api
  if (seg[0] === 'users') {
    if (seg.length === 1 && m === 'GET') { ok(await svc.listUsers(p, ctx, url.searchParams.get('q') ?? '', url.searchParams.get('status') ?? '')); return true }
    if (seg.length === 1 && m === 'POST') { ok(await svc.createUser(p, await readBody(), ctx), 201); return true }
    const id = decodeURIComponent(seg[1] ?? '')
    if (seg.length === 2 && m === 'GET') { ok(await svc.getUser(p, id, ctx)); return true }
    if (seg.length === 2 && (m === 'PUT' || m === 'PATCH')) { ok(await svc.updateUser(p, id, await readBody(), ctx)); return true }
    if (seg.length === 2 && m === 'DELETE') { await svc.deleteUser(p, id, ctx); ok({ deleted: true }); return true }
    if (seg.length === 3 && m === 'POST') {
      switch (seg[2]) {
        case 'revoke-sessions': ok(await svc.adminRevokeSessions(p, id, ctx)); return true
        case 'disable': ok(await svc.setStatus(p, id, false, ctx)); return true
        case 'enable': ok(await svc.setStatus(p, id, true, ctx)); return true
        case 'unlock': ok(await svc.unlockUser(p, id, ctx)); return true
        case 'reset-password': ok(await svc.adminResetPassword(p, id, ctx)); return true
        case 'force-password-change': ok(await svc.forcePasswordChange(p, id, ctx)); return true
      }
    }
  }
  if (seg[0] === 'roles') {
    if (seg.length === 1 && m === 'GET') { ok(await svc.listRoles(p, ctx)); return true }
    if (seg.length === 2 && m === 'PUT') { const b = await readBody(); await svc.updateRolePermissions(p, decodeURIComponent(seg[1]), b.permissions, ctx); ok({ updated: true }); return true }
  }
  if (seg[0] === 'security') {
    if (seg[1] === 'settings' && seg.length === 2) {
      if (m === 'GET') { ok(await svc.getSecuritySettings(p, ctx)); return true }
      if (m === 'PUT') { ok(await svc.updateSecuritySettings(p, await readBody(), ctx)); return true }
    }
    if (seg[1] === 'sessions' && seg.length === 2 && m === 'GET') { ok(await svc.listAllSessions(p, ctx, url.searchParams.get('user') ?? undefined)); return true }
    if (seg[1] === 'sessions' && seg.length === 4 && seg[3] === 'revoke' && m === 'POST') { ok(await svc.adminRevokeSession(p, decodeURIComponent(seg[2]), ctx)); return true }
    if ((seg[1] === 'audit' || seg[1] === 'login-events') && seg.length === 2 && m === 'GET') {
      await svc.requirePermission(p, 'audit.view', ctx)
      ok(await listAudit({ limit: num(url, 'limit', 100, 500) || 100, offset: num(url, 'offset', 0, 100000), type: url.searchParams.get('type') ?? undefined, status: url.searchParams.get('status') ?? undefined, userId: url.searchParams.get('user') ?? undefined, types: seg[1] === 'login-events' ? LOGIN_EVENTS : undefined })); return true
    }
  }
  throw notFound()
}
