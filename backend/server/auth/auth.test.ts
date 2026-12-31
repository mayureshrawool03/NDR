import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (the tests TRUNCATE their tables). Set NDR_TEST_PG=1 plus PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE.
if (process.env.NDR_TEST_PG !== '1') { console.log('auth tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

process.env.TRUST_PROXY = '0'

const svc = await import('./service.ts')
const { get, all, run, pool, init, resetForTests } = await import('./db.ts')
const { handleAuthRoutes, requireSession } = await import('./http.ts')
const { audit } = await import('./audit.ts')
const { PERMISSIONS, DEFAULT_ROLES } = await import('./permissions.ts')
const { resetLimits } = await import('./rateLimit.ts')
const { checkPolicy } = await import('./passwords.ts')
const { tokenHash } = await import('./crypto.ts')
const { ApiError } = await import('../ch.ts')

const ctx = { ip: '10.0.0.9', ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0 Safari/537.36' }
const PW = 'Correct-Horse-Battery-9'
const PW2 = 'Another-Strong-Phrase-42'
type P = Awaited<ReturnType<typeof principalFor>>

const idOf = async (loginId: string) => (await get<{ id: string }>('SELECT id FROM users WHERE login_id = ?', loginId))!.id
async function principalFor(loginId: string) {
  const u = (await get<import('./service.ts').UserRow>('SELECT * FROM users WHERE login_id = ?', loginId))!
  return (await svc.authenticate((await svc.createSession(u, ctx)).token))!
}
const code = async (fn: () => unknown) => { try { await fn() } catch (e) { return e instanceof ApiError ? e.status : -1 } return 0 }
const msg = async (fn: () => unknown) => { try { await fn() } catch (e) { return (e as Error).message } return '' }
const mkUser = (admin: P, login_id: string, role: string, extra: Record<string, unknown> = {}) => svc.createUser(admin, { login_id, email: `${login_id}@corp.test`, full_name: login_id, role, password: PW, ...extra }, ctx)
const tokenOf = (url: string) => new URL(url, 'http://x').searchParams.get('token')!
const events = async (type: string) => all<{ target_user_id: string; status: string; metadata: string }>('SELECT * FROM audit_events WHERE event_type = ? ORDER BY id', type)
/** an initial-password account that has already completed its first-login change */
const settle = async (loginId: string, pw = PW) => { await run('UPDATE users SET password_change_required = FALSE WHERE login_id = ?', loginId); void pw }

let admin: P
before(async () => {
  await init(); await resetForTests(); resetLimits()
  await svc.bootstrapAdmin('Root', 'root@corp.test', PW)
  await settle('root')
  admin = await principalFor('root')
})
after(() => pool.end())

describe('bootstrap', () => {
  it('creates the first admin once, normalised, flagged for a forced password change', async () => {
    await run('UPDATE users SET password_change_required = TRUE WHERE login_id = ?', 'root')
    assert.equal(await svc.bootstrapAdmin('another', 'another@corp.test', PW), false, 'second bootstrap is a no-op')
    const u = (await get<{ n: number; pcr: boolean; role: string }>('SELECT count(*) AS n, bool_or(password_change_required) AS pcr, max(role) AS role FROM users'))!
    assert.deepEqual([u.n, u.pcr, u.role], [1, true, 'super_admin'])
    assert.ok((await svc.login('ROOT', PW, ctx)).token, 'Login ID is case-insensitive')
    await settle('root')
  })
  it('refuses a weak initial password or a Login ID that is not valid', async () => {
    await assert.rejects(() => svc.bootstrapAdmin('x1x', 'x@corp.test', 'short'), /rejected/)
    await assert.rejects(() => svc.bootstrapAdmin('adminuser', 'a@corp.test', 'adminuser-adminuser'), /rejected/)
    await assert.rejects(() => svc.bootstrapAdmin('bad id', 'a@corp.test', PW), /Login ID/)
  })
})

describe('schema and roles', () => {
  it('has the eight built-in roles and the user fields from the specification', async () => {
    assert.deepEqual((await svc.roleKeys()).sort(), ['auditor', 'incident_responder', 'security_admin', 'soc_analyst', 'soc_manager', 'super_admin', 'threat_hunter', 'viewer'])
    const cols = (await pool.query("SELECT column_name FROM information_schema.columns WHERE table_name = 'users'")).rows.map((r) => r.column_name)
    for (const c of ['id', 'login_id', 'full_name', 'email', 'department', 'role', 'status', 'password_hash', 'password_changed_at', 'password_change_required', 'failed_login_attempts', 'locked_until', 'last_login_at', 'last_login_ip', 'created_at', 'updated_at', 'created_by']) assert.ok(cols.includes(c), c)
  })
  it('every default role grants only known permissions; super admin always has them all', async () => {
    for (const r of DEFAULT_ROLES) for (const perm of r.permissions) assert.ok((PERMISSIONS as readonly string[]).includes(perm), `${r.key}:${perm}`)
    assert.equal((await svc.rolePermissions('super_admin')).size, PERMISSIONS.length)
  })
  it('migrates an older install in place (renamed columns, lower-case status, old permission names) without losing accounts', async () => {
    await pool.query('ALTER TABLE users RENAME COLUMN login_id TO username')
    await pool.query('ALTER TABLE users RENAME COLUMN full_name TO display_name')
    await pool.query('ALTER TABLE users RENAME COLUMN failed_login_attempts TO failed_attempts')
    await pool.query('ALTER TABLE users DROP COLUMN department, DROP COLUMN last_login_ip, DROP COLUMN updated_at, DROP COLUMN password_changed_at, DROP COLUMN password_change_required')
    await pool.query("UPDATE users SET status = 'active'")
    await pool.query("UPDATE roles SET permissions = '[\"telemetry.view\",\"users.edit\"]' WHERE key = 'viewer'")
    await pool.query("DELETE FROM settings WHERE key = 'rbac_version'")
    await pool.query("INSERT INTO audit_events (ts, event_type, status) VALUES (1, 'USER_CREATED', 'success')")
    await init()
    assert.equal((await get<{ login_id: string; status: string }>('SELECT login_id, status FROM users'))!.status, 'ACTIVE')
    assert.ok((await svc.login('root', PW, ctx)).token)
    const viewer = JSON.parse((await get<{ permissions: string }>("SELECT permissions FROM roles WHERE key = 'viewer'"))!.permissions) as string[]
    assert.ok(viewer.includes('dashboard.view') && viewer.includes('users.update') && !viewer.includes('telemetry.view') && !viewer.includes('users.edit'))
    assert.equal((await get<{ n: number }>("SELECT count(*) AS n FROM audit_events WHERE event_type = 'ACCOUNT_CREATED' AND ts = 1"))!.n, 1)
    await init() // idempotent
  })
})

describe('password policy', () => {
  const s = { password_min_length: 8, block_common_passwords: true }
  it('enforces length and common passwords', () => {
    assert.ok(checkPolicy('short', s).length)
    assert.ok(checkPolicy('Password123456!', s).length, 'common word')
    assert.ok(checkPolicy('P@ssw0rd-2026-x', s).length, 'leetspeak common word')
    assert.deepEqual(checkPolicy('mayuresh-is-great-1', s, { loginId: 'mayuresh' }), [], 'containing the Login ID is allowed')
    assert.deepEqual(checkPolicy('admin-Kx29!vTq', s, { loginId: 'admin' }), [], 'a weak-word Login ID inside the password is fine')
    assert.ok(checkPolicy('Password123456!', s, { loginId: 'admin' }).length, 'weak words other than the Login ID still count')
    assert.ok(checkPolicy('aaaaaaaaaaaaaaaa', s).length, 'no variety')
    assert.deepEqual(checkPolicy(PW, s, { loginId: 'soc01' }), [])
    assert.deepEqual(checkPolicy('Password123456!', { ...s, block_common_passwords: false }), [])
  })
})

describe('login', () => {
  it('uses one generic failure for unknown user and wrong password', async () => {
    const a = await msg(async () => svc.login('nobody', 'x'.repeat(16), ctx))
    const b = await msg(async () => svc.login('root', 'wrong-password-123', ctx))
    assert.equal(a, b); assert.equal(a, 'Invalid Login ID or password.')
  })
  it('locks the account after repeated failures, hides the lock, records ACCOUNT_LOCKED, and unlocks by time', async () => {
    resetLimits()
    for (let i = 0; i < 6; i++) await svc.login('root', 'wrong-password-123', { ...ctx, ip: `10.1.1.${i}` }).catch(() => undefined)
    assert.equal(await msg(async () => svc.login('root', PW, { ...ctx, ip: '10.2.2.2' })), 'Invalid Login ID or password.', 'correct password is refused while locked, with the same message')
    assert.equal((await get<{ status: string }>("SELECT status FROM users WHERE login_id = 'root'"))!.status, 'LOCKED')
    assert.equal((await events('ACCOUNT_LOCKED')).length, 1)
    await run("UPDATE users SET locked_until = 1 WHERE login_id = 'root'")
    assert.ok((await svc.login('root', PW, { ...ctx, ip: '10.2.2.3' })).token)
    assert.equal((await events('ACCOUNT_UNLOCKED')).length, 1)
    assert.equal((await get<{ status: string }>("SELECT status FROM users WHERE login_id = 'root'"))!.status, 'ACTIVE')
  })
  it('records LOGIN_SUCCESS / SESSION_CREATED / LOGIN_FAILED with ip and user agent, and never a password', async () => {
    resetLimits()
    await svc.login('root', 'wrong-password-123', ctx).catch(() => undefined)
    await svc.login('root', PW, ctx)
    const ok = (await all<Record<string, any>>("SELECT * FROM audit_events WHERE event_type = 'LOGIN_SUCCESS' ORDER BY id DESC LIMIT 1"))[0]
    assert.equal(ok.source_ip, '10.0.0.9'); assert.match(ok.user_agent, /Chrome/); assert.equal(ok.login_id, 'root'); assert.ok(ok.event_id)
    assert.ok((await events('SESSION_CREATED')).length >= 1)
    const dump = JSON.stringify(await all('SELECT * FROM audit_events'))
    assert.ok(!dump.includes(PW) && !dump.includes('wrong-password-123'))
    const u = (await get<{ last_login_ip: string }>("SELECT last_login_ip FROM users WHERE login_id = 'root'"))!
    assert.equal(u.last_login_ip, '10.0.0.9')
  })
  it('does not expose password fields', async () => {
    resetLimits()
    const me = JSON.stringify(await svc.me(await principalFor('root')))
    assert.ok(!/password_hash|\$argon2|\$scrypt/i.test(me))
  })
  it('rate limits the login endpoint per source address', async () => {
    resetLimits()
    let last = 0
    for (let i = 0; i < 25; i++) last = await code(async () => svc.login('nobody', 'x'.repeat(16), { ...ctx, ip: '10.9.9.9' }))
    assert.equal(last, 429)
    resetLimits()
  })
})

describe('user administration', () => {
  it('creates a user with an initial password that must be changed at first sign-in, and normalises the Login ID', async () => {
    await mkUser(admin, 'SOC01', 'soc_analyst')
    const u = (await get<{ login_id: string; status: string; password_change_required: boolean; created_by: string }>("SELECT * FROM users WHERE login_id = 'soc01'"))!
    assert.deepEqual([u.login_id, u.status, u.password_change_required, u.created_by], ['soc01', 'ACTIVE', true, admin.user.id])
    resetLimits()
    assert.equal((await svc.login('soc01', PW, ctx)).user.password_change_required, true)
  })
  it('rejects weak passwords, bad Login IDs and duplicates; Login ID is immutable', async () => {
    assert.equal(await code(async () => mkUser(admin, 'weak01', 'viewer', { password: 'short' })), 400)
    assert.equal(await code(async () => mkUser(admin, 'has space', 'viewer')), 400)
    assert.equal(await code(async () => mkUser(admin, 'soc01', 'viewer', { email: 'other@corp.test' })), 409)
    assert.equal(await code(async () => svc.updateUser(admin, 'no-such-id', { full_name: 'x' }, ctx)), 404)
    assert.equal(await code(async () => svc.updateUser(admin, admin.user.id, { login_id: 'newname' }, ctx)), 400)
  })
  it('creates a PENDING account with a one-time setup link when no password is given; the user chooses their own password', async () => {
    const r = await svc.createUser(admin, { login_id: 'soc02', email: 'soc02@corp.test', full_name: 'SOC Analyst 02', department: 'SecOps', role: 'soc_analyst' }, ctx) as { user: { status: string; department: string }; setup_url: string }
    assert.equal(r.user.status, 'PENDING'); assert.equal(r.user.department, 'SecOps')
    assert.equal(await code(async () => svc.login('soc02', PW, ctx)), 401, 'cannot sign in before setting a password')
    const token = tokenOf(r.setup_url)
    assert.equal((await get<{ n: number }>('SELECT count(*) AS n FROM password_reset_tokens WHERE token_hash = ?', token))!.n, 0, 'raw token is not stored')
    assert.equal((await get<{ n: number }>('SELECT count(*) AS n FROM password_reset_tokens WHERE token_hash = ?', tokenHash(token)))!.n, 1, 'its hash is')
    assert.equal(await code(async () => svc.resetPassword({ token, new_password: 'short' }, ctx)), 400)
    assert.equal((await svc.resetPassword({ token, new_password: PW2 }, ctx)).reset, true)
    assert.equal(await code(async () => svc.resetPassword({ token, new_password: PW2 + 'x' }, ctx)), 400, 'single use')
    resetLimits()
    const li = await svc.login('soc02', PW2, ctx)
    assert.equal(li.user.status, 'ACTIVE'); assert.equal(li.user.password_change_required, false)
  })
  it('requires permission and cannot target a more privileged user', async () => {
    await settle('soc01')
    const analyst = await principalFor('soc01')
    const rootId = await idOf('root')
    assert.equal(await code(async () => svc.adminRevokeSessions(analyst, rootId, ctx)), 403)
    assert.equal(await code(async () => svc.adminResetPassword(analyst, rootId, ctx)), 403)
    assert.equal(await code(async () => mkUser(analyst, 'eve01', 'viewer')), 403)
    await mkUser(admin, 'sadmin1', 'security_admin'); await settle('sadmin1')
    const sa = await principalFor('sadmin1')
    assert.equal(await code(async () => svc.forcePasswordChange(sa, rootId, ctx)), 403, 'security admin cannot act on super admin')
    assert.equal(await code(async () => mkUser(sa, 'esc01', 'super_admin')), 403, 'cannot grant a bigger role')
    assert.ok((await events('AUTHORIZATION_DENIED')).length >= 3)
  })
  it('force-password-change takes effect on the live session immediately', async () => {
    resetLimits()
    const s = await svc.login('soc01', PW, ctx); await settle('soc01')
    await svc.forcePasswordChange(admin, await idOf('soc01'), ctx)
    assert.equal((await svc.authenticate(s.token))!.user.password_change_required, true)
    await settle('soc01')
  })
  it('disabling blocks sign-in at once and revokes sessions; enabling restores', async () => {
    resetLimits()
    const s = await svc.login('soc01', PW, ctx)
    await svc.setStatus(admin, await idOf('soc01'), false, ctx)
    assert.equal(await svc.authenticate(s.token), null)
    assert.equal(await code(async () => svc.login('soc01', PW, ctx)), 401)
    await svc.setStatus(admin, await idOf('soc01'), true, ctx)
    assert.ok((await svc.login('soc01', PW, ctx)).token)
    assert.ok((await events('ACCOUNT_DISABLED')).length === 1 && (await events('ACCOUNT_ENABLED')).length === 1)
  })
  it('revokes all sessions of a user', async () => {
    resetLimits()
    const a = await svc.login('soc01', PW, ctx); const b = await svc.login('soc01', PW, ctx)
    assert.ok((await svc.adminRevokeSessions(admin, await idOf('soc01'), ctx)).revoked >= 2)
    assert.equal(await svc.authenticate(a.token), null); assert.equal(await svc.authenticate(b.token), null)
  })
  it('protects the last Super Admin', async () => {
    const rootId = await idOf('root')
    assert.equal(await code(async () => svc.setStatus(admin, rootId, false, ctx)), 400)
    assert.equal(await code(async () => svc.deleteUser(admin, rootId, ctx)), 400)
  })
})

describe('sessions', () => {
  it('ends a session after the idle timeout and after the absolute lifetime, and audits SESSION_EXPIRED', async () => {
    resetLimits()
    const a = await svc.login('soc01', PW, ctx)
    await run("UPDATE sessions SET last_seen_at = last_seen_at - 31 * 60 WHERE id = ?", a.session.id)
    const r = await svc.resolveSession(a.token, ctx)
    assert.equal(r.principal, null); assert.equal((r as { reason: string }).reason, 'idle')
    const b = await svc.login('soc01', PW, ctx)
    await run('UPDATE sessions SET expires_at = 1 WHERE id = ?', b.session.id)
    assert.equal(((await svc.resolveSession(b.token, ctx)) as { reason: string }).reason, 'expired')
    assert.equal((await events('SESSION_EXPIRED')).length, 2)
  })
  it('touch() (user activity) keeps a session alive; the lifetime still caps it', async () => {
    resetLimits()
    const a = await svc.login('soc01', PW, ctx)
    await run("UPDATE sessions SET last_seen_at = last_seen_at - 25 * 60 WHERE id = ?", a.session.id)
    const p = (await svc.authenticate(a.token))!
    await svc.touch(p)
    assert.ok(await svc.authenticate(a.token))
    const cap = (await get<{ expires_at: number; created_at: number }>('SELECT * FROM sessions WHERE id = ?', a.session.id))!
    assert.equal(cap.expires_at - cap.created_at, 12 * 3600)
  })
  it('lets users list and revoke their own sessions, and admins revoke any (not above their rank)', async () => {
    resetLimits()
    const a = await svc.login('soc01', PW, ctx); const b = await svc.login('soc01', PW, ctx)
    const pa = (await svc.authenticate(a.token))!
    const mine = await svc.listSessions(pa)
    assert.ok(mine.some((x) => x.current) && mine.length >= 2)
    const other = mine.find((x) => !x.current)!
    await svc.revokeOwnSession(pa, other.id, ctx)
    const all2 = await svc.listAllSessions(admin, ctx)
    assert.ok(all2.some((x) => x.login_id === 'soc01'))
    assert.equal(await code(async () => svc.listAllSessions(pa, ctx)), 403)
    const target = all2.find((x) => x.login_id === 'soc01')!
    await svc.adminRevokeSession(admin, target.id, ctx)
    assert.equal(await svc.authenticate(a.token) !== null && await svc.authenticate(b.token) !== null, false)
    const sa = await principalFor('sadmin1')
    const rootSess = (await svc.listAllSessions(admin, ctx)).find((x) => x.login_id === 'root')!
    assert.equal(await code(async () => svc.adminRevokeSession(sa, rootSess.id, ctx)), 403)
  })
  it('logout-all ends every session of the caller', async () => {
    resetLimits()
    const a = await svc.login('soc01', PW, ctx); const b = await svc.login('soc01', PW, ctx)
    await svc.logoutAll((await svc.authenticate(a.token))!, ctx)
    assert.equal(await svc.authenticate(a.token), null); assert.equal(await svc.authenticate(b.token), null)
  })
})

describe('change password', () => {
  it('needs the current password, enforces policy and history, clears the flag, revokes other sessions', async () => {
    resetLimits()
    await svc.setStatus(admin, await idOf('soc01'), true, ctx)
    const s1 = await svc.login('soc01', PW, ctx); const s2 = await svc.login('soc01', PW, ctx)
    const p = (await svc.authenticate(s1.token))!
    assert.match(await msg(async () => svc.changePassword(p, { current_password: 'nope-nope-nope-1', new_password: PW2 }, ctx)), /Current password/)
    assert.equal(await code(async () => svc.changePassword(p, { current_password: PW, new_password: 'sh0rt-7' }, ctx)), 400)
    assert.equal(await code(async () => svc.changePassword(p, { current_password: PW, new_password: PW }, ctx)), 400, 'same as current')
    assert.equal(await code(async () => svc.changePassword(p, { current_password: PW, new_password: PW2, confirm_password: 'different' }, ctx)), 400)
    await svc.changePassword(p, { current_password: PW, new_password: PW2, confirm_password: PW2 }, ctx)
    assert.ok(await svc.authenticate(s1.token), 'current session continues'); assert.equal(await svc.authenticate(s2.token), null, 'other sessions end')
    const row = (await get<{ password_changed_at: number; password_change_required: boolean }>("SELECT * FROM users WHERE login_id = 'soc01'"))!
    assert.ok(row.password_changed_at > 0); assert.equal(row.password_change_required, false)
    assert.equal(await code(async () => svc.changePassword(p, { current_password: PW2, new_password: PW }, ctx)), 400, 'history: previous password not reusable')
    assert.equal((await events('PASSWORD_CHANGED')).filter((e) => e.status === 'success').length >= 1, true)
    resetLimits(); assert.ok((await svc.login('soc01', PW2, ctx)).token)
  })
  it('a forced change needs only the new password, and unblocks the account', async () => {
    resetLimits()
    await svc.forcePasswordChange(admin, await idOf('soc01'), ctx)
    const p = (await svc.authenticate((await svc.login('soc01', PW2, ctx)).token))!
    assert.equal(p.user.password_change_required, true)
    await svc.changePassword(p, { new_password: PW + '-next', confirm_password: PW + '-next' }, ctx)
    assert.equal((await svc.userById(p.user.id))!.password_change_required, false)
  })
  it('keeps at most the configured number of previous hashes', async () => {
    const n = (await get<{ n: number }>('SELECT count(*) AS n FROM password_history WHERE user_id = ?', await idOf('soc01')))!.n
    assert.ok(n >= 1 && n <= 5)
  })
})

describe('forgot and reset password', () => {
  it('answers identically for known and unknown accounts, and issues a hashed one-time token only for real ones', async () => {
    resetLimits()
    const a = await svc.forgotPassword({ login_id: 'soc01' }, ctx); const b = await svc.forgotPassword({ login_id: 'nobody-here' }, ctx)
    assert.deepEqual(a, b)
    assert.equal((await get<{ n: number }>('SELECT count(*) AS n FROM password_reset_tokens WHERE user_id = ?', await idOf('soc01')))!.n >= 1, true)
    const audited = JSON.stringify(await all('SELECT * FROM audit_events WHERE event_type = ?', 'PASSWORD_RESET_REQUESTED'))
    assert.ok(!/token/i.test(audited.replace(/PASSWORD_RESET_REQUESTED/g, '')))
  })
  it('rate limits forgot-password', async () => {
    resetLimits()
    let last = 0
    for (let i = 0; i < 7; i++) last = await code(async () => svc.forgotPassword({ login_id: `ghost${i}` }, ctx))
    assert.equal(last, 429); resetLimits()
  })
  it('admin reset returns a one-time link, kills the old password and sessions, and the user sets their own', async () => {
    resetLimits()
    const s = await svc.login('soc01', PW + '-next', ctx)
    const r = await svc.adminResetPassword(admin, await idOf('soc01'), ctx)
    assert.equal(await svc.authenticate(s.token), null)
    assert.equal(await code(async () => svc.login('soc01', PW + '-next', ctx)), 401, 'old password no longer works')
    assert.equal((await svc.userById(await idOf('soc01')))!.status, 'PENDING')
    const token = tokenOf(r.setup_url)
    assert.equal(await code(async () => svc.resetPassword({ token: token + 'x', new_password: PW2 + '!' }, ctx)), 400)
    await svc.resetPassword({ token, new_password: 'Brand-New-Passphrase-77' }, ctx)
    resetLimits(); assert.ok((await svc.login('soc01', 'Brand-New-Passphrase-77', ctx)).token)
    assert.equal(await code(async () => svc.resetPassword({ token, new_password: 'Yet-Another-Phrase-88' }, ctx)), 400)
    const txt = JSON.stringify(await all('SELECT * FROM audit_events WHERE event_type = ?', 'PASSWORD_RESET'))
    assert.ok(!txt.includes(token) && !txt.includes('Brand-New'))
  })
  it('a newer token voids the older one, and an expired token is refused', async () => {
    resetLimits()
    const id = await idOf('soc01')
    const t1 = tokenOf((await svc.adminResetPassword(admin, id, ctx)).setup_url)
    const t2 = tokenOf((await svc.adminResetPassword(admin, id, ctx)).setup_url)
    assert.equal(await code(async () => svc.resetPassword({ token: t1, new_password: 'Valid-Passphrase-1234' }, ctx)), 400)
    await run('UPDATE password_reset_tokens SET expires_at = 1 WHERE token_hash = ?', tokenHash(t2))
    assert.equal(await code(async () => svc.resetPassword({ token: t2, new_password: 'Valid-Passphrase-1234' }, ctx)), 400)
    const t3 = tokenOf((await svc.adminResetPassword(admin, id, ctx)).setup_url)
    await svc.resetPassword({ token: t3, new_password: 'Valid-Passphrase-1234' }, ctx)
  })
  it('administrators cannot reset their own password this way or a disabled user', async () => {
    assert.equal(await code(async () => svc.adminResetPassword(admin, admin.user.id, ctx)), 400)
    const id = await idOf('soc01')
    await svc.setStatus(admin, id, false, ctx)
    assert.equal(await code(async () => svc.adminResetPassword(admin, id, ctx)), 409)
    await svc.setStatus(admin, id, true, ctx)
  })
})

describe('security settings', () => {
  it('are validated server-side and drive behaviour', async () => {
    const s = await svc.getSecuritySettings(admin, ctx)
    assert.deepEqual([s.session_idle_minutes, s.session_lifetime_hours, s.max_failed_logins, s.lockout_minutes, s.password_min_length, s.password_history], [30, 12, 5, 15, 8, 5])
    assert.equal(await code(async () => svc.updateSecuritySettings(admin, { password_min_length: 4 }, ctx)), 400)
    assert.equal(await code(async () => svc.updateSecuritySettings(admin, { nonsense: 1 }, ctx)), 400)
    assert.equal(await code(async () => svc.updateSecuritySettings(await principalFor('soc01'), { lockout_minutes: 5 }, ctx)), 403)
    await svc.updateSecuritySettings(admin, { password_min_length: 30 }, ctx)
    assert.equal(await code(async () => mkUser(admin, 'len01', 'viewer')), 400, 'a 22-character password is now too short')
    await svc.updateSecuritySettings(admin, { password_min_length: 8 }, ctx)
    assert.equal(await code(async () => mkUser(admin, 'len02', 'viewer')), 0)
  })
})

describe('audit', () => {
  it('refuses metadata keys that could carry a credential', async () => {
    for (const k of ['password', 'new_password', 'token', 'password_hash', 'reset_link', 'secret', 'setup_url']) await assert.rejects(() => audit({ type: 'ACCOUNT_UPDATED', meta: { [k]: 'x' } }))
  })
})

describe('HTTP enforcement', () => {
  let base = ''
  let serverRef: http.Server | undefined
  before(async () => {
    process.env.COOKIE_SECURE = '1'
    const server = http.createServer(async (req, res) => {
      const url = new URL(req.url!, 'http://x')
      const read = () => new Promise<Record<string, unknown>>((r) => { let d = ''; req.on('data', (c) => (d += c)); req.on('end', () => r(d ? JSON.parse(d) : {})) })
      const send = (st: number, b: unknown) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)) }
      try {
        if (await handleAuthRoutes(req, res, url, read, send)) return
        await requireSession(req); send(200, { data: 'telemetry' })
      } catch (e) { send((e as { status?: number }).status ?? 500, { error: { kind: (e as { kind?: string }).kind, message: (e as Error).message } }) }
    })
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    serverRef = server
  })
  after(() => serverRef?.close())
  const call = (p: string, init: RequestInit = {}) => fetch(base + p, { ...init, headers: { 'content-type': 'application/json', ...(init.headers as Record<string, string>) } })
  async function signIn(login_id: string, password: string) {
    resetLimits()
    const r = await call('/api/auth/login', { method: 'POST', body: JSON.stringify({ login_id, password }) })
    if (r.status !== 200) return { status: r.status, h: {} as Record<string, string>, cookie: '', csrf: '', body: await r.json() }
    const sc = r.headers.get('set-cookie')!
    const body = (await r.json()) as { data: { csrf_token: string } }
    return { status: 200, sc, cookie: sc.split(';')[0], csrf: body.data.csrf_token, h: { cookie: sc.split(';')[0], 'x-csrf-token': body.data.csrf_token }, body }
  }

  it('blocks anonymous access and sets a hardened session cookie', async () => {
    assert.equal((await call('/api/kpis')).status, 401)
    assert.equal((await call('/api/users')).status, 401)
    const s = await signIn('root', PW)
    assert.equal(s.status, 200)
    for (const f of [/HttpOnly/, /SameSite=Strict/, /Secure/, /Path=\//, /Max-Age=\d+/]) assert.match(s.sc!, f)
    assert.ok(!JSON.stringify(s.body).includes('password_hash'))
    assert.equal((await call('/api/dashboard-data', { headers: { cookie: s.cookie } })).status, 200)
  })
  it('accepts the Login ID case-insensitively and gives the generic message for a bad one', async () => {
    assert.equal((await signIn('ROOT', PW)).status, 200)
    const bad = await signIn('root', 'wrong-wrong-wrong-1')
    assert.equal(bad.status, 401); assert.equal((bad.body as { error: { message: string } }).error.message, 'Invalid Login ID or password.')
  })
  it('exposes the public provider list (no SSO configured) and nothing sensitive', async () => {
    const r = await (await call('/api/auth/providers')).json() as { data: { local: boolean; sso: unknown[] } }
    assert.deepEqual(r.data, { local: true, sso: [], password_policy: { min_length: 8 } })
  })
  it('restricts a session with a pending password change to /me, change-password and logout', async () => {
    await run("UPDATE users SET password_change_required = TRUE WHERE login_id = 'len02'")
    const s = await signIn('len02', PW)
    assert.equal(s.status, 200); assert.equal(((s.body as { data: { password_change_required: boolean } }).data).password_change_required, true)
    assert.equal((await call('/api/dashboard-data', { headers: { cookie: s.cookie } })).status, 403)
    assert.equal((await call('/api/auth/sessions', { headers: { cookie: s.cookie } })).status, 403)
    assert.equal((await call('/api/auth/me', { headers: { cookie: s.cookie } })).status, 200)
    const bad = await call('/api/auth/change-password', { method: 'POST', headers: s.h, body: JSON.stringify({ new_password: 'short' }) })
    assert.equal(bad.status, 400)
    const good = await call('/api/auth/change-password', { method: 'POST', headers: s.h, body: JSON.stringify({ new_password: 'Fresh-Passphrase-2026!', confirm_password: 'Fresh-Passphrase-2026!' }) })
    assert.equal(good.status, 200)
    assert.equal((await call('/api/dashboard-data', { headers: { cookie: s.cookie } })).status, 200)
  })
  it('returns 403 on user management without the permission, and never returns hashes', async () => {
    const a = await signIn('soc01', 'Valid-Passphrase-1234')
    assert.equal(a.status, 200)
    assert.equal((await call('/api/users', { headers: a.h })).status, 403)
    assert.equal((await call('/api/security/sessions', { headers: a.h })).status, 403)
    assert.equal((await call('/api/security/audit', { headers: a.h })).status, 403)
    const r = await signIn('root', PW)
    const list = await call('/api/users', { headers: r.h }); const text = await list.text()
    assert.equal(list.status, 200); assert.ok(!/password_hash|\$argon2|\$scrypt/.test(text))
    assert.ok(JSON.parse(text).data.some((u: { login_id: string }) => u.login_id === 'soc01'))
  })
  it('serves every spec endpoint to an administrator', async () => {
    const r = await signIn('root', PW); const id = await idOf('len02')
    for (const [m, p] of [['GET', '/api/auth/me'], ['GET', '/api/auth/session'], ['GET', '/api/auth/sessions'], ['GET', '/api/auth/activity'], ['POST', '/api/auth/refresh'], ['GET', '/api/users'], ['GET', `/api/users/${id}`], ['GET', '/api/roles'], ['GET', '/api/security/sessions'], ['GET', '/api/security/audit'], ['GET', '/api/security/login-events'], ['GET', '/api/security/settings']] as const) {
      const res = await call(p, { method: m, headers: r.h, body: m === 'POST' ? '{}' : undefined }); assert.equal(res.status, 200, `${m} ${p}`)
    }
    const upd = await call(`/api/users/${id}`, { method: 'PUT', headers: r.h, body: JSON.stringify({ department: 'Blue Team' }) }); assert.equal(upd.status, 200)
    for (const a of ['force-password-change', 'revoke-sessions', 'disable', 'enable', 'reset-password']) assert.equal((await call(`/api/users/${id}/${a}`, { method: 'POST', headers: r.h, body: '{}' })).status, 200, a)
    const ev = (await (await call('/api/security/login-events?limit=5', { headers: r.h })).json()) as { data: { rows: Array<Record<string, unknown>> } }
    for (const k of ['event_id', 'event_type', 'user_id', 'login_id', 'source_ip', 'user_agent', 'timestamp', 'status']) assert.ok(k in ev.data.rows[0], k)
  })
  it('rejects state-changing calls without CSRF and from foreign origins', async () => {
    const r = await signIn('root', PW); const id = await idOf('len02')
    const url = `/api/users/${id}/revoke-sessions`
    assert.equal((await call(url, { method: 'POST', headers: { cookie: r.cookie }, body: '{}' })).status, 403)
    assert.equal((await call(url, { method: 'POST', headers: { ...r.h, origin: 'http://evil.example' }, body: '{}' })).status, 403)
    assert.equal((await call(url, { method: 'POST', headers: r.h, body: '{}' })).status, 200)
    assert.equal((await call('/api/auth/login', { method: 'POST', headers: { origin: 'http://evil.example' }, body: JSON.stringify({ login_id: 'root', password: PW }) })).status, 403)
  })
  it('reports an idle session as expired with the specified message; logout revokes and clears the cookie', async () => {
    const s = await signIn('root', PW)
    assert.equal((await call('/api/auth/refresh', { method: 'POST', headers: s.h, body: '{}' })).status, 200)
    const out = await call('/api/auth/logout', { method: 'POST', headers: s.h, body: '{}' })
    assert.match(out.headers.get('set-cookie')!, /Max-Age=0/)
    assert.equal((await call('/api/auth/me', { headers: { cookie: s.cookie } })).status, 401)
    const t = await signIn('root', PW)
    await run("UPDATE sessions SET last_seen_at = last_seen_at - 3600 WHERE id = ?", (await svc.resolveSession(t.cookie.split('=')[1], ctx) as { principal: { session: { id: string } } }).principal.session.id)
    const gone = await call('/api/auth/me', { headers: { cookie: t.cookie } })
    assert.equal(gone.status, 401); assert.equal(((await gone.json()) as { error: { message: string } }).error.message, 'Your session has expired. Please sign in again.')
  })
  it('rate limits forgot-password and reset-password over HTTP, with a uniform answer', async () => {
    resetLimits()
    const a = await call('/api/auth/forgot-password', { method: 'POST', body: JSON.stringify({ login_id: 'root' }) })
    const b = await call('/api/auth/forgot-password', { method: 'POST', body: JSON.stringify({ login_id: 'nobody-at-all' }) })
    assert.equal(a.status, 200); assert.equal(await a.text(), await b.text())
    let last = 0
    for (let i = 0; i < 12; i++) last = (await call('/api/auth/reset-password', { method: 'POST', body: JSON.stringify({ token: 'x'.repeat(40), new_password: 'Whatever-Phrase-123' }) })).status
    assert.equal(last, 429); resetLimits()
  })
})
