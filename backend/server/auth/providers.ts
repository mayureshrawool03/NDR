// Authentication provider abstraction. Sign-in is "prove who you are" (a provider) followed by "is that enough?" (second factors).
// Local Login ID + password is the only provider today. OIDC / SAML / LDAP / WebAuthn plug in by implementing AuthProvider and
// registering it; TOTP / passkeys plug in by implementing SecondFactor. Sessions, RBAC, audit and lockout do not change.
import { dummyVerify, verifyPassword } from './crypto.ts'
import { get } from './db.ts'
import type { UserRow } from './service.ts'

export interface Ctx { ip: string; ua: string }

export type ProviderResult =
  | { ok: true; user: UserRow; method: string }
  | { ok: false; userId?: string; reason: 'unknown' | 'bad_credentials' }

export interface AuthProvider {
  /** stable identifier stored in sessions.auth_method */
  id: string
  /** shown on the login page only when `interactive` (redirect-based providers) is configured */
  kind: 'password' | 'federated' | 'passwordless'
  enabled(): boolean
  authenticate(input: Record<string, unknown>, ctx: Ctx): Promise<ProviderResult>
}

/** An additional proof required after the first (TOTP, WebAuthn, hardware key...). Returns the factors this user must still present. */
export interface SecondFactor { id: string; requiredFor(user: UserRow): Promise<boolean> }

export const localPassword: AuthProvider = {
  id: 'password', kind: 'password', enabled: () => true,
  async authenticate(input) {
    const loginId = String(input.login_id ?? '').trim().toLowerCase(); const password = String(input.password ?? '')
    const u = loginId ? await get<UserRow>('SELECT * FROM users WHERE lower(login_id) = ?', loginId) : undefined
    if (!u) { dummyVerify(password); return { ok: false, reason: 'unknown' } }
    return verifyPassword(password, u.password_hash) ? { ok: true, user: u, method: 'password' } : { ok: false, userId: u.id, reason: 'bad_credentials' }
  },
}

const providers = new Map<string, AuthProvider>([[localPassword.id, localPassword]])
const factors: SecondFactor[] = []
export const registerProvider = (p: AuthProvider) => void providers.set(p.id, p)
export const registerSecondFactor = (f: SecondFactor) => void factors.push(f)
export const getProvider = (id: string) => providers.get(id)
/** Federated / passwordless providers that are configured, for the login page's "Sign in with SSO" button. */
export const interactiveProviders = () => [...providers.values()].filter((p) => p.kind !== 'password' && p.enabled()).map((p) => ({ id: p.id, kind: p.kind }))
export async function pendingFactors(user: UserRow): Promise<string[]> {
  const out: string[] = []
  for (const f of factors) if (await f.requiredFor(user)) out.push(f.id)
  return out
}
