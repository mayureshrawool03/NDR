import { all, run } from './db.ts'

export interface SecuritySettings {
  session_idle_minutes: number
  session_lifetime_hours: number
  max_failed_logins: number
  lockout_minutes: number
  password_min_length: number
  password_history: number
  block_common_passwords: boolean
  force_change_after_admin_reset: boolean
  reset_token_lifetime_min: number
}

/** "30m" / "12h" / "15m" / bare number (= the default unit). Used for the SESSION_* and AUTH_* environment defaults. */
export function parseDuration(v: string | undefined, unit: 'm' | 'h', fallback: number): number {
  const m = /^\s*(\d+)\s*([mh]?)\s*$/i.exec(v ?? '')
  if (!m) return fallback
  const n = Number(m[1]); const u = (m[2] || unit).toLowerCase()
  if (u === unit) return n
  return unit === 'm' ? n * 60 : Math.ceil(n / 60) // h -> m, or m -> h
}
const int = (v: string | undefined, d: number) => (Number.isInteger(Number(v)) && Number(v) > 0 ? Number(v) : d)

/**
 * Defaults come from the environment (SESSION_IDLE_TIMEOUT=30m, SESSION_MAX_LIFETIME=12h, AUTH_MAX_FAILED_ATTEMPTS=5, AUTH_LOCKOUT_DURATION=15m,
 * PASSWORD_MIN_LENGTH=8, PASSWORD_HISTORY=5). A value saved by an administrator in the UI overrides the default.
 */
export function defaults(env: NodeJS.ProcessEnv = process.env): SecuritySettings {
  return {
    session_idle_minutes: parseDuration(env.SESSION_IDLE_TIMEOUT, 'm', 30),
    session_lifetime_hours: parseDuration(env.SESSION_MAX_LIFETIME, 'h', 12),
    max_failed_logins: int(env.AUTH_MAX_FAILED_ATTEMPTS, 5),
    lockout_minutes: parseDuration(env.AUTH_LOCKOUT_DURATION, 'm', 15),
    password_min_length: int(env.PASSWORD_MIN_LENGTH, 8),
    password_history: Number.isInteger(Number(env.PASSWORD_HISTORY)) && env.PASSWORD_HISTORY !== '' && env.PASSWORD_HISTORY !== undefined ? Number(env.PASSWORD_HISTORY) : 5,
    block_common_passwords: env.PASSWORD_BLOCK_COMMON !== '0',
    force_change_after_admin_reset: true,
    reset_token_lifetime_min: 30,
  }
}

/** [min, max] for numeric fields; the server rejects anything outside, whatever the UI sends. */
export const LIMITS: Partial<Record<keyof SecuritySettings, [number, number]>> = {
  session_idle_minutes: [5, 1440], session_lifetime_hours: [1, 72], max_failed_logins: [3, 20], lockout_minutes: [1, 240],
  password_min_length: [8, 128], password_history: [0, 24], reset_token_lifetime_min: [5, 1440],
}

export async function getSettings(): Promise<SecuritySettings> {
  const rows = await all<{ key: string; value: string }>('SELECT key, value FROM settings')
  const def = defaults()
  const out: Record<string, unknown> = { ...def }
  for (const r of rows) if (r.key in def) try { const v = JSON.parse(r.value); if (typeof v === typeof (def as unknown as Record<string, unknown>)[r.key]) out[r.key] = v } catch { /* keep default */ }
  return out as unknown as SecuritySettings
}

export function validateSettingsPatch(p: Record<string, unknown>): Partial<SecuritySettings> {
  const out: Record<string, unknown> = {}
  const def = defaults() as unknown as Record<string, unknown>
  for (const [k, v] of Object.entries(p)) {
    if (!(k in def)) throw new Error(`Unknown setting: ${k}`)
    if (typeof def[k] === 'number') {
      const n = Number(v); const lim = LIMITS[k as keyof SecuritySettings]
      if (typeof v === 'boolean' || v === null || v === '' || !Number.isInteger(n) || (lim && (n < lim[0] || n > lim[1]))) throw new Error(`${k} must be an integer between ${lim?.[0]} and ${lim?.[1]}`)
      out[k] = n
    } else {
      if (typeof v !== 'boolean') throw new Error(`${k} must be true or false`)
      out[k] = v
    }
  }
  return out as Partial<SecuritySettings>
}

export async function saveSettings(p: Partial<SecuritySettings>) {
  for (const [k, v] of Object.entries(p)) await run('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value', k, JSON.stringify(v))
}
