// AbuseIPDB integration settings. Everything comes from the environment (ConfigMap / Secret); the API key exists only here, on the backend, and is never serialised,
// logged or returned to the browser. The integration is OFF unless ABUSEIPDB_ENABLED=1 AND a key is present, and detection, correlation and alerting never depend on it.
export interface IntelConfig {
  enabled: boolean            // a live lookup may be made
  switchedOn: boolean         // ABUSEIPDB_ENABLED
  hasKey: boolean
  reason: string              // why it is not enabled, for the status page
  apiKey: string
  maxAgeDays: number; timeoutMs: number; cacheTtlSec: number; failureCooldownSec: number; refreshMinAgeSec: number
  maxRetries: number; perMinute: number; dailyBudget: number; historyRetentionDays: number
}
const num = (v: string | undefined, d: number, lo: number, hi: number, what: string) => {
  if (v == null || v.trim() === '') return d
  const n = Number(v)
  if (!Number.isFinite(n) || n < lo || n > hi) throw new Error(`${what} must be a number between ${lo} and ${hi}`)
  return n
}

export function loadIntelConfig(env: Record<string, string | undefined> = process.env): IntelConfig {
  const key = (env.ABUSEIPDB_API_KEY ?? '').trim()
  // A key is sent in an HTTP header: anything that is not printable ASCII could split the header, so it is refused instead of sent.
  if (key && !/^[\x21-\x7e]{16,256}$/.test(key)) throw new Error('ABUSEIPDB_API_KEY is not a valid key (printable characters, 16 to 256, no spaces)')
  const switchedOn = ['1', 'true', 'yes', 'on'].includes((env.ABUSEIPDB_ENABLED ?? '').trim().toLowerCase())
  const base = {
    maxAgeDays: Math.round(num(env.ABUSEIPDB_MAX_AGE_IN_DAYS, 30, 1, 365, 'ABUSEIPDB_MAX_AGE_IN_DAYS')),
    timeoutMs: num(env.ABUSEIPDB_TIMEOUT_SECONDS, 5, 1, 60, 'ABUSEIPDB_TIMEOUT_SECONDS') * 1000,
    cacheTtlSec: num(env.ABUSEIPDB_CACHE_TTL_SECONDS, 86_400, 60, 30 * 86_400, 'ABUSEIPDB_CACHE_TTL_SECONDS'),
    failureCooldownSec: num(env.ABUSEIPDB_FAILURE_COOLDOWN_SECONDS, 60, 5, 3600, 'ABUSEIPDB_FAILURE_COOLDOWN_SECONDS'),
    refreshMinAgeSec: num(env.ABUSEIPDB_REFRESH_MIN_AGE_SECONDS, 300, 0, 86_400, 'ABUSEIPDB_REFRESH_MIN_AGE_SECONDS'),
    maxRetries: Math.round(num(env.ABUSEIPDB_MAX_RETRIES, 2, 0, 4, 'ABUSEIPDB_MAX_RETRIES')),
    perMinute: Math.round(num(env.ABUSEIPDB_MAX_LOOKUPS_PER_MINUTE, 20, 1, 600, 'ABUSEIPDB_MAX_LOOKUPS_PER_MINUTE')),
    // The free plan allows 1,000 checks a day; the default leaves headroom for other users of the same key.
    dailyBudget: Math.round(num(env.ABUSEIPDB_DAILY_BUDGET, 800, 1, 1_000_000, 'ABUSEIPDB_DAILY_BUDGET')),
    historyRetentionDays: Math.round(num(env.ABUSEIPDB_HISTORY_RETENTION_DAYS, 180, 7, 3650, 'ABUSEIPDB_HISTORY_RETENTION_DAYS')),
  }
  const reason = !switchedOn ? 'ABUSEIPDB_ENABLED is not set: no external lookups are made. Reputation reads "Not checked".' : !key ? 'ABUSEIPDB_ENABLED is set but ABUSEIPDB_API_KEY is empty: no lookups are made.' : ''
  return { ...base, switchedOn, hasKey: !!key, apiKey: key, enabled: switchedOn && !!key, reason }
}

let current: IntelConfig | null = null
/** Lazily loaded so that a bad value fails the first lookup with a clear message instead of preventing the whole backend from starting. */
export function intelConfig(): IntelConfig { return (current ??= loadIntelConfig()) }
export const setIntelConfigForTests = (c: IntelConfig | null) => { current = c }
