// Reputation lookups: classification, cache, budget, single-flight and the view the console, Slack and the AI layer read.
//   * `cachedView` never touches the network: it is what the alerting path and the AI worker use, so an AbuseIPDB outage can never delay or drop an alert.
//   * `lookup` is the only function that calls the provider, and only for a public address, only when enabled and configured, only when the cache is stale (or an allowed
//     refresh is asked for), only inside the per-minute and daily budgets, and only once at a time per address.
//   * A failed lookup is never stored as a reputation. It is reported as "Lookup failed" and remembered briefly (cooldown) so a refreshing dashboard does not hammer the provider.
import { checkIp, type AbuseData, type ErrKind, type Fetched, type RateInfo } from './abuseipdb.ts'
import { classifyIp, type Classified } from './classify.ts'
import { intelConfig, type IntelConfig } from './config.ts'
import { memoryRepo, pgRepo, type Repo } from './store.ts'

export type RepStatus = 'ok' | 'stale' | 'not_checked' | 'lookup_failed' | 'rate_limited' | 'disabled' | 'not_configured' | 'not_applicable'
export interface RepView {
  provider: 'abuseipdb'; ip: string | null; classification: Pick<Classified, 'family' | 'scope' | 'lookup_eligible' | 'reason'>
  status: RepStatus; data: (AbuseData & { country_name: string | null }) | null
  looked_up_at: number | null; age_sec: number | null; fresh: boolean; max_age_days: number | null; cache_ttl_sec: number
  last_error: { kind: ErrKind | 'budget'; message: string; at: number } | null
  note: string; source: 'cache' | 'live' | 'none'
}

/** What Slack and the AI layer may say about reputation: only fields that were returned, plus the lookup status, so "no data" is never read as "clean". */
export interface RepBrief { status: RepStatus; score: number | null; total_reports: number | null; last_reported_at: string | null; country: string | null; isp: string | null; usage_type: string | null; is_tor: boolean | null; looked_up_at: number | null; fresh: boolean }
export const briefOf = (v: RepView): RepBrief => ({ status: v.status, score: v.data?.abuse_confidence_score ?? null, total_reports: v.data?.total_reports ?? null, last_reported_at: v.data?.last_reported_at ?? null, country: v.data?.country_name ?? v.data?.country_code ?? null, isp: v.data?.isp ?? null, usage_type: v.data?.usage_type ?? null, is_tor: v.data?.is_tor ?? null, looked_up_at: v.looked_up_at, fresh: v.fresh })

const names = (() => { try { return new Intl.DisplayNames(['en'], { type: 'region' }) } catch { return null } })()
const countryName = (cc: string | null) => { if (!cc) return null; try { const n = names?.of(cc); return n && n !== cc ? n : null } catch { return null } }

export interface Env { repo: Repo; cfg: () => IntelConfig; fetch?: typeof fetch; sleep?: (ms: number) => Promise<void>; random?: () => number; now?: () => number }
const defaultEnv: Env = { repo: pgRepo, cfg: intelConfig }
let env: Env = defaultEnv
export const setIntelEnvForTests = (e: Partial<Env> | null) => { env = e ? { ...defaultEnv, repo: memoryRepo(), ...e } : defaultEnv; inflight.clear() }
const t = () => (env.now ? Math.floor(env.now() / 1000) : Math.floor(Date.now() / 1000))

let lastPrune = 0
const inflight = new Map<string, Promise<RepView>>()
const stats = { cacheHits: 0, cacheMisses: 0, coalesced: 0 }
export const intelCacheStats = () => ({ ...stats })

function build(c: Classified, cfg: IntelConfig, snap: Awaited<ReturnType<Repo['current']>>, err: RepView['last_error'], source: RepView['source'], note = ''): RepView {
  const age = snap ? Math.max(0, t() - snap.looked_up_at) : null
  const fresh = snap != null && age != null && age <= cfg.cacheTtlSec
  let status: RepStatus
  if (!c.lookup_eligible) status = 'not_applicable'
  else if (snap) status = fresh ? 'ok' : 'stale'
  else if (!cfg.switchedOn) status = 'disabled'
  else if (!cfg.hasKey) status = 'not_configured'
  else if (err) status = err.kind === 'rate_limited' || err.kind === 'budget' ? 'rate_limited' : 'lookup_failed'
  else status = 'not_checked'
  const data = snap ? { ...snap.data, country_name: countryName(snap.data.country_code) } : null
  const notes: Record<RepStatus, string> = {
    ok: '', stale: 'This reputation is older than the cache lifetime and has not been refreshed.', not_checked: 'No lookup has been made for this address.',
    lookup_failed: 'The last lookup failed. This says nothing about the address: a failed lookup is not a clean result.', rate_limited: 'Lookups are paused (provider rate limit or the configured budget). This says nothing about the address.',
    disabled: cfg.reason, not_configured: cfg.reason, not_applicable: c.reason,
  }
  return {
    provider: 'abuseipdb', ip: c.ip, classification: { family: c.family, scope: c.scope, lookup_eligible: c.lookup_eligible, reason: c.reason },
    status, data, looked_up_at: snap?.looked_up_at ?? null, age_sec: age, fresh, max_age_days: snap?.max_age_days ?? null, cache_ttl_sec: cfg.cacheTtlSec,
    last_error: err, note: [notes[status], note].filter(Boolean).join(' '), source,
  }
}

async function lastError(ip: string, cfg: IntelConfig): Promise<RepView['last_error']> {
  const a = await env.repo.lastAttempt(ip)
  if (a && !a.ok && t() - a.ts <= Math.max(cfg.failureCooldownSec, 3600)) return { kind: a.error_kind ?? 'unexpected', message: MSG[a.error_kind ?? 'unexpected'] ?? MSG.unexpected, at: a.ts }
  const p = await env.repo.pausedUntil()
  return p > t() ? { kind: 'rate_limited', message: MSG.rate_limited, at: p } : null
}
const MSG: Record<string, string> = {
  auth: 'AbuseIPDB rejected the API key.', forbidden: 'AbuseIPDB refused the request.', rate_limited: 'AbuseIPDB rate limit reached.', bad_request: 'AbuseIPDB rejected the request.',
  server: 'AbuseIPDB reported a server error.', timeout: 'The AbuseIPDB request timed out.', network: 'The AbuseIPDB request failed.', malformed: 'AbuseIPDB returned an unusable response.',
  unexpected: 'AbuseIPDB returned an unexpected status.', budget: 'The configured lookup budget is used up.',
}

/** Cache-only view: no network, safe on the alerting path. */
export async function cachedView(raw: unknown): Promise<RepView> {
  const cfg = env.cfg(), c = classifyIp(raw)
  if (!c.lookup_eligible || !c.ip) return build(c, cfg, null, null, 'none')
  const snap = await env.repo.current(c.ip)
  return build(c, cfg, snap, snap ? null : await lastError(c.ip, cfg), snap ? 'cache' : 'none')
}

export interface LookupOpts { refresh?: boolean; user?: string; source?: string }

/** The one entry point that may call the provider. Never throws: every failure becomes a view with a status. */
export async function lookup(raw: unknown, opts: LookupOpts = {}): Promise<RepView> {
  const cfg = env.cfg(), c = classifyIp(raw)
  if (!c.lookup_eligible || !c.ip) return build(c, cfg, null, null, 'none')
  const ip = c.ip
  try {
    const snap = await env.repo.current(ip)
    const age = snap ? t() - snap.looked_up_at : null
    if (snap && age != null && age <= cfg.cacheTtlSec && !opts.refresh) { stats.cacheHits++; return build(c, cfg, snap, null, 'cache') }
    if (snap && opts.refresh && age != null && age < cfg.refreshMinAgeSec) { stats.cacheHits++; return build(c, cfg, snap, null, 'cache', `Refresh declined: the stored lookup is only ${age} s old (minimum ${cfg.refreshMinAgeSec} s between refreshes).`) }
    if (!cfg.enabled) return build(c, cfg, snap, null, snap ? 'cache' : 'none')
    stats.cacheMisses++
    const existing = inflight.get(ip)
    if (existing) { stats.coalesced++; return await existing }
    const p = liveLookup(c, ip, cfg, snap, opts).finally(() => inflight.delete(ip))
    inflight.set(ip, p)
    return await p
  } catch {
    // storage unavailable: report honestly, do not guess
    return { ...build(c, cfg, null, { kind: 'unexpected', message: 'Reputation storage is unavailable.', at: t() }, 'none'), status: 'lookup_failed' }
  }
}

async function liveLookup(c: Classified, ip: string, cfg: IntelConfig, snap: Awaited<ReturnType<Repo['current']>>, opts: LookupOpts): Promise<RepView> {
  const source = opts.source ?? 'console'
  // 1) the failure cooldown, the provider's own pause and the budgets all answer "not now" without a request
  const prior = await env.repo.lastAttempt(ip)
  if (prior && !prior.ok && t() - prior.ts < cfg.failureCooldownSec) return build(c, cfg, snap, { kind: prior.error_kind ?? 'unexpected', message: MSG[prior.error_kind ?? 'unexpected'], at: prior.ts }, snap ? 'cache' : 'none', 'A recent lookup failed; not retrying yet.')
  const paused = await env.repo.pausedUntil()
  if (paused > t()) return build(c, cfg, snap, { kind: 'rate_limited', message: MSG.rate_limited, at: paused }, snap ? 'cache' : 'none', 'The provider asked for lookups to pause.')
  const minute = await env.repo.totals(t() - 60), dayStart = t() - (t() % 86_400), day = await env.repo.totals(dayStart)
  if (minute.calls >= cfg.perMinute || day.calls >= cfg.dailyBudget) return build(c, cfg, snap, { kind: 'budget', message: MSG.budget, at: t() }, snap ? 'cache' : 'none', 'Not looked up: the configured lookup budget is used up.')
  // 2) the call
  const t0 = Date.now()
  const r: Fetched = await checkIp(ip, cfg, { fetch: env.fetch, sleep: env.sleep, random: env.random })
  const latency = Date.now() - t0
  if (r.ok) {
    const s = { ip, provider: 'abuseipdb', looked_up_at: t(), max_age_days: cfg.maxAgeDays, data: { ...r.data, ip }, source, requested_by: opts.user ?? null }
    await env.repo.logAttempt({ ts: t(), ip, ok: true, error_kind: null, latency_ms: latency, attempts: r.attempts, paused_until: null, source }).catch(() => {})
    await env.repo.saveSuccess(s)
    if (t() - lastPrune > 3600) { lastPrune = t(); void env.repo.prune(cfg.historyRetentionDays).catch(() => {}) }
    return build(c, cfg, s, null, 'live')
  }
  const pausedUntil = r.kind === 'rate_limited' ? t() + (r.retry_after_sec ?? 3600) : null
  await env.repo.logAttempt({ ts: t(), ip, ok: false, error_kind: r.kind, latency_ms: latency, attempts: r.attempts, paused_until: pausedUntil, source }).catch(() => {})
  return build(c, cfg, snap, { kind: r.kind, message: r.message, at: t() }, snap ? 'cache' : 'none')
}

/** Fire-and-forget enrichment for the alerting path: bounded, never awaited by the caller, never throws. A busy or failing provider just means the next view says "Not checked". */
let background = 0
export function enrichInBackground(raw: unknown, source = 'alert'): void {
  if (background >= 2) return
  background++
  void lookup(raw, { source }).catch(() => {}).finally(() => { background-- })
}

/** The brief for one address from the cache only, or null. Never throws and never waits on the provider: safe to call while building any notification. */
export async function reputationFor(ip: string | null | undefined): Promise<RepBrief | null> {
  if (!ip) return null
  try { return briefOf(await cachedView(ip)) } catch { return null }
}

export async function intelStatus() {
  const cfg = env.cfg()
  const hour = await env.repo.totals(t() - 3600), day = await env.repo.totals(t() - (t() % 86_400)).catch(() => ({ calls: 0, failures: 0, avg_latency_ms: 0 }))
  const paused = await env.repo.pausedUntil().catch(() => 0)
  return {
    provider: 'abuseipdb', switched_on: cfg.switchedOn, key_configured: cfg.hasKey, enabled: cfg.enabled, reason: cfg.reason,
    settings: { max_age_in_days: cfg.maxAgeDays, timeout_seconds: cfg.timeoutMs / 1000, cache_ttl_seconds: cfg.cacheTtlSec, max_retries: cfg.maxRetries, per_minute: cfg.perMinute, daily_budget: cfg.dailyBudget, refresh_min_age_seconds: cfg.refreshMinAgeSec, history_retention_days: cfg.historyRetentionDays },
    last_hour: hour, today_utc: { ...day, budget_remaining: Math.max(0, cfg.dailyBudget - day.calls) }, paused_until: paused > t() ? paused : null, cache: intelCacheStats(),
  }
}
export type { RateInfo }
