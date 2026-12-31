// AbuseIPDB v2 CHECK client (https://docs.abuseipdb.com/#check-endpoint). One job: ask one question about one already-validated public address and return either validated data
// or a classified failure. It never throws, never logs, and never puts the key (or anything derived from the response body) into a message.
//   * The host is a constant: no user input, configuration or redirect can make this code call another server (SSRF); redirects are refused.
//   * The key travels only in the `Key` header, as the documentation recommends, never in the URL.
//   * Retries are bounded, exponential with jitter, and only for failures that can be transient (timeout, network, 5xx). 401/403/422/429 are never retried.
//   * The response is size-limited and every field is validated; a response that does not match is a failure ("malformed"), never a clean result.
import type { IntelConfig } from './config.ts'

export const ABUSEIPDB_ORIGIN = 'https://api.abuseipdb.com'
const CHECK_PATH = '/api/v2/check'
const MAX_BODY = 64 * 1024

export interface AbuseData {
  ip: string; ip_version: 4 | 6 | null; is_public: boolean | null
  abuse_confidence_score: number; total_reports: number; num_distinct_users: number | null
  last_reported_at: string | null; country_code: string | null
  isp: string | null; domain: string | null; usage_type: string | null; hostnames: string[]
  is_tor: boolean | null; is_whitelisted: boolean | null
}
export interface RateInfo { limit: number | null; remaining: number | null; reset_at: number | null }
export type ErrKind = 'auth' | 'forbidden' | 'rate_limited' | 'bad_request' | 'server' | 'timeout' | 'network' | 'malformed' | 'unexpected'
export type Fetched =
  | { ok: true; data: AbuseData; rate: RateInfo; attempts: number }
  | { ok: false; kind: ErrKind; message: string; status?: number; retry_after_sec?: number; rate?: RateInfo; attempts: number }

const MESSAGE: Record<ErrKind, string> = {
  auth: 'AbuseIPDB rejected the API key (HTTP 401). Check ABUSEIPDB_API_KEY.',
  forbidden: 'AbuseIPDB refused the request (HTTP 403).',
  rate_limited: 'AbuseIPDB rate limit reached (HTTP 429). No further lookups are made until it resets.',
  bad_request: 'AbuseIPDB rejected the request parameters (HTTP 422).',
  server: 'AbuseIPDB reported a server error.',
  timeout: 'The AbuseIPDB request timed out.',
  network: 'The AbuseIPDB request failed (network error).',
  malformed: 'AbuseIPDB returned a response that could not be validated; it was discarded.',
  unexpected: 'AbuseIPDB returned an unexpected HTTP status.',
}
const RETRYABLE = new Set<ErrKind>(['timeout', 'network', 'server'])

const txt = (v: unknown, max = 200): string | null => {
  if (typeof v !== 'string') return null
  const t = v.replace(/[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/g, ' ').replace(/[<>`]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)
  return t || null
}
const int = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) && Number.isInteger(v) ? v : null)
const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null)
const hdrNum = (h: Headers, k: string): number | null => { const v = h.get(k); const n = v == null || v === '' ? NaN : Number(v); return Number.isFinite(n) && n >= 0 ? n : null }

/** Validates the `data` object of a CHECK response. Returns null when a required field is missing or has the wrong type; optional fields that are absent stay null ("Unknown"). */
export function parseCheck(body: unknown, expectedIp: string): AbuseData | null {
  const d = (body as any)?.data
  if (!d || typeof d !== 'object' || Array.isArray(d)) return null
  const score = int(d.abuseConfidenceScore), reports = int(d.totalReports)
  if (score == null || score < 0 || score > 100 || reports == null || reports < 0) return null
  const ip = txt(d.ipAddress, 64)
  if (!ip) return null
  // The answer must be about the address that was asked about (compared as text; IPv6 case/compression is normalised by the caller on both sides)
  if (ip.toLowerCase() !== expectedIp.toLowerCase()) return null
  const cc = typeof d.countryCode === 'string' && /^[A-Za-z]{2}$/.test(d.countryCode) ? d.countryCode.toUpperCase() : null
  const lr = typeof d.lastReportedAt === 'string' && !Number.isNaN(Date.parse(d.lastReportedAt)) ? new Date(d.lastReportedAt).toISOString() : null
  const hostnames = Array.isArray(d.hostnames) ? d.hostnames.map((h: unknown) => txt(h, 253)).filter((h: string | null): h is string => !!h).slice(0, 10) : []
  const users = int(d.numDistinctUsers)
  return {
    ip, ip_version: d.ipVersion === 4 || d.ipVersion === 6 ? d.ipVersion : null, is_public: bool(d.isPublic),
    abuse_confidence_score: score, total_reports: reports, num_distinct_users: users != null && users >= 0 ? users : null,
    last_reported_at: lr, country_code: cc, isp: txt(d.isp), domain: txt(d.domain), usage_type: txt(d.usageType), hostnames,
    is_tor: bool(d.isTor), is_whitelisted: bool(d.isWhitelisted),
  }
}

export interface Deps { fetch?: typeof fetch; sleep?: (ms: number) => Promise<void>; random?: () => number }

/** Backoff for retry number `n` (0-based): 400 ms, 800 ms, 1.6 s ... plus up to 250 ms of jitter, capped at 5 s. */
export const backoffMs = (n: number, random: () => number = Math.random) => Math.min(5000, 400 * 2 ** n + Math.floor(random() * 250))

export async function checkIp(ip: string, cfg: Pick<IntelConfig, 'apiKey' | 'maxAgeDays' | 'timeoutMs' | 'maxRetries'>, deps: Deps = {}): Promise<Fetched> {
  const doFetch = deps.fetch ?? fetch, sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))), random = deps.random ?? Math.random
  const url = new URL(CHECK_PATH, ABUSEIPDB_ORIGIN)
  url.searchParams.set('ipAddress', ip)
  url.searchParams.set('maxAgeInDays', String(cfg.maxAgeDays))
  let last: Fetched = { ok: false, kind: 'unexpected', message: MESSAGE.unexpected, attempts: 0 }
  for (let attempt = 0; attempt <= cfg.maxRetries; attempt++) {
    last = await once(url, ip, cfg, doFetch, attempt + 1)
    if (last.ok || !RETRYABLE.has(last.kind) || attempt === cfg.maxRetries) return last
    await sleep(backoffMs(attempt, random))
  }
  return last
}

async function once(url: URL, ip: string, cfg: Pick<IntelConfig, 'apiKey' | 'timeoutMs'>, doFetch: typeof fetch, attempts: number): Promise<Fetched> {
  const fail = (kind: ErrKind, extra: { status?: number; retry_after_sec?: number; rate?: RateInfo } = {}): Fetched => ({ ok: false, kind, message: MESSAGE[kind], attempts, ...extra })
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), cfg.timeoutMs)
  try {
    const res = await doFetch(url, { method: 'GET', headers: { Key: cfg.apiKey, Accept: 'application/json' }, signal: ac.signal, redirect: 'error' })
    const rate: RateInfo = { limit: hdrNum(res.headers, 'x-ratelimit-limit'), remaining: hdrNum(res.headers, 'x-ratelimit-remaining'), reset_at: hdrNum(res.headers, 'x-ratelimit-reset') }
    if (res.status === 401) return fail('auth', { status: 401, rate })
    if (res.status === 403) return fail('forbidden', { status: 403, rate })
    if (res.status === 429) {
      const ra = hdrNum(res.headers, 'retry-after')
      const untilReset = rate.reset_at ? Math.max(0, rate.reset_at - Math.floor(Date.now() / 1000)) : null
      return fail('rate_limited', { status: 429, rate, retry_after_sec: Math.min(86_400, Math.max(1, Math.round(ra ?? untilReset ?? 3600))) })
    }
    if (res.status === 422 || res.status === 400) return fail('bad_request', { status: res.status, rate })
    if (res.status >= 500) return fail('server', { status: res.status, rate })
    if (res.status !== 200) return fail('unexpected', { status: res.status, rate })
    const len = hdrNum(res.headers, 'content-length')
    if (len != null && len > MAX_BODY) return fail('malformed', { status: 200, rate })
    const text = await res.text()
    if (text.length > MAX_BODY) return fail('malformed', { status: 200, rate })
    let json: unknown
    try { json = JSON.parse(text) } catch { return fail('malformed', { status: 200, rate }) }
    const data = parseCheck(json, ip)
    return data ? { ok: true, data, rate, attempts } : fail('malformed', { status: 200, rate })
  } catch (e) {
    return fail((e as Error)?.name === 'AbortError' || ac.signal.aborted ? 'timeout' : 'network')
  } finally { clearTimeout(timer) }
}
