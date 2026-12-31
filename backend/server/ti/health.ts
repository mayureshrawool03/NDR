// Website and API health checks around a firewall change. A check is an HTTP(S) request with an expected status, a latency limit and a timeout, or a TCP connect to an upstream
// dependency. Results are stored so a change can be compared before and after. evaluateRollback() is PURE: it decides whether a failure after a change justifies a rollback, and it
// deliberately refuses to blame a rule for a failure that was already there, that is transient, or that the rule could not have caused.
import dns from 'node:dns/promises'
import net from 'node:net'
import { all, get, now, run } from '../auth/db.ts'
import { ApiError } from '../ch.ts'

export interface HealthTarget { id: string; name: string; kind: 'http' | 'tcp'; url: string | null; host: string | null; port: number | null; method: string; expected_codes: number[]; max_latency_ms: number; critical: boolean; enabled: boolean }
export interface CheckResult { target_id: string; target_name: string; kind: 'http' | 'tcp'; critical: boolean; ok: boolean; status_code: number | null; latency_ms: number | null; error: string | null; reasons: string[]; at: number }
export interface Summary { at: number; healthy: boolean; degraded: boolean; total: number; failed: CheckResult[]; results: CheckResult[]; configured: boolean }

const ID = /^[a-z0-9][a-z0-9_-]{1,40}$/
const METHODS = ['GET', 'HEAD']

export function validateTarget(b: any): Omit<HealthTarget, 'enabled'> & { enabled: boolean } {
  const bad = (m: string): never => { throw new ApiError('bad_request', m, 400) }
  const id = String(b?.id ?? '').trim().toLowerCase(), name = String(b?.name ?? '').trim().slice(0, 100)
  if (!ID.test(id)) bad('id must be 2-41 characters: lowercase letters, digits, - and _')
  if (!name) bad('a name is required')
  const kind = b?.kind === 'tcp' ? 'tcp' : 'http'
  const lat = Math.floor(Number(b?.max_latency_ms ?? 3000)); if (!(lat >= 50 && lat <= 60000)) bad('max_latency_ms must be 50 to 60000')
  const base = { id, name, enabled: b?.enabled !== false, critical: b?.critical !== false, max_latency_ms: lat }
  if (kind === 'tcp') {
    const host = String(b?.host ?? '').trim(), port = Math.floor(Number(b?.port))
    if (!host || host.length > 253 || !/^[A-Za-z0-9.:-]+$/.test(host)) bad('a valid host is required')
    if (!(port >= 1 && port <= 65535)) bad('port must be 1-65535')
    guardHost(host)
    return { ...base, kind, url: null, host, port, method: 'GET', expected_codes: [200] }
  }
  let u: URL
  try { u = new URL(String(b?.url ?? '')) } catch { return bad('url must be a full http:// or https:// URL') }
  if (!['http:', 'https:'].includes(u.protocol)) bad('only http and https URLs are allowed')
  if (u.username || u.password) bad('the URL must not contain credentials')
  guardHost(u.hostname)
  const method = String(b?.method ?? 'GET').toUpperCase(); if (!METHODS.includes(method)) bad('method must be GET or HEAD')
  const codes = (Array.isArray(b?.expected_codes) && b.expected_codes.length ? b.expected_codes : [200]).map(Number)
  if (codes.length > 10 || codes.some((c: number) => !Number.isInteger(c) || c < 100 || c > 599)) bad('expected_codes must be up to 10 HTTP status codes')
  return { ...base, kind, url: u.toString().slice(0, 500), host: null, port: null, method, expected_codes: [...new Set<number>(codes)] }
}
/** A health target is the operator's own site, so private addresses are allowed; metadata, link-local and (unless a test enables it) loopback addresses are not. */
function guardHost(h: string) {
  const host = h.replace(/^\[|\]$/g, '').toLowerCase()
  if (/^169\.254\./.test(host) || host === 'metadata.google.internal' || /^fe80:/.test(host)) throw new ApiError('bad_request', 'link-local and cloud-metadata addresses cannot be health targets', 400)
  if ((host === 'localhost' || /^127\./.test(host) || host === '::1') && process.env.TI_HEALTH_ALLOW_LOOPBACK !== '1') throw new ApiError('bad_request', 'loopback addresses cannot be health targets', 400)
}

export async function listTargets(): Promise<HealthTarget[]> { return all<HealthTarget>('SELECT id, name, kind, url, host, port, method, expected_codes, max_latency_ms, critical, enabled FROM ti_health_targets ORDER BY name') }
export async function saveTarget(t: HealthTarget, actor: string) {
  await run(`INSERT INTO ti_health_targets (id, name, kind, url, host, port, method, expected_codes, max_latency_ms, critical, enabled, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind, url = EXCLUDED.url, host = EXCLUDED.host, port = EXCLUDED.port, method = EXCLUDED.method, expected_codes = EXCLUDED.expected_codes, max_latency_ms = EXCLUDED.max_latency_ms, critical = EXCLUDED.critical, enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
  t.id, t.name, t.kind, t.url, t.host, t.port, t.method, t.expected_codes, t.max_latency_ms, t.critical, t.enabled, actor, now())
}
export const deleteTarget = (id: string) => run('DELETE FROM ti_health_targets WHERE id = ?', id)

/** Refuses a host whose NAME resolves to a link-local or metadata address (a DNS name must not be a way around the literal-address check). Returns the reason, or null when fine. */
async function unsafeResolution(host: string): Promise<string | null> {
  const h = host.replace(/^\[|\]$/g, '')
  try {
    const addrs = net.isIP(h) ? [h] : (await dns.lookup(h, { all: true })).map((a) => a.address)
    const bad = addrs.find((a) => /^169\.254\./.test(a) || /^fe80:/i.test(a) || (process.env.TI_HEALTH_ALLOW_LOOPBACK !== '1' && (/^127\./.test(a) || a === '::1')))
    return bad ? `refused: ${host} resolves to ${bad}, a link-local or loopback address` : null
  } catch { return null }     // an unresolvable name fails in the probe itself, with its own message
}

/** One probe. Never throws: a failure is a result. Redirects are NOT followed (a 301 is judged against the expected codes). */
export async function probe(t: HealthTarget, timeoutMs = 10_000): Promise<CheckResult> {
  const at = now(), base = { target_id: t.id, target_name: t.name, kind: t.kind, critical: t.critical, at }
  const t0 = Date.now()
  const blocked = await unsafeResolution(t.kind === 'tcp' ? t.host! : new URL(t.url!).hostname)
  if (blocked) return { ...base, ok: false, status_code: null, latency_ms: 0, error: blocked, reasons: [blocked] }
  if (t.kind === 'tcp') {
    return new Promise<CheckResult>((resolve) => {
      const s = net.connect({ host: t.host!, port: t.port!, timeout: timeoutMs })
      const done = (ok: boolean, error: string | null) => { s.destroy(); const ms = Date.now() - t0; const reasons: string[] = []; if (!ok) reasons.push(error ?? 'connection failed'); else if (ms > t.max_latency_ms) reasons.push(`connected in ${ms} ms (limit ${t.max_latency_ms} ms)`); resolve({ ...base, ok: ok && ms <= t.max_latency_ms, status_code: null, latency_ms: ms, error, reasons }) }
      s.once('connect', () => done(true, null)); s.once('timeout', () => done(false, `no connection within ${Math.round(timeoutMs / 1000)} s`)); s.once('error', (e) => done(false, e.message.slice(0, 120)))
    })
  }
  try {
    const r = await fetch(t.url!, { method: t.method, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs), headers: { 'User-Agent': 'ndr-health-check/1', Accept: '*/*' } })
    await r.arrayBuffer().then((b) => b.byteLength).catch(() => 0)    // finish the response so latency covers the body, but never keep it
    const ms = Date.now() - t0, reasons: string[] = []
    if (!t.expected_codes.includes(r.status)) reasons.push(`HTTP ${r.status}, expected ${t.expected_codes.join('/')}`)
    if (ms > t.max_latency_ms) reasons.push(`responded in ${ms} ms (limit ${t.max_latency_ms} ms)`)
    return { ...base, ok: reasons.length === 0, status_code: r.status, latency_ms: ms, error: null, reasons }
  } catch (e) {
    const n = (e as Error).name, c = (e as any)?.cause?.code ?? (e as any)?.code
    const msg = n === 'TimeoutError' || n === 'AbortError' ? `no response within ${Math.round(timeoutMs / 1000)} s` : `${c ?? 'request failed'}: ${(e as Error).message.slice(0, 100)}`
    return { ...base, ok: false, status_code: null, latency_ms: Date.now() - t0, error: msg, reasons: [msg] }
  }
}

export function summarize(results: CheckResult[], configured = true): Summary {
  const failed = results.filter((r) => !r.ok), critFailed = failed.filter((r) => r.critical)
  return { at: now(), healthy: configured && critFailed.length === 0, degraded: configured && critFailed.length === 0 && failed.length > 0, total: results.length, failed, results, configured: configured && results.length > 0 }
}

/** Runs every enabled target (bounded parallelism) and stores the results. With no enabled target the summary says NOT CONFIGURED: that is unknown health, never "healthy". */
export async function runChecks(phase: 'pre' | 'post' | 'manual', requestId: string | null, timeoutMs = 10_000): Promise<Summary> {
  const targets = (await listTargets()).filter((t) => t.enabled)
  if (!targets.length) return { at: now(), healthy: false, degraded: false, total: 0, failed: [], results: [], configured: false }
  const results: CheckResult[] = []
  for (let i = 0; i < targets.length; i += 6) results.push(...(await Promise.all(targets.slice(i, i + 6).map((t) => probe(t, timeoutMs)))))
  for (const r of results) await run('INSERT INTO ti_health_checks (ts, request_id, phase, target_id, target_name, ok, status_code, latency_ms, error, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)', r.at, requestId, phase, r.target_id, r.target_name, r.ok, r.status_code, r.latency_ms, r.error, JSON.stringify({ reasons: r.reasons, critical: r.critical, kind: r.kind }))
  return summarize(results)
}
export const recentChecks = (limit = 100) => all<any>('SELECT ts, request_id, phase, target_id, target_name, ok, status_code, latency_ms, error, detail FROM ti_health_checks ORDER BY id DESC LIMIT ?', Math.min(500, limit))

// ---------------------------------------------------------------- rollback decision (pure)
export type RollbackDecision = 'healthy' | 'watch' | 'cannot_assess' | 'not_attributable' | 'unlikely_related' | 'degraded_only' | 'rollback_recommended'
export interface RollbackInput { pre: Summary | null; post: Summary[]; consecutive: number; deniedSinceChange: number | null }
export interface RollbackVerdict { decision: RollbackDecision; recommended: boolean; reason: string; newly_failing: string[]; already_failing: string[]; consecutive_failures: number }

/**
 * Decides, from evidence, whether a rollback is justified. The point is NOT to roll back every rule after every failed check:
 *   - no health targets configured: cannot assess (and says so);
 *   - the same target was already failing BEFORE the change: the change is not the cause of that failure;
 *   - fewer than `consecutive` failing checks in a row: transient, keep watching;
 *   - the blocked address saw no refused traffic since the change: the rule could not have caused this;
 *   - only non-critical targets newly failing: degraded, rollback is optional;
 *   - otherwise a CRITICAL target newly failed on consecutive checks while the rule is refusing traffic: rollback is recommended (a person still carries it out).
 */
export function evaluateRollback(x: RollbackInput): RollbackVerdict {
  const none = (decision: RollbackDecision, reason: string, extra: Partial<RollbackVerdict> = {}): RollbackVerdict => ({ decision, recommended: false, reason, newly_failing: [], already_failing: [], consecutive_failures: 0, ...extra })
  if (!x.post.length) return none('watch', 'No post-change check has been recorded yet.')
  const last = x.post[x.post.length - 1]
  if (!last.configured) return none('cannot_assess', 'No website health checks are configured, so the effect of the change cannot be measured. Configure them before the next change.')
  if (last.healthy && !last.degraded) return none('healthy', 'Every health check passed after the change.')
  const preFailed = new Set((x.pre?.failed ?? []).map((r) => r.target_id))
  const failedNow = last.failed
  const already = failedNow.filter((r) => preFailed.has(r.target_id)).map((r) => r.target_name)
  const newly = failedNow.filter((r) => !preFailed.has(r.target_id))
  if (!newly.length) return none('not_attributable', `${already.join(', ')} was already failing before the change, so this failure is not attributable to it. Investigate separately.`, { already_failing: already })
  let streak = 0
  for (let i = x.post.length - 1; i >= 0; i--) { const s = x.post[i]; if (newly.some((n) => s.failed.some((f) => f.target_id === n.target_id))) streak++; else break }
  const names = newly.map((r) => r.target_name)
  if (streak < x.consecutive) return none('watch', `${names.join(', ')} failed ${streak} check(s) in a row; ${x.consecutive} are needed before a rollback is considered. Re-checking.`, { newly_failing: names, already_failing: already, consecutive_failures: streak })
  if (x.deniedSinceChange === 0) return none('unlikely_related', `${names.join(', ')} is failing, but the firewall has refused no traffic involving the blocked address since the change, so the rule is unlikely to be the cause. Look for another cause before rolling back.`, { newly_failing: names, already_failing: already, consecutive_failures: streak })
  if (!newly.some((r) => r.critical)) return none('degraded_only', `${names.join(', ')} (not critical) is failing after the change. The service is degraded, not down; a rollback is optional.`, { newly_failing: names, already_failing: already, consecutive_failures: streak })
  return { decision: 'rollback_recommended', recommended: true, reason: `${names.join(', ')} (critical) was healthy before the change and has failed ${streak} consecutive check(s) since${x.deniedSinceChange ? `; the rule has refused ${x.deniedSinceChange} session(s)` : ''}. Rolling back the rule is recommended; a person must do it.`, newly_failing: names, already_failing: already, consecutive_failures: streak }
}
