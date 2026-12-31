// Delivery adapters. A job is "sent" only when the provider confirms: HTTP 2xx (Slack also requires its "ok" body) or an SMTP 250 from the relay. Redirects are
// never followed. Target URLs come from environment variables (Kubernetes Secrets), never from the browser or the database, and are checked against private ranges.
import dns from 'node:dns/promises'
import net from 'node:net'
import { createHmac } from 'node:crypto'
import { sendMail, mailConfigured } from '../auth/mailer.ts'
import { maskSecrets } from './policy.ts'
import { renderSlackIncident } from './incidentFormat.ts'
import { renderTiSlack, renderTiTeams, renderTiText, type TiPayload } from '../ti/render.ts'
import { renderDigestText, renderOpsSlack, renderOpsTeams, renderOpsText, renderSlack, renderTeams, renderText, renderUpdateSlack, renderUpdateText, normalizePayload, type DigestItem, type OpsPayload, type Payload, type UpdatePayload } from './payload.ts'

export type Kind = 'slack' | 'teams' | 'webhook' | 'email'
export interface Result { ok: boolean; status?: number; detail: string; retryAfterSec?: number }

/** Where each channel's secret lives. The value is read at send time; only the NAME is stored or shown. */
export const SECRET_ENV: Record<Kind, string> = { slack: 'NOTIFY_SLACK_WEBHOOK_URL', teams: 'NOTIFY_TEAMS_WEBHOOK_URL', webhook: 'NOTIFY_WEBHOOK_URL', email: 'NOTIFY_EMAIL_TO' }
export const isConfigured = (k: Kind) => (k === 'email' ? mailConfigured() && !!process.env.NOTIFY_EMAIL_TO : !!process.env[SECRET_ENV[k]])

const PRIVATE_V4 = [/^10\./, /^127\./, /^169\.254\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^0\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./]
export function isPrivateAddress(ip: string): boolean {
  if (net.isIPv4(ip)) return PRIVATE_V4.some((r) => r.test(ip))
  const l = ip.toLowerCase()
  return l === '::1' || l === '::' || l.startsWith('fe80:') || l.startsWith('fc') || l.startsWith('fd') || (l.startsWith('::ffff:') && isPrivateAddress(l.slice(7)))
}

export async function checkTarget(raw: string): Promise<URL> {
  let u: URL
  try { u = new URL(raw) } catch { throw new Error('the configured webhook URL is not a valid URL') }
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && process.env.NOTIFY_ALLOW_HTTP === '1')) throw new Error('webhook URLs must use https')
  if (u.username || u.password) throw new Error('webhook URLs must not embed credentials')
  if (process.env.NOTIFY_ALLOW_PRIVATE_TARGETS !== '1') {
    const addrs = net.isIP(u.hostname) ? [u.hostname] : (await dns.lookup(u.hostname, { all: true })).map((a) => a.address)
    if (!addrs.length || addrs.some(isPrivateAddress)) throw new Error('webhook target resolves to a private or local address (set NOTIFY_ALLOW_PRIVATE_TARGETS=1 to allow an internal relay)')
  }
  return u
}

async function post(kind: Kind, url: string, body: unknown, timeoutSec: number, headers: Record<string, string> = {}): Promise<Result> {
  const u = await checkTarget(url)
  const raw = JSON.stringify(body)
  const r = await fetch(u, { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/json', 'User-Agent': 'ndr-notifier/1', ...headers }, body: raw, signal: AbortSignal.timeout(timeoutSec * 1000) })
  const text = (await r.text().catch(() => '')).slice(0, 200)
  const ok = r.status >= 200 && r.status < 300 && (kind !== 'slack' || text.trim() === 'ok')
  const ra = Number(r.headers.get('retry-after'))
  return { ok, status: r.status, detail: ok ? `accepted by provider (HTTP ${r.status})` : `HTTP ${r.status}${r.status === 429 ? ' (rate limited by the provider)' : ''}: ${maskSecrets(text, [url])}`, ...(r.status === 429 && Number.isFinite(ra) && ra > 0 ? { retryAfterSec: ra } : {}) }
}

/** The incident layout is the default; NOTIFY_SLACK_FORMAT=standard selects the older compact layout. A render failure on one odd payload must not strand the alert: fall back to the compact layout, which is always available. */
function slackBody(p: Payload) {
  if (process.env.NOTIFY_SLACK_FORMAT !== 'standard') { try { return renderSlackIncident(p) } catch { /* fall through to the compact layout */ } }
  return renderSlack(p)
}

export interface Job { id: number; kind: 'alert' | 'digest' | 'escalation' | 'test' | 'analysis' | 'ops' | 'update' | 'ti'; payload: any }

export async function deliver(channel: Kind, job: Job, timeoutSec: number): Promise<Result> {
  const url = process.env[SECRET_ENV[channel]] ?? ''
  if (!isConfigured(channel)) return { ok: false, detail: `${SECRET_ENV[channel]} is not configured` }
  try {
    if (job.kind === 'ops' || job.kind === 'update' || job.kind === 'ti') return await deliverSimple(channel, job, url, timeoutSec)
    const p = normalizePayload(job.payload as Payload) as Payload & { items?: DigestItem[]; total?: number; hours?: number }
    const isDigest = job.kind === 'digest'
    const text = isDigest ? renderDigestText(p.items ?? [], p.total ?? 0, p.hours ?? 1) : renderText(p)
    if (channel === 'slack') return await post('slack', url, isDigest ? { text } : slackBody(p), timeoutSec)
    if (channel === 'teams') return await post('teams', url, isDigest ? { '@type': 'MessageCard', '@context': 'https://schema.org/extensions', summary: 'NDR alert digest', text: text.replace(/\n/g, '\n\n') } : renderTeams(p), timeoutSec)
    if (channel === 'webhook') {
      const body = isDigest ? { type: 'digest', ...p } : { type: job.kind, ...p }
      const sig: Record<string, string> = process.env.NOTIFY_WEBHOOK_SECRET ? { 'X-NDR-Signature': 'sha256=' + createHmac('sha256', process.env.NOTIFY_WEBHOOK_SECRET).update(JSON.stringify(body)).digest('hex') } : {}
      return await post('webhook', url, body, timeoutSec, { 'Idempotency-Key': `ndr-${job.id}`, ...sig })
    }
    const to = process.env.NOTIFY_EMAIL_TO!.split(',')[0].trim()
    await sendMail(to, isDigest ? 'NDR alert digest' : `${p.test ? '[TEST] ' : ''}[${p.severity.toUpperCase()}] ${p.category.replace(/_/g, ' ')}`, text)
    return { ok: true, detail: 'accepted by the SMTP relay (this is not proof of mailbox delivery)' }
  } catch (e) {
    return { ok: false, detail: maskSecrets((e as Error).message, [url, process.env.NOTIFY_WEBHOOK_SECRET ?? '', process.env.SMTP_PASSWORD ?? '']) }
  }
}

/** Operational notices and analyst updates: short messages with their own renderers; the same provider-confirmation rules as alerts apply. */
async function deliverSimple(channel: Kind, job: Job, url: string, timeoutSec: number): Promise<Result> {
  const isOps = job.kind === 'ops', isTi = job.kind === 'ti'
  const p = job.payload as any   // the three payload shapes share only some fields; each renderer takes its own type
  const text = isTi ? renderTiText(p) : isOps ? renderOpsText(p) : renderUpdateText(p)
  const subject = isTi ? `NDR CSIRT-Fin [${String(p.severity).toUpperCase()}] ${String(p.title).slice(0, 120)}` : isOps ? `NDR OPERATIONS: ${p.title}` : 'NDR alert update'
  if (channel === 'slack') return post('slack', url, isTi ? renderTiSlack(p) : isOps ? renderOpsSlack(p) : renderUpdateSlack(p), timeoutSec)
  if (channel === 'teams') return post('teams', url, isTi ? renderTiTeams(p) : isOps ? renderOpsTeams(p) : { '@type': 'MessageCard', '@context': 'https://schema.org/extensions', summary: 'NDR update', text: text.replace(/\n/g, '\n\n') }, timeoutSec)
  if (channel === 'webhook') {
    const body = { type: job.kind, ...p }
    const sig: Record<string, string> = process.env.NOTIFY_WEBHOOK_SECRET ? { 'X-NDR-Signature': 'sha256=' + createHmac('sha256', process.env.NOTIFY_WEBHOOK_SECRET).update(JSON.stringify(body)).digest('hex') } : {}
    return post('webhook', url, body, timeoutSec, { 'Idempotency-Key': `ndr-${job.id}`, ...sig })
  }
  await sendMail(process.env.NOTIFY_EMAIL_TO!.split(',')[0].trim(), subject, text)
  return { ok: true, detail: 'accepted by the SMTP relay (this is not proof of mailbox delivery)' }
}
