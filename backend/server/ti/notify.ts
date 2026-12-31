// Notifications for the module, through the platform's EXISTING durable outbox and channels (Slack, Teams, webhook, e-mail): same retries, same provider confirmation, same
// "sent only when the provider says so". Which findings page an analyst is a pure decision (shouldNotify), unit-tested; a per-hour cap keeps a noisy day from burying the channel.
import { all, get, now } from '../auth/db.ts'
import { loadIndex } from '../inventory/store.ts'
import { reputationFor } from '../intel/service.ts'
import { buildDetectionAlert, buildHostAlert } from './alertText.ts'
import { sevRank } from '../notify/policy.ts'
import * as store from '../notify/store.ts'
import { buildTiPayload, type TiAlert, type TiEvent, type TiPayload } from './render.ts'
import { getDetection, getState, markNotified, setState } from './detStore.ts'
import { alertAi } from './ai.ts'

export interface TiNotifySettings { enabled: boolean; min_ioc: string; min_outbound: string; min_other: string; max_per_hour: number }
export const DEFAULT_NOTIFY: TiNotifySettings = { enabled: true, min_ioc: 'high', min_outbound: 'medium', min_other: 'high', max_per_hour: 20 }
export const publicUrl = () => (process.env.PUBLIC_URL ?? 'http://localhost:8180').replace(/\/$/, '')

export async function notifySettings(): Promise<TiNotifySettings> { return { ...DEFAULT_NOTIFY, ...((await getState<Partial<TiNotifySettings>>('notify')) ?? {}) } }

export interface Notifiable { rule: string; category: string; severity: string; confidence: string; status: string; direction: string | null; action: string | null }
/** Which kind of message (if any) a finding earns. Informational findings, false positives and resolved findings never page. A low-confidence file-name match never pages. */
export function shouldNotify(d: Notifiable, s: TiNotifySettings): TiEvent | null {
  if (!s.enabled || d.severity === 'informational' || d.status === 'false_positive' || d.status === 'resolved') return null
  const at = (min: string) => sevRank(d.severity) >= sevRank(min)
  if (d.category === 'ioc_match') return d.confidence === 'exact_indicator' && at(s.min_ioc) ? 'ioc_match' : null
  if (d.rule === 'c2_beacon_port') return at('high') ? 'beaconing' : null
  if (d.category === 'correlation') return at('high') ? 'correlation' : null
  if (d.category === 'outbound' || d.category === 'behavior') return at(s.min_outbound) ? 'suspicious_outbound' : null
  if (d.category === 'api_abuse') return at(s.min_other) ? 'suspicious_outbound' : null
  return null
}

const where = (e: TiEvent, host: string | null) => (e === 'ioc_match' ? '/ti/matches' : e === 'beaconing' ? '/ti/c2' : e === 'suspicious_outbound' ? '/ti/outbound' : e === 'correlation' || e === 'high_risk_host' ? (host ? `/ti/hosts/${encodeURIComponent(host)}` : '/ti/hosts') : e === 'enforcement_requested' || e === 'website_impact' || e === 'health_failed' ? '/ti/safety' : '/ti/audit')

/** Queues one job per eligible channel. Returns the number queued and how many were held back by the hourly cap. */
export async function sendTi(args: { dedupe: string; event: TiEvent; severity: string; title: string; summary: string; facts: [string, string][]; advisories?: string[]; host?: string | null; note?: string; bypassCap?: boolean; alert?: TiAlert }): Promise<{ queued: number; held_back: number }> {
  const s = await notifySettings()
  const channels = (await store.listChannels()).filter((c) => c.enabled && c.configured && sevRank(args.severity) >= sevRank(c.min_severity))
  if (!channels.length) return { queued: 0, held_back: 0 }
  const settings = await store.getSettings()
  let queued = 0, held = 0
  for (const c of channels) {
    const sent = (await get<{ n: number }>("SELECT count(*) AS n FROM notif_outbox WHERE channel_id = ? AND kind = 'ti' AND created_at > ? AND status <> 'cancelled'", c.id, now() - 3600))!.n
    if (!args.bypassCap && sent >= s.max_per_hour) {
      held++
      const bucket = Math.floor(now() / 3600)
      const payload = buildTiPayload({ event: 'rate_limited', severity: 'medium', title: 'Notification limit reached', summary: `${s.max_per_hour} CSIRT-Fin messages were sent to this channel in the last hour; further findings are held back from the channel. Nothing is lost: every finding is on the CSIRT-Fin pages.`, facts: [['Limit per hour', String(s.max_per_hour)]], link: `${publicUrl()}/ti/matches`, advisories: [] })
      queued += await store.enqueue([{ dedupe: `ti:ratelimit:${c.id}:${bucket}`, kind: 'ti', channel: c.id, severity: 'medium', payload }], settings.delivery.max_attempts)
      continue
    }
    const payload: TiPayload = buildTiPayload({ event: args.event, severity: args.severity, title: args.title, summary: args.summary, facts: args.facts, advisories: args.advisories ?? [], link: `${publicUrl()}${where(args.event, args.host ?? null)}`, note: args.note, alert: args.alert })
    queued += await store.enqueue([{ dedupe: `${args.dedupe}:${c.id}`, kind: 'ti', channel: c.id, severity: args.severity, payload }], settings.delivery.max_attempts)
  }
  return { queued, held_back: held }
}

const pretty = (s: string) => s.replace(/_/g, ' ')
/** The analyst-template alert for one finding. Every fact comes from the finding's own evidence, the inventory and the cached reputation. */
export async function notifyDetection(d: any, ev: TiEvent, opts: { followup?: boolean } = {}): Promise<{ queued: number; held_back: number }> {
  const ix = await loadIndex().catch(() => null)
  const a = d.host_ip && ix ? ix.byIp.get(d.host_ip)?.find((x) => x.kind === 'host')?.asset : undefined
  const host = a ? { name: a.name, hostname: a.hostname, env: a.environment, criticality: a.criticality, role: a.role, public_ips: a.ips.filter((i) => i.scope === 'public').map((i) => i.ip), private_ips: a.ips.filter((i) => i.scope === 'private').map((i) => i.ip) } : d.host_name ? { name: d.host_name, env: d.host_env, criticality: d.host_criticality } : null
  const others = d.peer_ip ? await all<any>('SELECT DISTINCT host_ip, host_name FROM ti_detections WHERE peer_ip = ? AND host_ip IS NOT NULL AND host_ip <> ? AND last_seen >= ? LIMIT 10', d.peer_ip, d.host_ip ?? '', now() - 86400) : []
  const ind = d.ioc_id ? await get<any>("SELECT classification, review_status, COALESCE((SELECT array_agg(DISTINCT source_id) FROM ti_ioc_sources WHERE ioc_id = ti_iocs.id), '{}') AS sources FROM ti_iocs WHERE id = ?", d.ioc_id) : null
  const reputation = d.peer_ip ? await reputationFor(d.peer_ip) : undefined
  const ai = await alertAi(d)   // queues the AI analysis (when the AI layer is on) and reports its state; the alert never waits for the model
  const alert = buildDetectionAlert({ ai, followup: opts.followup, d, host: host as any, others: others.map((o: any) => ({ host_ip: o.host_ip, name: o.host_name })), reputation, indicator: ind ? { classification: ind.classification, review_status: ind.review_status, sources: ind.sources } : null, link: `${publicUrl()}${where(ev, d.host_ip)}` })
  const res = await sendTi({ dedupe: `ti:det:${d.id}:${sevRank(d.severity)}${opts.followup ? ':ai' : ''}`, event: ev, severity: d.severity, title: `${pretty(d.rule)} on ${d.host_name ?? d.host_ip ?? d.peer_ip ?? 'the network'}`, summary: String(d.evidence?.verdict ?? d.evidence?.severity_basis ?? pretty(d.rule)), facts: [], advisories: d.advisories ?? [], host: d.host_ip, alert })
  if (res.queued && !opts.followup) await markNotified(d.id)
  return res
}

/** Sent by the AI worker when an analysis that was queued by an alert finishes: the same alert again, now with the AI section. Only for findings that were announced, and only while they still deserve a message. */
export async function followupDetection(id: number): Promise<{ queued: number; held_back: number }> {
  const none = { queued: 0, held_back: 0 }
  const d = await getDetection(id)
  if (!d || !d.notified_at) return none
  const ev = shouldNotify({ rule: d.rule, category: d.category, severity: d.severity, confidence: d.confidence, status: d.status, direction: d.direction, action: d.action }, await notifySettings())
  return ev ? notifyDetection(d, ev, { followup: true }) : none
}

/** The analyst-template alert for a host (HIGH RISK classification or an analyst verdict). */
export async function hostAlertFor(ip: string, c: { level: string; label: string; meaning: string; evidence: string[]; analyst?: { by: string | null; at: number | null; basis: string | null } | null }, findings: any[]): Promise<TiAlert> {
  const ix = await loadIndex().catch(() => null)
  const a = ix?.byIp.get(ip)?.find((x) => x.kind === 'host')?.asset
  const host = a ? { name: a.name, hostname: a.hostname, env: a.environment, criticality: a.criticality, role: a.role, public_ips: a.ips.filter((i) => i.scope === 'public').map((i) => i.ip), private_ips: a.ips.filter((i) => i.scope === 'private').map((i) => i.ip) } : null
  return buildHostAlert({ ip, host: host as any, classification: c, findings, link: `${publicUrl()}/ti/hosts/${encodeURIComponent(ip)}` })
}
