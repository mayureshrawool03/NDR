// Pure notification policy: who gets told about an alert, when, and how failures back off. No I/O, so it is unit-tested without a database.
export const SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'] as const
export type Severity = (typeof SEVERITIES)[number]
export const sevRank = (s: string) => Math.max(0, SEVERITIES.indexOf(s as Severity))
export const isSeverity = (s: unknown): s is Severity => typeof s === 'string' && (SEVERITIES as readonly string[]).includes(s)
export const ALERT_STATUSES = ['new', 'acknowledged', 'investigating', 'resolved', 'false_positive'] as const
export type AlertStatus = (typeof ALERT_STATUSES)[number]

export interface Route { mode: 'immediate' | 'digest' | 'none'; channels: string[]; digest_minutes?: number; escalate_after_min?: number }
/** A policy override: when an alert matches, it is routed by this rule instead of by its severity alone. First match wins. Overrides are immediate-or-none only
 *  (digests stay severity-based), and "none" is recorded on the alert as a visible decision, never a silent drop. */
export interface Override {
  name: string
  match: { categories?: string[]; directions?: string[]; environments?: string[]; assets?: string[] }
  mode: 'immediate' | 'none'
  min_severity?: Severity          // for mode immediate: notify when the alert is at least this severe (even if the default route for its severity is a digest)
  channels?: string[]
}
export interface Settings {
  routing: Record<Severity, Route>
  overrides: Override[]
  environments: Record<string, string[]>   // environment name -> list of IPs / CIDRs (used by overrides; no environment is inferred from names)
  updates: { on_resolve: boolean; on_assign: boolean; channels: string[] }   // short follow-up messages when an analyst resolves or assigns an alert
  throttle: { max_immediate_per_channel_per_hour: number }
  delivery: { max_attempts: number; base_delay_sec: number; max_delay_sec: number; timeout_sec: number }
  escalation: { channels: string[] }
  max_age_min: number            // never notify about a detection whose first_seen is older than this (after downtime, no storm of stale alerts)
}

export const DEFAULT_SETTINGS: Settings = {
  routing: {
    critical: { mode: 'immediate', channels: ['*'], escalate_after_min: 15 },
    high: { mode: 'immediate', channels: ['*'] },
    medium: { mode: 'digest', channels: ['*'], digest_minutes: 60 },
    low: { mode: 'digest', channels: [], digest_minutes: 1440 },      // in-app and searchable by default; a channel can be added by an administrator
    informational: { mode: 'none', channels: [] },
  },
  overrides: [],
  environments: {},
  updates: { on_resolve: false, on_assign: false, channels: ['*'] },
  throttle: { max_immediate_per_channel_per_hour: 30 },
  delivery: { max_attempts: 6, base_delay_sec: 30, max_delay_sec: 3600, timeout_sec: 10 },
  escalation: { channels: ['*'] },
  max_age_min: 180,
}

export interface Channel { id: string; kind: 'slack' | 'teams' | 'webhook' | 'email'; name: string; enabled: boolean; configured: boolean; min_severity: Severity }
export interface AlertLite { id: string; severity: string; status: string; suppressed?: boolean; first_seen: number; category?: string; direction?: string; asset?: string; src_ip?: string; dst_ip?: string }
export interface Plan { channel: string; mode: 'immediate' | 'digest'; dedupe: string }

/** Channel ids that apply to a severity under the routing rule. A channel must be enabled, configured (its secret exists) and its own minimum severity must be met. */
export function channelsFor(sev: Severity, s: Settings, channels: Channel[]): Channel[] {
  const route = s.routing[sev]
  if (!route || route.mode === 'none') return []
  return channels.filter((c) => c.enabled && c.configured && sevRank(sev) >= sevRank(c.min_severity) && (route.channels.includes('*') || route.channels.includes(c.id)))
}

// ---- address matching for overrides (IPv4 CIDR and exact addresses; no hostnames, nothing is resolved)
const v4 = (ip: string): number | null => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip); if (!m) return null; const p = m.slice(1).map(Number); return p.some((x) => x > 255) ? null : ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0 }
export function inCidr(ip: string, cidr: string): boolean {
  if (!cidr.includes('/')) return ip === cidr
  const [base, bitsRaw] = cidr.split('/'), bits = Number(bitsRaw), a = v4(ip), b = v4(base)
  if (a == null || b == null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0
  return ((a & mask) >>> 0) === ((b & mask) >>> 0)
}
const addrsOf = (a: AlertLite) => [a.asset, a.src_ip, a.dst_ip].filter((x): x is string => !!x)

/** Does an override apply to this alert? Every listed criterion must match (AND); an empty criterion is ignored; an override with no criteria matches nothing. */
export function overrideMatches(o: Override, a: AlertLite, envs: Settings['environments']): boolean {
  const m = o.match ?? {}
  const crit = [m.categories?.length, m.directions?.length, m.environments?.length, m.assets?.length].filter(Boolean).length
  if (!crit) return false
  if (m.categories?.length && !m.categories.includes(a.category ?? '')) return false
  if (m.directions?.length && !m.directions.includes(a.direction ?? '')) return false
  const addrs = addrsOf(a)
  if (m.assets?.length && !addrs.some((ip) => m.assets!.some((c) => inCidr(ip, c)))) return false
  if (m.environments?.length && !addrs.some((ip) => m.environments!.some((e) => (envs[e] ?? []).some((c) => inCidr(ip, c))))) return false
  return true
}

export interface Decision { plans: Plan[]; reason: string; override?: string }

/** What to enqueue now for an alert, and WHY (or why not). Immediate routes yield one job per channel, keyed by (alert, channel, severity): the same alert at the same severity
 *  can never be notified twice, however many scoring runs repeat it, while an increase in severity is a new key and notifies again. Digest routes enqueue nothing here.
 *  `reason` is stored on the alert whenever nothing is sent, so a qualifying alert is never dropped silently. */
export function explain(a: AlertLite, s: Settings, channels: Channel[], nowSec: number): Decision {
  if (!isSeverity(a.severity)) return { plans: [], reason: `unknown severity "${a.severity}"` }
  if (a.suppressed) return { plans: [], reason: 'suppressed by an analyst false-positive or benign disposition (scoped and expiring); kept and searchable, not sent' }
  if (a.status !== 'new') return { plans: [], reason: `alert status is ${a.status}, not new` }
  if (nowSec - a.first_seen > s.max_age_min * 60) return { plans: [], reason: `first seen more than ${s.max_age_min} min ago: not sent, so a restart after downtime does not produce a storm of stale alerts` }
  const ov = (s.overrides ?? []).find((o) => overrideMatches(o, a, s.environments ?? {}))
  let route = s.routing[a.severity]
  let viaOverride: string | undefined
  if (ov) {
    viaOverride = ov.name
    if (ov.mode === 'none') return { plans: [], reason: `policy override "${ov.name}" suppresses notifications for this category/asset`, override: ov.name }
    if (ov.min_severity && sevRank(a.severity) < sevRank(ov.min_severity)) return { plans: [], reason: `policy override "${ov.name}" requires at least ${ov.min_severity}`, override: ov.name }
    route = { mode: 'immediate', channels: ov.channels?.length ? ov.channels : route.channels.length ? route.channels : ['*'] }
  }
  if (route.mode === 'none') return { plans: [], reason: `routing for ${a.severity} is "none": shown in-app and searchable, never sent` }
  if (route.mode === 'digest') return { plans: [], reason: `routing for ${a.severity} is a digest (every ${route.digest_minutes ?? 60} min)` }
  const targets = channels.filter((c) => c.enabled && c.configured && sevRank(a.severity) >= sevRank(c.min_severity) && (route.channels.includes('*') || route.channels.includes(c.id)))
  if (!targets.length) return { plans: [], reason: 'no channel is enabled and configured for this severity: visible in-app only', override: viaOverride }
  return { plans: targets.map((c) => ({ channel: c.id, mode: 'immediate' as const, dedupe: `a:${a.id}:${c.id}:${a.severity}` })), reason: viaOverride ? `immediate via override "${viaOverride}"` : 'immediate', override: viaOverride }
}
export const plan = (a: AlertLite, s: Settings, channels: Channel[], nowSec: number): Plan[] => explain(a, s, channels, nowSec).plans

/** Exponential backoff with +-20% jitter; `rand` in [0,1) is injectable for tests. Attempt numbering starts at 1 (the delay after the first failure). */
export function backoffSec(attempt: number, d: Settings['delivery'], rand: () => number = Math.random): number {
  const base = Math.min(d.max_delay_sec, d.base_delay_sec * 2 ** Math.max(0, attempt - 1))
  return Math.max(1, Math.round(base * (0.8 + 0.4 * rand())))
}

export function shouldEscalate(a: { severity: string; status: string; notified_at: number | null; escalated: boolean }, s: Settings, nowSec: number): boolean {
  if (a.escalated || a.status !== 'new' || a.notified_at == null || !isSeverity(a.severity)) return false
  const after = s.routing[a.severity].escalate_after_min
  return !!after && nowSec - a.notified_at >= after * 60
}

export const isAddrOrCidr = (t: string) => { const [b, bits] = t.split('/'); if (v4(b) == null) return false; return bits === undefined || (/^\d{1,2}$/.test(bits) && Number(bits) <= 32) }

/** Validates an administrator's settings update; returns the cleaned object or throws with a message. Unknown keys are dropped. */
export function validateSettings(input: any, channelIds: string[]): Settings {
  const bad = (m: string): never => { throw new Error(m) }
  const out: Settings = structuredClone(DEFAULT_SETTINGS)
  const num = (v: unknown, lo: number, hi: number, what: string) => { const n = Number(v); if (!Number.isFinite(n) || n < lo || n > hi) bad(`${what} must be between ${lo} and ${hi}`); return Math.round(n) }
  const chans = (v: unknown, what: string) => { if (!Array.isArray(v) || v.length > 20) bad(`${what} must be a list`); for (const c of v as unknown[]) if (c !== '*' && !channelIds.includes(String(c))) bad(`${what}: unknown channel ${String(c).slice(0, 40)}`); return (v as unknown[]).map(String) }
  for (const sev of SEVERITIES) {
    const r = input?.routing?.[sev]
    if (!r) { if (input?.routing) bad(`routing.${sev} is missing`); continue }
    if (!['immediate', 'digest', 'none'].includes(r.mode)) bad(`routing.${sev}.mode is invalid`)
    out.routing[sev] = { mode: r.mode, channels: chans(r.channels ?? [], `routing.${sev}.channels`) }
    if (r.mode === 'digest') out.routing[sev].digest_minutes = num(r.digest_minutes ?? 60, 5, 10080, `routing.${sev}.digest_minutes`)
    if (r.escalate_after_min != null) out.routing[sev].escalate_after_min = num(r.escalate_after_min, 1, 1440, `routing.${sev}.escalate_after_min`)
  }
  if (input?.environments != null) {
    if (typeof input.environments !== 'object' || Array.isArray(input.environments)) bad('environments must be an object')
    const envs: Record<string, string[]> = {}
    const entries = Object.entries(input.environments as Record<string, unknown>)
    if (entries.length > 20) bad('at most 20 environments')
    for (const [name, list] of entries) {
      if (!/^[A-Za-z0-9_-]{1,32}$/.test(name)) bad(`environment name "${name.slice(0, 40)}" is invalid`)
      if (!Array.isArray(list) || list.length > 200) bad(`environment ${name} must be a list of up to 200 addresses`)
      envs[name] = (list as unknown[]).map((c) => { const t = String(c).trim(); if (!isAddrOrCidr(t)) bad(`environment ${name}: "${t.slice(0, 40)}" is not an IPv4 address or CIDR`); return t })
    }
    out.environments = envs
  }
  if (input?.overrides != null) {
    if (!Array.isArray(input.overrides) || input.overrides.length > 50) bad('overrides must be a list of at most 50 rules')
    out.overrides = (input.overrides as any[]).map((o, i) => {
      const nm = String(o?.name ?? '').trim().slice(0, 60)
      if (!nm) bad(`overrides[${i}].name is required`)
      if (!['immediate', 'none'].includes(o.mode)) bad(`overrides[${i}].mode must be immediate or none`)
      if (o.min_severity != null && !isSeverity(o.min_severity)) bad(`overrides[${i}].min_severity is invalid`)
      const list = (v: unknown, what: string, max = 50) => { if (v == null) return undefined; if (!Array.isArray(v) || v.length > max || v.some((x) => typeof x !== 'string' || !x.trim() || x.length > 80)) bad(`overrides[${i}].match.${what} is invalid`); return (v as string[]).map((x) => x.trim()) }
      const m = { categories: list(o.match?.categories, 'categories'), directions: list(o.match?.directions, 'directions'), environments: list(o.match?.environments, 'environments'), assets: list(o.match?.assets, 'assets', 200) }
      for (const d of m.directions ?? []) if (!['inbound', 'outbound', 'east_west', 'unknown'].includes(d)) bad(`overrides[${i}].match.directions: ${d}`)
      for (const a of m.assets ?? []) if (!isAddrOrCidr(a)) bad(`overrides[${i}].match.assets: "${a.slice(0, 40)}" is not an IPv4 address or CIDR`)
      for (const e of m.environments ?? []) if (!(e in out.environments)) bad(`overrides[${i}] uses unknown environment "${e.slice(0, 40)}"`)
      if (!m.categories?.length && !m.directions?.length && !m.environments?.length && !m.assets?.length) bad(`overrides[${i}] needs at least one match criterion`)
      return { name: nm, match: Object.fromEntries(Object.entries(m).filter(([, v]) => v && v.length)), mode: o.mode, ...(o.min_severity ? { min_severity: o.min_severity } : {}), ...(o.channels ? { channels: chans(o.channels, `overrides[${i}].channels`) } : {}) } as Override
    })
  }
  if (input?.updates) out.updates = { on_resolve: !!input.updates.on_resolve, on_assign: !!input.updates.on_assign, channels: chans(input.updates.channels ?? ['*'], 'updates.channels') }
  if (input?.throttle) out.throttle.max_immediate_per_channel_per_hour = num(input.throttle.max_immediate_per_channel_per_hour, 1, 1000, 'throttle')
  if (input?.delivery) {
    out.delivery = { max_attempts: num(input.delivery.max_attempts, 1, 20, 'max_attempts'), base_delay_sec: num(input.delivery.base_delay_sec, 5, 3600, 'base_delay_sec'),
      max_delay_sec: num(input.delivery.max_delay_sec, 30, 86400, 'max_delay_sec'), timeout_sec: num(input.delivery.timeout_sec, 3, 60, 'timeout_sec') }
  }
  if (input?.escalation) out.escalation.channels = chans(input.escalation.channels ?? [], 'escalation.channels')
  if (input?.max_age_min != null) out.max_age_min = num(input.max_age_min, 5, 1440, 'max_age_min')
  return out
}

// ------------------------------------------------------------------ secrets
/** Removes anything that could be a credential from text that is stored or shown: URLs are cut to their origin, tokens and passwords are blanked, and any
 *  exact secret value passed in `secrets` is replaced. Applied to every error message before it is written to the attempts table. */
export function maskSecrets(text: string, secrets: string[] = []): string {
  let t = String(text ?? '')
  for (const s of secrets) if (s && s.length >= 6) t = t.split(s).join('***')
  t = t.replace(/https?:\/\/[^\s"'<>]+/gi, (u) => { try { return new URL(u).origin + '/***' } catch { return '***' } })
  t = t.replace(/\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?[^\s,;]+/gi, '$1=***')
  t = t.replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 ***')
  t = t.replace(/\b(pass(word)?|pwd|token|secret|api[_-]?key|key)\s*[:=]\s*[^\s,;&"']+/gi, '$1=***')
  t = t.replace(/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, '***').replace(/\bT[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{16,}/g, '***')
  return t.slice(0, 500)
}
