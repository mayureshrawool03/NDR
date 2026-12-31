// Pure detection logic: rows (or numbers) in, a verdict out. No I/O, so every threshold is unit-tested and the SQL layer stays a thin data fetch.
// Nothing here treats cloud, CDN or hosting ownership as a signal. Direction comes from firewall zones (see v4/model.ts), never from an address range.
import { SEVERITIES, sevRank, type Severity } from '../notify/policy.ts'
import type { Params } from './rules.ts'

export type Direction = 'inbound' | 'outbound' | 'internal' | 'external' | 'unknown'
export type Action = 'allowed' | 'denied' | 'mixed'

/** Palo Alto traffic actions: allow, or a refusal (deny, drop, reset-*, block-*). */
export const actionClass = (a: string): 'allowed' | 'denied' => (a === 'allow' ? 'allowed' : 'denied')
export const bump = (s: Severity, by: number): Severity => SEVERITIES[Math.max(0, Math.min(SEVERITIES.length - 1, sevRank(s) + by))]

export interface IocMatchFacts { direction: Direction; allowed: number; denied: number; criticality?: string; environment?: string }

/**
 * Severity of an exact indicator match. An allowed outbound session to a listed address means a host reached it (possible C2 contact): the most serious. A denied attempt means the
 * firewall stopped it, which is still worth knowing (the host tried) but is not a compromise. Inbound traffic from a listed address is a visit by a possibly hostile source.
 * Host criticality can only raise by one level; address ownership is never an input.
 */
export function iocMatchSeverity(f: IocMatchFacts, p: { critical_repeat: number; repeat_denied_high: number }): { severity: Severity; why: string } {
  const total = f.allowed + f.denied
  let s: Severity, why: string
  if (f.direction === 'outbound') {
    if (f.allowed > 0) { s = f.allowed >= p.critical_repeat ? 'critical' : 'high'; why = `${f.allowed} allowed outbound session(s) to a listed address: the host reached it` }
    else { s = f.denied >= p.repeat_denied_high ? 'high' : 'medium'; why = `${f.denied} outbound attempt(s) to a listed address, all stopped by the firewall${f.denied >= p.repeat_denied_high ? ' (repeated retries)' : ''}` }
  } else if (f.direction === 'inbound') {
    if (f.allowed > 0) { s = 'high'; why = `${f.allowed} allowed inbound session(s) from a listed address reached the network` }
    else { s = total >= 100 ? 'medium' : 'low'; why = `${f.denied} inbound attempt(s) from a listed address, all stopped by the firewall` }
  } else { s = f.allowed > 0 ? 'medium' : 'low'; why = `traffic with a listed address; direction could not be determined from the firewall zones` }
  if ((f.criticality === 'critical' || f.environment === 'production') && f.allowed > 0 && s !== 'critical') { s = bump(s, 1); why += '; the host is a production or critical server' }
  return { severity: s, why }
}

export interface BeaconFacts { count: number; targets: number; allowed: number; denied: number; establishedDays: number }
export interface BeaconVerdict { severity: Severity | null; level: 'critical' | 'high' | null; why: string; established: boolean }
/**
 * The addendum's rule on firewall data: >= `min_count` outbound connections to at most `max_targets` addresses in the window is HIGH; >= `critical_count` to exactly one address is CRITICAL.
 * A pair that was already normal on several earlier days is reported as informational (established), not as an attack. A window where the firewall refused everything is one level lower.
 */
export function beaconVerdict(f: BeaconFacts, p: { min_count: number; max_targets: number; critical_count: number; established_days: number }): BeaconVerdict {
  if (f.count < p.min_count || f.targets > p.max_targets) return { severity: null, level: null, why: 'below the advisory thresholds', established: false }
  const level = f.targets === 1 && f.count >= p.critical_count ? 'critical' : 'high'
  const established = f.establishedDays >= p.established_days
  if (established) return { severity: 'informational', level, why: `${f.count} connections to ${f.targets} destination(s), but this pattern was already present on ${f.establishedDays} earlier day(s): treated as established, not as new beaconing`, established }
  let s: Severity = level
  const allDenied = f.allowed === 0
  if (allDenied) s = bump(s, -1)
  return { severity: s, level, why: `${f.count} outbound connection(s) to ${f.targets} destination(s) in the window (${f.allowed} allowed, ${f.denied} denied)${allDenied ? '; every attempt was stopped by the firewall' : ''}`, established }
}

export interface Regularity { samples: number; median_gap_sec: number | null; cv: number | null; periodic: boolean | null }
/** Regularity of connection start times: how steady the gaps are. A beacon with jitter still has a low coefficient of variation; a browser-like burst does not. null = too few samples to say. */
export function regularity(times: number[], maxCv: number, minSamples = 8): Regularity {
  const t = [...times].sort((a, b) => a - b)
  const gaps: number[] = []
  for (let i = 1; i < t.length; i++) { const g = t[i] - t[i - 1]; if (g > 0) gaps.push(g) }
  if (gaps.length < minSamples - 1) return { samples: t.length, median_gap_sec: gaps.length ? median(gaps) : null, cv: null, periodic: null }
  const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length
  const sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length)
  const cv = mean > 0 ? sd / mean : null
  return { samples: t.length, median_gap_sec: median(gaps), cv: cv == null ? null : Math.round(cv * 1000) / 1000, periodic: cv == null ? null : cv <= maxCv }
}
export const median = (a: number[]): number => { const s = [...a].sort((x, y) => x - y); const m = Math.floor(s.length / 2); return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2 }
export const mad = (a: number[]): number => { const m = median(a); return median(a.map((x) => Math.abs(x - m))) }

export interface VolumeVerdict { anomaly: boolean; severity: Severity | null; status: 'anomaly' | 'normal' | 'insufficient_baseline' | 'below_minimum'; ratio: number | null; baseline_median: number | null; baseline_hours: number; why: string }
/** Outbound volume against the host's own history. Insufficient history is a stated status, never a silent "normal". */
export function volumeVerdict(current: number, baseline: number[], p: { min_bytes: number; factor: number; min_baseline_hours: number }): VolumeVerdict {
  if (current < p.min_bytes) return { anomaly: false, severity: null, status: 'below_minimum', ratio: null, baseline_median: baseline.length ? median(baseline) : null, baseline_hours: baseline.length, why: `below the ${p.min_bytes} byte minimum` }
  if (baseline.length < p.min_baseline_hours) return { anomaly: false, severity: null, status: 'insufficient_baseline', ratio: null, baseline_median: baseline.length ? median(baseline) : null, baseline_hours: baseline.length, why: `only ${baseline.length} measured baseline hour(s); ${p.min_baseline_hours} are needed to judge` }
  const med = median(baseline), m = mad(baseline), ratio = current / Math.max(med, 1)
  const z = m > 0 ? (current - med) / (1.4826 * m) : Infinity
  const anomaly = ratio >= p.factor && z >= 6
  return { anomaly, severity: anomaly ? (ratio >= p.factor * 2 ? 'high' : 'medium') : null, status: anomaly ? 'anomaly' : 'normal', ratio: Math.round(ratio * 10) / 10, baseline_median: med, baseline_hours: baseline.length,
    why: anomaly ? `${Math.round(ratio * 10) / 10}x the host's own median of ${Math.round(med)} bytes/hour over ${baseline.length} hours` : 'within the host\'s own range' }
}

/** Inbound request volume from one source against the busiest ordinary source of the baseline. */
export function apiRateVerdict(count: number, baselineP99: number | null, p: { min_sessions: number; factor: number }): { anomaly: boolean; why: string } {
  if (count < p.min_sessions) return { anomaly: false, why: 'below the absolute floor' }
  if (baselineP99 == null) return { anomaly: true, why: `${count} sessions from one source; no baseline of per-source counts exists, so only the absolute floor was applied` }
  const need = Math.max(p.min_sessions, baselineP99 * p.factor)
  return { anomaly: count >= need, why: count >= need ? `${count} sessions from one source, ${Math.round((count / Math.max(baselineP99, 1)) * 10) / 10}x the busiest ordinary source (99th percentile ${baselineP99})` : 'within the range of ordinary sources' }
}

// ---------------------------------------------------------------- correlation
export interface FindingLite { id: number; rule: string; severity: string; peer_ip: string | null; indicator: string | null; category: string; status: string; confidence?: string }
export interface CorrelationVerdict { correlated: boolean; independent: string[]; indicators: string[]; why: string }
/**
 * Rules that describe the SAME underlying traffic from different angles belong to one family, so they never count as independent corroboration of each other
 * (130 sessions to one port are one signal, not a beaconing signal plus an "unusual port" signal plus a "repeated connections" signal: they are all statistics of the same flows).
 */
export const FAMILY: Record<string, string> = {
  ioc_ip_match: 'indicator', ioc_url_match: 'indicator', ioc_filename_match: 'indicator',
  c2_beacon_port: 'flow_pattern', outbound_repeated: 'flow_pattern', repeated_denied: 'flow_pattern', unusual_port_outbound: 'flow_pattern', new_destination_server: 'flow_pattern',
  outbound_volume_spike: 'volume', api_abuse_rate: 'inbound_volume', payment_egress: 'policy', payment_endpoint_access: 'policy',
}
/** "Independent" means a different family or a different listed indicator. The same finding repeated many times is one signal, not many. */
export function correlate(findings: FindingLite[], p: { min_kinds: number; min_iocs: number }): CorrelationVerdict {
  // a weak indicator (a bare file name) is never corroboration, so it counts toward neither the families nor the indicator total
  const live = findings.filter((f) => f.status !== 'false_positive' && f.category !== 'correlation' && f.confidence !== 'weak')
  const kinds = [...new Set(live.map((f) => FAMILY[f.rule] ?? f.rule))]
  const iocs = [...new Set(live.filter((f) => f.category === 'ioc_match' && f.indicator).map((f) => f.indicator as string))]
  const correlated = kinds.length >= p.min_kinds || iocs.length >= p.min_iocs
  return { correlated, independent: kinds, indicators: iocs, why: correlated ? `${kinds.length} independent finding type(s) and ${iocs.length} distinct listed indicator(s) on the same host` : 'not enough independent findings' }
}

// ---------------------------------------------------------------- helpers shared with the SQL layer
export const num = (v: unknown) => { const n = Number(v); return Number.isFinite(n) ? n : 0 }
export const p = (params: Params, key: string): number => Number(params[key])
export const list = (params: Params, key: string): string[] => (params[key] as string[]) ?? []
export const ports = (params: Params, key: string): number[] => (params[key] as number[]) ?? []
