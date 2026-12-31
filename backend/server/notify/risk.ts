// Calculated incident risk. A transparent, additive 0-100 model that sits BESIDE the detection severity (the scorer's final severity, unchanged) and the firewall's own rating
// (kept as `original_firewall_severity`). Every component lists its points, its maximum and the reason, so an analyst can see why an incident ranks where it does.
//
// It is not a probability and it is not the AI's confidence: the AI plays no part in it. It never says an attack succeeded; "attack success" is the separate deterministic
// outcome / compromise status (v4/assess.ts). The only way it changes behaviour is to RAISE the severity used for notification routing (never lower it), by at most
// `maxEscalation` steps, so a medium detection against a critical production server is paged instead of waiting in a digest.
import { CRIT_RANK } from '../inventory/resolve.ts'

export const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'] as const
export type Level = (typeof LEVELS)[number]
const rank = (s: string) => Math.max(0, LEVELS.indexOf(s as Level))

export interface RiskConfig {
  /** minimum score for critical / high / medium / low; below `low` is informational */
  cuts: { critical: number; high: number; medium: number; low: number }
  /** [events at least, points] */
  frequency: [number, number][]
  /** [affected servers at least, points] */
  breadth: [number, number][]
  maxEscalation: number
}
export const DEFAULT_RISK: RiskConfig = {
  cuts: { critical: 75, high: 50, medium: 32, low: 15 },
  frequency: [[3, 2], [10, 4], [50, 6], [200, 8]],
  breadth: [[2, 3], [3, 5], [5, 7]],
  maxEscalation: 1,
}
const SEVERITY_POINTS: Record<string, number> = { critical: 35, high: 27, medium: 17, low: 8, informational: 2 }
const CRITICALITY_POINTS: Record<string, number> = { critical: 15, high: 11, medium: 6, low: 2, unknown: 0 }
const ENVIRONMENT_POINTS: Record<string, number> = { production: 10, staging: 4, other: 2, development: 1 }
const DISPOSITION_POINTS: Record<string, number> = { possible_exploitation: 10, attempt_observed: 7, inconclusive: 4, blocked_or_reset: 3 }
const CONFIDENCE_POINTS: Record<string, number> = { high: 8, medium: 5, low: 2 }

/** Environment overrides, all optional: NDR_RISK_CUTS="75,55,35,18"  NDR_RISK_MAX_ESCALATION=1  NDR_RISK_FREQUENCY="3:2,10:4,50:6,200:8"  NDR_RISK_BREADTH="2:3,3:5,5:7". A bad value is reported and the default stays. */
export function loadRiskConfig(env: Record<string, string | undefined> = process.env): { config: RiskConfig; problems: string[] } {
  const cfg: RiskConfig = structuredClone(DEFAULT_RISK), problems: string[] = []
  const pairs = (v: string, what: string): [number, number][] | null => {
    const out = v.split(',').map((p) => p.split(':').map(Number) as [number, number])
    if (!out.length || out.some((p) => p.length !== 2 || !p.every(Number.isFinite) || p[0] < 1 || p[1] < 0 || p[1] > 10) || out.some((p, i) => i && p[0] <= out[i - 1][0])) { problems.push(`${what} must look like "3:2,10:4" with increasing thresholds and 0-10 points`); return null }
    return out
  }
  if (env.NDR_RISK_CUTS) {
    const c = env.NDR_RISK_CUTS.split(',').map(Number)
    if (c.length === 4 && c.every((n) => Number.isFinite(n) && n >= 1 && n <= 100) && c.every((n, i) => !i || n < c[i - 1])) cfg.cuts = { critical: c[0], high: c[1], medium: c[2], low: c[3] }
    else problems.push('NDR_RISK_CUTS must be four decreasing numbers (critical,high,medium,low), 1-100')
  }
  if (env.NDR_RISK_MAX_ESCALATION != null && env.NDR_RISK_MAX_ESCALATION !== '') {
    const n = Number(env.NDR_RISK_MAX_ESCALATION)
    if (Number.isInteger(n) && n >= 0 && n <= 2) cfg.maxEscalation = n; else problems.push('NDR_RISK_MAX_ESCALATION must be 0, 1 or 2')
  }
  if (env.NDR_RISK_FREQUENCY) { const p = pairs(env.NDR_RISK_FREQUENCY, 'NDR_RISK_FREQUENCY'); if (p) cfg.frequency = p }
  if (env.NDR_RISK_BREADTH) { const p = pairs(env.NDR_RISK_BREADTH, 'NDR_RISK_BREADTH'); if (p) cfg.breadth = p }
  return { config: cfg, problems }
}

export interface RiskTarget { resolved: boolean; name?: string; environment?: string; criticality?: string }
export interface RiskInput {
  detection_severity: string                 // the scorer's final severity
  events: number                             // underlying events (firewall threat events, or detection observations)
  targets: RiskTarget[]                      // one per distinct destination, resolved or not
  outcome_state: string | null               // attempt_observed | blocked_or_reset | possible_exploitation | inconclusive
  ml: { present: boolean; strength?: number } // an ML / statistical detection contributed (strength 0..1 when known)
  detection_confidence: string | null        // high | medium | low: how many independent signals agree (NOT confidence of success)
}
export interface RiskComponent { name: string; points: number; max: number; reason: string }
export interface Risk {
  score: number; level: Level; detection_severity: string; routing_severity: Level; escalated: boolean
  components: RiskComponent[]; explanation: string
  not_included: string[]
}

const step = (n: number, table: [number, number][]) => table.reduce((p, [at, pts]) => (n >= at ? pts : p), 0)

export function assessRisk(i: RiskInput, cfg: RiskConfig = DEFAULT_RISK): Risk {
  const comps: RiskComponent[] = []
  const add = (name: string, points: number, max: number, reason: string) => comps.push({ name, points, max, reason })
  const sevPts = SEVERITY_POINTS[i.detection_severity] ?? 0
  add('detection_severity', sevPts, 35, `the detection engine rated this ${i.detection_severity}`)
  const fMax = Math.max(...cfg.frequency.map((f) => f[1]), 0)
  add('frequency', step(i.events, cfg.frequency), fMax, `${i.events.toLocaleString('en-US')} underlying event${i.events === 1 ? '' : 's'}`)
  const n = i.targets.length
  add('breadth', step(n, cfg.breadth), Math.max(...cfg.breadth.map((b) => b[1]), 0), n <= 1 ? 'one destination' : `${n} destinations affected`)
  // the target term is the strongest single target: criticality and environment of one server, so a pile of unimportant servers does not outrank one critical production server
  const resolved = i.targets.filter((t) => t.resolved)
  let best: RiskTarget | null = null, bestPts = -1
  for (const t of resolved) { const p = (CRITICALITY_POINTS[t.criticality ?? 'unknown'] ?? 0) + (ENVIRONMENT_POINTS[t.environment ?? 'other'] ?? 0); if (p > bestPts || (p === bestPts && (CRIT_RANK[t.criticality ?? 'unknown'] ?? 0) > (CRIT_RANK[best?.criticality ?? 'unknown'] ?? 0))) { best = t; bestPts = p } }
  if (best) {
    add('target_criticality', CRITICALITY_POINTS[best.criticality ?? 'unknown'] ?? 0, 15, `${best.name}: criticality ${best.criticality ?? 'unknown'}${(best.criticality ?? 'unknown') === 'unknown' ? ' (not set in the inventory)' : ''}`)
    add('target_environment', ENVIRONMENT_POINTS[best.environment ?? 'other'] ?? 0, 10, `${best.name}: ${best.environment ?? 'other'} environment`)
  } else {
    const why = i.targets.length ? 'no destination could be mapped to an inventoried server, so no criticality or environment weight is applied' : 'no destination is known'
    add('target_criticality', 0, 15, why); add('target_environment', 0, 10, why)
  }
  add('firewall_disposition', DISPOSITION_POINTS[i.outcome_state ?? ''] ?? 0, 10, i.outcome_state ? `outcome reported by the firewall logs: ${i.outcome_state.replace(/_/g, ' ')}` : 'no firewall disposition for this incident')
  add('ml_anomaly', i.ml.present ? Math.round(4 + 3 * Math.max(0, Math.min(1, i.ml.strength ?? 0))) : 0, 7, i.ml.present ? 'a statistical or machine-learning detection contributed' : 'no ML or statistical detection contributed')
  add('evidence_quality', CONFIDENCE_POINTS[i.detection_confidence ?? ''] ?? 0, 8, i.detection_confidence ? `${i.detection_confidence} detection confidence (independent signals agreeing; not confidence of success)` : 'detection confidence not available')
  const score = Math.min(100, comps.reduce((a, c) => a + c.points, 0))
  const level: Level = score >= cfg.cuts.critical ? 'critical' : score >= cfg.cuts.high ? 'high' : score >= cfg.cuts.medium ? 'medium' : score >= cfg.cuts.low ? 'low' : 'informational'
  const base = rank(i.detection_severity)
  const routing = LEVELS[Math.max(base, Math.min(rank(level), base + cfg.maxEscalation))]
  const top = [...comps].sort((a, b) => b.points - a.points).filter((c) => c.points > 0).slice(0, 3).map((c) => `${c.name.replace(/_/g, ' ')} ${c.points}/${c.max}`)
  return {
    score, level, detection_severity: i.detection_severity, routing_severity: routing, escalated: rank(routing) > base, components: comps,
    explanation: `Calculated risk ${score}/100 (${level}). Largest contributions: ${top.join(', ') || 'none'}.${rank(routing) > base ? ` Notification priority was raised from ${i.detection_severity} to ${routing} because of the target and evidence.` : ''}`,
    not_included: ['address reputation (AbuseIPDB is shown beside the risk and is never part of it)', 'AWS address ownership (shown beside the risk as context and never part of it)', 'AI confidence (advisory only, never part of the score)'],
  }
}
