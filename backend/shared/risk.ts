// UI risk score (0-100). A transparent heuristic over fields that exist in traffic_logs.
// It is NOT an authoritative threat score: there is no detection engine behind it.
// Inputs that need a baseline (destination rarity, per-entity frequency baselines) are
// reported as "insufficient telemetry" rather than guessed.

export interface RiskFeatures {
  events: number
  sessions: number
  max_risk: number          // max(app_risk)
  high_risk_events: number  // countIf(app_risk >= 4)
  denied: number
  unsanct_saas_events: number
  tunneled_events: number
  ext_out_bytes: number     // sumIf(bytes_sent, external_dst)
  max_elapsed: number       // max(elapsed_sec)
  unknown_events: number
}

export interface RiskReason {
  label: string
  points: number
}

export interface RiskResult {
  score: number
  level: 'critical' | 'high' | 'medium' | 'low' | 'normal'
  reasons: RiskReason[]
  unavailable: string[]
}

const GB = 1024 ** 3

export function levelOf(score: number): RiskResult['level'] {
  if (score >= 80) return 'critical'
  if (score >= 60) return 'high'
  if (score >= 35) return 'medium'
  if (score >= 15) return 'low'
  return 'normal'
}

export function scoreEntity(f: RiskFeatures): RiskResult {
  const reasons: RiskReason[] = []
  const add = (label: string, points: number) => {
    if (points > 0) reasons.push({ label, points: Math.round(points) })
  }
  const events = Math.max(1, f.events)

  if (f.max_risk >= 5) add('Critical-risk application (risk 5)', 30)
  else if (f.max_risk === 4) add('High-risk application (risk 4)', 22)
  else if (f.max_risk === 3) add('Medium-risk application (risk 3)', 8)
  if (f.high_risk_events > 0) add('Sustained high-risk application use', Math.min(10, Math.log10(f.high_risk_events + 1) * 4))

  if (f.unsanct_saas_events > 0) add('Unsanctioned SaaS usage', 15)
  if (f.tunneled_events > 0) add('Tunneled application traffic', 15)
  if (f.unknown_events / events > 0.2) add('Large share of unknown applications', 10)

  const deniedRatio = f.denied / events
  if (f.denied >= 20 && deniedRatio > 0.3) add('Many blocked connections', Math.min(20, 8 + Math.log10(f.denied) * 4))
  else if (f.denied >= 5) add('Repeated blocked connections', 6)

  if (f.ext_out_bytes >= GB) add('Large outbound transfer (>= 1 GiB)', Math.min(20, 10 + Math.log2(f.ext_out_bytes / GB) * 3))
  else if (f.ext_out_bytes >= 100 * 1024 ** 2) add('Notable outbound transfer (>= 100 MiB)', 6)

  if (f.max_elapsed >= 24 * 3600) add('Very long-lived session (>= 24h)', 8)
  else if (f.max_elapsed >= 4 * 3600) add('Long-lived session (>= 4h)', 4)

  const score = Math.min(100, reasons.reduce((s, r) => s + r.points, 0))
  reasons.sort((a, b) => b.points - a.points)
  return {
    score,
    level: levelOf(score),
    reasons,
    unavailable: ['Destination rarity (needs a baseline)', 'Per-entity connection-frequency baseline'],
  }
}

export function appRiskLevel(risk: number): RiskResult['level'] {
  if (risk >= 5) return 'critical'
  if (risk === 4) return 'high'
  if (risk === 3) return 'medium'
  if (risk === 2) return 'low'
  return 'normal'
}
