// Shared by the notifier (alert payloads) and the console API (incident page): maps an incident's destinations through the server inventory and computes the calculated risk with the
// same inputs, so the Slack message and the incident page can never disagree about which server was hit or how the risk was derived.
import type { Index } from '../inventory/resolve.ts'
import { targetInputs, viewOf, type TargetView } from '../inventory/targets.ts'
import { assessRisk, loadRiskConfig, type Risk } from './risk.ts'

export const RISK = loadRiskConfig()

export function mapTargets(ix: Index, brief: Parameters<typeof targetInputs>[0], dets: Parameters<typeof targetInputs>[1], extra: { asset?: string; published_ip?: string; ports?: number[]; protocol?: string | null }[] = []): TargetView[] {
  const inputs = targetInputs(brief, dets)
  for (const x of extra) if (x.asset && !inputs.some((i) => i.asset === x.asset && (i.published_ip ?? '') === (x.published_ip ?? ''))) inputs.push({ asset: x.asset, published_ip: x.published_ip, ports: x.ports, protocol: x.protocol })
  return inputs.slice(0, 10).map((t) => viewOf(ix, t))
}

export function riskOf(i: { severity: string; events: number; outcome_state: string | null; confidence: string | null; algorithms: string[]; mlStrength: number; targets: TargetView[]; hasAsset: boolean }): Risk {
  return assessRisk({
    detection_severity: i.severity, events: i.events, outcome_state: i.outcome_state, detection_confidence: i.confidence,
    ml: { present: i.algorithms.some((a) => a === 'isolation_forest' || a === 'clustering' || a === 'statistical'), strength: i.mlStrength },
    targets: i.targets.length ? i.targets.map((t) => ({ resolved: t.status === 'resolved', name: t.name, environment: t.environment, criticality: t.criticality })) : (i.hasAsset ? [{ resolved: false }] : []),
  }, RISK.config)
}
