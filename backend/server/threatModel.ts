// Analysis metadata attached to REAL rows: category, MITRE mapping, severity and a stable rule id. The rows themselves are never altered.
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export const SEV_RANK: Record<Severity, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
export type Category = 'malware' | 'c2' | 'exploitation' | 'scanning' | 'credential_attack' | 'data_exfiltration' | 'dns_threat' | 'web_threat' | 'policy_violation' | 'anomaly'

export interface Mitre { tacticId: string; tactic: string; techniqueId: string; technique: string }
const TACTICS: Record<string, string> = {
  TA0043: 'Reconnaissance', TA0001: 'Initial Access', TA0006: 'Credential Access', TA0007: 'Discovery', TA0011: 'Command and Control', TA0010: 'Exfiltration', TA0040: 'Impact', TA0002: 'Execution',
}
const TECHNIQUES: Record<string, string> = {
  T1595: 'Active Scanning', T1046: 'Network Service Discovery', T1071: 'Application Layer Protocol', T1567: 'Exfiltration Over Web Service', T1041: 'Exfiltration Over C2 Channel',
  T1572: 'Protocol Tunneling', T1095: 'Non-Application Layer Protocol', T1571: 'Non-Standard Port', T1030: 'Data Transfer Size Limits', T1190: 'Exploit Public-Facing Application',
  T1110: 'Brute Force', T1499: 'Endpoint Denial of Service', T1048: 'Exfiltration Over Alternative Protocol', T1203: 'Exploitation for Client Execution',
}
export const mitreRef = (techniqueId: string, tacticId: string): Mitre => ({ tacticId, tactic: TACTICS[tacticId] ?? tacticId, techniqueId, technique: TECHNIQUES[techniqueId] ?? techniqueId })

/** FNV-1a. Stable ids for alerts and incidents: the same finding keeps the same id across refreshes. */
export function hash32(s: string): number {
  let h = 2166136261
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) }
  return h >>> 0
}

export interface DetectionModel { name: string; category: Category; mitre: Mitre; detail: (r: Record<string, any>) => string }
const GiB = 1024 ** 3, MiB = 1024 ** 2

export const DETECTION_MODEL: Record<string, DetectionModel> = {
  port_scan: { name: 'Port Scan', category: 'scanning', mitre: mitreRef('T1046', 'TA0007'), detail: (r) => `${r.ports} distinct ports across ${Number(r.dsts).toLocaleString("en-US")} destinations` },
  repeated_denied: { name: 'Repeated Blocked Connections', category: 'scanning', mitre: mitreRef('T1595', 'TA0043'), detail: (r) => `${Number(r.denied).toLocaleString("en-US")} blocked attempts to ${r.dst_ip}:${r.dst_port}` },
  high_risk_app: { name: 'High-Risk Application Communication', category: 'c2', mitre: mitreRef('T1071', 'TA0011'), detail: (r) => `${r.application} (risk ${r.risk}) in ${Number(r.sessions).toLocaleString("en-US")} sessions` },
  unsanctioned_saas: { name: 'Unsanctioned SaaS Usage', category: 'policy_violation', mitre: mitreRef('T1567', 'TA0010'), detail: (r) => `${r.application} used in ${Number(r.sessions).toLocaleString("en-US")} sessions` },
  large_outbound: { name: 'Large Outbound Data Transfer', category: 'data_exfiltration', mitre: mitreRef('T1041', 'TA0010'), detail: (r) => `${(Number(r.sent) / GiB).toFixed(2)} GiB sent to ${r.dst_ip}` },
  rare_destination: { name: 'Rare External Destination', category: 'anomaly', mitre: mitreRef('T1071', 'TA0011'), detail: (r) => `${r.dst_ip} contacted by a single host in ${Number(r.sessions).toLocaleString("en-US")} sessions` },
  unusual_port: { name: 'Unusual Destination Port', category: 'anomaly', mitre: mitreRef('T1571', 'TA0011'), detail: (r) => `Port ${r.dst_port} used by ${Number(r.hosts).toLocaleString("en-US")} host(s)` },
  tunneling: { name: 'Protocol Tunneling', category: 'c2', mitre: mitreRef('T1572', 'TA0011'), detail: (r) => `${r.tunneled_app} tunneled inside ${r.application}` },
  high_frequency: { name: 'High-Frequency Connections', category: 'c2', mitre: mitreRef('T1071', 'TA0011'), detail: (r) => `${Number(r.sessions).toLocaleString("en-US")} sessions to ${r.dst_ip}:${r.dst_port}` },
  long_lived: { name: 'Long-Lived Session', category: 'anomaly', mitre: mitreRef('T1095', 'TA0011'), detail: (r) => `${Math.round(Number(r.elapsed) / 3600)}h session to ${r.dst_ip}:${r.dst_port}` },
  abnormal_traffic: { name: 'Abnormal Traffic Volume', category: 'anomaly', mitre: mitreRef('T1030', 'TA0010'), detail: (r) => `Peak hour ${(Number(r.peak) / MiB).toFixed(0)} MiB vs mean ${(Number(r.mean) / MiB).toFixed(0)} MiB` },
}
export const modelOf = (id: string): DetectionModel => DETECTION_MODEL[id] ?? { name: id, category: 'anomaly', mitre: mitreRef('T1071', 'TA0011'), detail: () => '' }

/** Escalate severity for row characteristics (a critical-risk application, a very large transfer). */
export function severityFor(base: Severity, id: string, r: Record<string, any>): Severity {
  let s = SEV_RANK[base]
  if (id === 'high_risk_app' && Number(r.risk) >= 5) s = Math.max(s, SEV_RANK.high) + (Number(r.sessions) > 50 ? 1 : 0)
  if (id === 'large_outbound' && Number(r.sent) >= 10 * GiB) s = 5
  if (id === 'tunneling' && Number(r.bytes) > 5 * GiB) s += 1
  return (['info', 'info', 'low', 'medium', 'high', 'critical'] as const)[Math.min(5, Math.max(1, s))]
}

const SEV_RISK: Record<Severity, number> = { critical: 88, high: 70, medium: 48, low: 26, info: 8 }
export function alertRisk(sev: Severity, r: Record<string, any>): number {
  let v = SEV_RISK[sev]
  if (Number(r.risk) >= 5 || Number(r.max_risk) >= 5) v += 6
  if (Number(r.sent ?? r.bytes ?? 0) >= GiB) v += 4
  return Math.min(99, v)
}

/** PAN-OS threat_category -> category and ATT&CK technique. Unlisted categories fall back to "exploitation" with no invented technique detail. */
const PAN_CATEGORY: Record<string, { category: Category; mitre: Mitre }> = {
  'code-execution': { category: 'exploitation', mitre: mitreRef('T1190', 'TA0001') },
  'sql-injection': { category: 'exploitation', mitre: mitreRef('T1190', 'TA0001') },
  'brute-force': { category: 'credential_attack', mitre: mitreRef('T1110', 'TA0006') },
  'info-leak': { category: 'scanning', mitre: mitreRef('T1595', 'TA0043') },
  dos: { category: 'exploitation', mitre: mitreRef('T1499', 'TA0040') },
  spyware: { category: 'malware', mitre: mitreRef('T1071', 'TA0011') },
  'overflow': { category: 'exploitation', mitre: mitreRef('T1190', 'TA0001') },
  'command-and-control': { category: 'c2', mitre: mitreRef('T1071', 'TA0011') },
}
export const panModel = (cat: string) => PAN_CATEGORY[cat] ?? { category: 'exploitation' as Category, mitre: mitreRef('T1190', 'TA0001') }

export const panSeverity = (s: string): Severity => (s === 'critical' ? 'critical' : s === 'high' ? 'high' : s === 'medium' ? 'medium' : s === 'low' ? 'low' : 'info')

export const isPrivateIp = (ip: string): boolean => {
  if (ip.includes(':')) return /^(fc|fd|fe80|::1)/i.test(ip)
  const p = ip.split('.').map(Number)
  if (p.length !== 4 || p.some((n) => !Number.isFinite(n))) return false
  return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254)
}
