// Types and pure helpers for the server inventory and the target mapping. The mapping itself is done by the backend (server/inventory/*); nothing here decides which server a
// destination is. An unresolved target always carries its reason.
export interface TargetView {
  internal_ip: string; published_ip: string; ports: number[]; events: number
  status: 'resolved' | 'unknown'
  name?: string; hostname?: string; environment?: string; role?: string; criticality?: string; owner?: string
  public_ips?: string[]; private_ips?: string[]; shared_ips?: string[]; k8s?: Record<string, string> | null
  confidence?: 'high' | 'medium'; matched_by?: string[]; notes?: string[]
  code?: string; reason?: string; candidates?: string[]
}
export interface RiskComponent { name: string; points: number; max: number; reason: string }
export interface RiskView { score: number; level: string; detection_severity: string; routing_severity: string; escalated: boolean; components: RiskComponent[]; explanation: string; not_included: string[] }
export interface InvIp { ip: string; scope: 'public' | 'private'; kind: 'host' | 'shared' }
export interface InvAsset {
  id: number; name: string; hostname: string; environment: string; role: string; criticality: string; owner: string; ips: InvIp[]
  services: { port: number; protocol: string; name: string }[]; k8s: Record<string, string> | null; notes: string; updated_at: number; updated_by: string | null
}
export interface Issue { row: number; field: string; message: string }
export interface ImportReport { ok: boolean; applied: boolean; mode: 'merge' | 'replace'; format: 'csv' | 'json'; total_rows: number; added: string[]; updated: string[]; unchanged: string[]; removed: string[]; errors: Issue[]; warnings: Issue[] }

export const ENVIRONMENTS = ['production', 'staging', 'development', 'other']
export const CRITICALITIES = ['critical', 'high', 'medium', 'low', 'unknown']
export const cap = (s?: string | null) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : '')
/** Criticality as a pill tone: only the two top levels draw attention. */
export const critTone = (c?: string | null) => (c === 'critical' ? 'bad' : c === 'high' ? 'warn' : undefined)
export const targetTitle = (t: TargetView) => (t.status === 'resolved' ? t.name ?? t.internal_ip : `${t.published_ip || t.internal_ip} (not in inventory)`)
export const RISK_LABEL: Record<string, string> = { detection_severity: 'Detection severity', frequency: 'Frequency', breadth: 'Servers affected', target_criticality: 'Target criticality', target_environment: 'Target environment', firewall_disposition: 'Firewall disposition', ml_anomaly: 'ML / statistical signal', evidence_quality: 'Evidence quality' }

export const CSV_TEMPLATE = `name,hostname,environment,role,criticality,public_ip,private_ip,shared_ip,services,owner,k8s_namespace,k8s_service,notes
web-prod-01,web-prod-01.example.com,production,web frontend,critical,203.0.113.10,10.20.0.11,,443/tcp:https;80/tcp:http,platform-team,,,
db-prod-01,db-prod-01.example.com,production,database,critical,,10.20.1.21,,5432/tcp:postgres,data-team,,,
api-stg-01,api-stg-01.example.com,staging,api,medium,198.51.100.7,10.30.0.5,,8443/tcp,platform-team,payments,api,
`
export const fileKind = (name: string): 'csv' | 'json' => (/\.json$/i.test(name) ? 'json' : 'csv')
