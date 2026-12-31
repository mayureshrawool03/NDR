// Turns the destinations of an incident into "which server" views. Used by the notifier (Slack text), the AI evidence builder and the console API, so all three say the same thing.
// Pure given an index. A destination that cannot be mapped confidently stays Unknown and carries the reason.
import { resolveTarget, type Index } from './resolve.ts'

export interface TargetInput { asset: string; published_ip?: string; n?: number; ports?: number[]; protocol?: string | null; first_ts?: number }
export interface TargetView {
  internal_ip: string; published_ip: string; ports: number[]; events: number
  /** when the incident's source first reached this destination (epoch seconds), when known */
  first_seen?: number
  status: 'resolved' | 'unknown'
  name?: string; hostname?: string; environment?: string; role?: string; criticality?: string; owner?: string
  public_ips?: string[]; private_ips?: string[]; shared_ips?: string[]; k8s?: Record<string, string> | null
  confidence?: 'high' | 'medium'; matched_by?: string[]; notes?: string[]
  code?: string; reason?: string; candidates?: string[]
}

/**
 * `asset` is the internal address the firewall recorded (the translated destination when there was NAT, else the destination itself); `published_ip` is the address the sender used.
 * They are passed to the resolver in that role: published = dst_ip, internal = nat_dst_ip.
 */
export function viewOf(ix: Index, t: TargetInput): TargetView {
  const asset = t.asset || '', pub = t.published_ip || ''
  const ports = (t.ports ?? []).filter((p) => p > 0).slice(0, 6)
  // when no published address was logged (east-west, or an asset-keyed incident), the internal address is the only destination address
  const r = pub && pub !== asset ? resolveTarget(ix, { published_ip: pub, internal_ip: asset, port: ports.length === 1 ? ports[0] : null, protocol: t.protocol ?? null })
    : resolveTarget(ix, { published_ip: asset || pub, port: ports.length === 1 ? ports[0] : null, protocol: t.protocol ?? null })
  const base = { internal_ip: asset, published_ip: pub, ports, events: t.n ?? 0, ...(t.first_ts ? { first_seen: t.first_ts } : {}) }
  if (r.status === 'unknown') return { ...base, status: 'unknown', code: r.code, reason: r.reason, candidates: r.candidates }
  const x = r.target
  return { ...base, status: 'resolved', name: x.name, hostname: x.hostname, environment: x.environment, role: x.role, criticality: x.criticality, owner: x.owner, public_ips: x.public_ips, private_ips: x.private_ips, shared_ips: x.shared_ips,
    k8s: x.k8s as Record<string, string> | null, confidence: r.confidence, matched_by: r.matched_by, notes: r.notes }
}

/** Destinations of an incident: the firewall threat-event targets when there are any, otherwise the (asset, dst_ip) pairs on its detections. Deduplicated, at most `max`. */
export function targetInputs(brief: { target_detail?: { asset: string; published_ip: string; n: number; ports: number[]; first_ts?: number }[]; targets?: string[]; ports?: number[] } | null | undefined,
  dets: { asset?: string; dst_ip?: string; observations?: number }[], max = 10): TargetInput[] {
  const out = new Map<string, TargetInput>()
  const ip = (v: unknown) => (typeof v === 'string' && /^[0-9a-fA-F:.]{2,45}$/.test(v) ? v : '')
  for (const t of brief?.target_detail ?? []) if (ip(t.asset)) out.set(`${t.asset}|${t.published_ip}`, { asset: t.asset, published_ip: ip(t.published_ip), n: t.n, ports: t.ports, first_ts: t.first_ts })
  if (!out.size) for (const a of brief?.targets ?? []) if (ip(a)) out.set(`${a}|`, { asset: a, ports: brief?.ports?.slice(0, 4) ?? [] })
  if (!out.size) for (const d of dets) { const a = ip(d.asset) || ip(d.dst_ip); if (!a) continue; const k = `${ip(d.asset)}|${ip(d.dst_ip)}`; const o = out.get(k); if (o) o.n = (o.n ?? 0) + Number(d.observations ?? 1); else out.set(k, { asset: ip(d.asset) || ip(d.dst_ip), published_ip: ip(d.asset) ? ip(d.dst_ip) : '', n: Number(d.observations ?? 1) }) }
  return [...out.values()].slice(0, max)
}
