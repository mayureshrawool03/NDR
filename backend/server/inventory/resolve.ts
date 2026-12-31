// Destination -> server resolution. Pure (an in-memory index in, a verdict out). The rule that matters: a server is NAMED only when the inventory identifies it unambiguously;
// otherwise the answer is "unknown" with the reason. Nothing is inferred from hostnames, address ranges or neighbouring addresses.
//
// Palo Alto inbound sessions are DNAT'd: `dst_ip` is the PUBLISHED address the attacker used, `nat_dst_ip` is the address of the real server. East-west sessions are not translated.
// So an observation has up to two addresses (published, internal) and optionally a port; both are looked up and must agree.
import type { InvAsset, InvService } from './model.ts'

export interface Target {
  name: string; hostname: string; environment: string; role: string; criticality: string; owner: string
  public_ips: string[]; private_ips: string[]; shared_ips: string[]; services: InvService[]; k8s: InvAsset['k8s']
}
export interface Observed { published_ip: string | null; internal_ip: string | null; port: number | null; protocol: string | null }
export type UnknownCode = 'no_inventory' | 'no_address' | 'not_in_inventory' | 'ambiguous' | 'conflict'
export type Resolution =
  | { status: 'resolved'; target: Target; matched_by: ('private_ip' | 'public_ip' | 'shared_ip' | 'service_port')[]; confidence: 'high' | 'medium'; notes: string[]; observed: Observed }
  | { status: 'unknown'; code: UnknownCode; reason: string; candidates: string[]; observed: Observed }

export interface Index { size: number; byIp: Map<string, { asset: InvAsset; kind: 'host' | 'shared' }[]> }

export function buildIndex(assets: InvAsset[]): Index {
  const byIp = new Map<string, { asset: InvAsset; kind: 'host' | 'shared' }[]>()
  for (const a of assets) for (const i of a.ips) { const l = byIp.get(i.ip) ?? []; l.push({ asset: a, kind: i.kind }); byIp.set(i.ip, l) }
  return { size: assets.length, byIp }
}

export const targetOf = (a: InvAsset): Target => ({
  name: a.name, hostname: a.hostname, environment: a.environment, role: a.role, criticality: a.criticality, owner: a.owner,
  public_ips: a.ips.filter((i) => i.scope === 'public' && i.kind === 'host').map((i) => i.ip), private_ips: a.ips.filter((i) => i.scope === 'private' && i.kind === 'host').map((i) => i.ip),
  shared_ips: a.ips.filter((i) => i.kind === 'shared').map((i) => i.ip), services: a.services, k8s: a.k8s,
})

const usesPort = (a: InvAsset, port: number, proto: string | null) => a.services.some((s) => s.port === port && (s.protocol === 'any' || !proto || proto.toLowerCase() === s.protocol))
const names = (l: { asset: InvAsset }[]) => [...new Set(l.map((x) => x.asset.name))]

/**
 * `published_ip`: the address the sender used (firewall dst_ip). `internal_ip`: the translated address (nat_dst_ip) when there was one, else null.
 * For traffic that was not translated, pass the destination as `published_ip` only.
 */
export function resolveTarget(ix: Index, o: { published_ip?: string | null; internal_ip?: string | null; port?: number | null; protocol?: string | null }): Resolution {
  const pub = o.published_ip?.trim() || null
  let internal = o.internal_ip?.trim() || null
  if (internal && ['0.0.0.0', '::'].includes(internal)) internal = null
  if (internal && internal === pub) internal = null
  const observed: Observed = { published_ip: pub, internal_ip: internal, port: o.port ?? null, protocol: o.protocol ?? null }
  const unknown = (code: UnknownCode, reason: string, candidates: string[] = []): Resolution => ({ status: 'unknown', code, reason, candidates, observed })
  if (!pub && !internal) return unknown('no_address', 'The event carries no destination address.')
  if (ix.size === 0) return unknown('no_inventory', 'No server inventory has been imported, so the destination cannot be named.')

  const byInternal = internal ? ix.byIp.get(internal) ?? [] : []
  const byPub = pub ? ix.byIp.get(pub) ?? [] : []
  const notes: string[] = []
  const done = (a: InvAsset, by: ('private_ip' | 'public_ip' | 'shared_ip' | 'service_port')[], confidence: 'high' | 'medium'): Resolution => ({ status: 'resolved', target: targetOf(a), matched_by: by, confidence, notes, observed })

  const candidatesFor = (l: typeof byPub) => {
    // a shared address (load balancer, reverse proxy, NAT front) names several servers; the port narrows it only when exactly one of them offers that port
    const hosts = l.filter((x) => x.kind === 'host'), shared = l.filter((x) => x.kind === 'shared')
    return { hosts, shared }
  }

  // 1. The translated (real) address is the strongest evidence: look at it first.
  if (internal) {
    const { hosts, shared } = candidatesFor(byInternal)
    if (hosts.length === 1) {
      const a = hosts[0].asset
      const pubHosts = byPub.filter((x) => x.kind === 'host' && x.asset.name !== a.name)
      if (pubHosts.length) return unknown('conflict', `The published address ${pub} is inventoried for ${names(pubHosts).join(', ')}, but the firewall translated it to ${internal}, which is inventoried for ${a.name}. The inventory and the firewall disagree.`, [a.name, ...names(pubHosts)])
      const pubOk = byPub.some((x) => x.asset.name === a.name)
      if (pub && !pubOk) notes.push(`The published address ${pub} is not listed for ${a.name}.`)
      return done(a, pubOk ? ['private_ip', 'public_ip'] : ['private_ip'], pubOk ? 'high' : 'medium')
    }
    if (hosts.length > 1) return unknown('conflict', `${internal} is listed as the own address of ${hosts.length} servers (${names(hosts).join(', ')}).`, names(hosts))
    if (shared.length) {
      const list = names(shared)
      if (list.length === 1) return done(shared[0].asset, ['shared_ip'], 'medium')
      const port = o.port != null ? shared.filter((x) => usesPort(x.asset, o.port!, o.protocol ?? null)) : []
      if (port.length === 1) return done(port[0].asset, ['shared_ip', 'service_port'], 'medium')
      return unknown('ambiguous', `${internal} is shared by ${list.join(', ')}${o.port != null ? ` and port ${o.port} does not single out one of them` : ' and no port was available to choose between them'}.`, list)
    }
    // the translated address is not in the inventory: the published address alone must not name a server the firewall did not send the traffic to
    if (byPub.length) {
      const holders = names(byPub)
      return unknown('conflict', `The firewall translated ${pub} to ${internal}, which is not in the inventory. ${pub} is inventoried for ${holders.join(', ')}, but the traffic did not go to an address listed for ${holders.length > 1 ? 'any of them' : 'it'}.`, holders)
    }
    return unknown('not_in_inventory', `Neither ${pub ?? 'the published address'} nor the translated address ${internal} is in the inventory.`)
  }

  // 2. No translation: the one destination address is both.
  const { hosts, shared } = candidatesFor(byPub)
  if (hosts.length === 1 && !shared.length) {
    const a = hosts[0].asset
    // a public address that the inventory maps to a private address implies NAT; with no translated address in the event that mapping is unverified
    const privs = a.ips.filter((i) => i.scope === 'private' && i.kind === 'host')
    const isPublic = a.ips.find((i) => i.ip === pub)?.scope === 'public'
    if (isPublic && privs.length) notes.push(`The inventory maps ${pub} to ${privs.map((p) => p.ip).join(', ')}, but this event shows no translated address, so the mapping is not confirmed by the firewall log.`)
    return done(a, [isPublic ? 'public_ip' : 'private_ip'], isPublic && privs.length ? 'medium' : 'high')
  }
  if (hosts.length > 1) return unknown('conflict', `${pub} is listed as the own address of ${hosts.length} servers (${names(hosts).join(', ')}).`, names(hosts))
  if (hosts.length === 1 && shared.length) return unknown('conflict', `${pub} is listed as the own address of ${hosts[0].asset.name} and as a shared address of ${names(shared).join(', ')}.`, [...names(hosts), ...names(shared)])
  if (shared.length) {
    const list = names(shared)
    if (list.length === 1) return done(shared[0].asset, ['shared_ip'], 'medium')
    const port = o.port != null ? shared.filter((x) => usesPort(x.asset, o.port!, o.protocol ?? null)) : []
    if (port.length === 1) return done(port[0].asset, ['shared_ip', 'service_port'], 'medium')
    return unknown('ambiguous', `${pub} is shared by ${list.join(', ')}${o.port != null ? ` and port ${o.port} does not single out one of them` : ''}. No translated address was logged to tell them apart.`, list)
  }
  return unknown('not_in_inventory', `${pub} is not in the server inventory.`)
}

/** Rank used to compare criticality (unknown ranks below low: an unlisted weight is never assumed). */
export const CRIT_RANK: Record<string, number> = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 }
