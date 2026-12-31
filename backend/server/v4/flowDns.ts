// Reverse-DNS enrichment for the analysis report. Names are reported exactly as returned, never inferred.
//   NDR_REPORT_DNS=off              no lookups; the report says enrichment is unavailable
//   NDR_REPORT_DNS_SERVERS=a,b      resolvers for PUBLIC addresses (e.g. 1.1.1.1,8.8.8.8). Default: the server's own resolver, so no
//                                   destination list goes to a third party unless an operator asks for it.
//   NDR_REPORT_DNS_INTERNAL_SERVERS=a,b  resolvers asked FIRST for every non-public address (your corporate DNS). If they have no name, the
//                                   server's own resolver is asked too, so cluster-only names are kept. Non-public addresses never go to the public list.
// These settings apply to both the analysis report and the destination DNS panel.
//   NDR_REPORT_DNS_BUDGET_MS        total time allowed for lookups (default 20000)
import { Resolver } from 'node:dns/promises'
import { isIP } from 'node:net'
import { ipClass } from './flowReport.ts'

export type DnsStatus = 'found' | 'none' | 'failed' | 'not_completed'
export interface DnsResult { ip: string; status: DnsStatus; names: string[]; forward: 'yes' | 'no' | 'unverified' | ''; source: string; at: number }
export interface DnsReport { enabled: boolean; results: Map<string, DnsResult> }

export interface DnsClient { source: string; reverse(ip: string): Promise<string[]>; forward(name: string, family: 4 | 6): Promise<string[]> }

function nodeClient(servers: string[]): DnsClient {
  const r = new Resolver({ timeout: 2000, tries: 2 })
  if (servers.length) r.setServers(servers)
  return {
    source: `${servers.length ? 'Configured resolver' : 'Server resolver'} ${r.getServers().join(', ')}`,
    reverse: (ip) => r.reverse(ip),
    forward: (name, family) => (family === 6 ? r.resolve6(name) : r.resolve4(name)),
  }
}

export interface DnsConfig { enabled: boolean; publicServers: string[]; internalServers?: string[]; budgetMs: number }
const servers = (v: string | undefined) => (v ?? '').split(',').map((s) => s.trim()).filter(Boolean)
export const dnsConfig = (env: Record<string, string | undefined> = process.env): DnsConfig => ({
  enabled: (env.NDR_REPORT_DNS ?? 'on').toLowerCase() !== 'off',
  publicServers: servers(env.NDR_REPORT_DNS_SERVERS),
  internalServers: servers(env.NDR_REPORT_DNS_INTERNAL_SERVERS),
  budgetMs: Number(env.NDR_REPORT_DNS_BUDGET_MS) > 0 ? Number(env.NDR_REPORT_DNS_BUDGET_MS) : 20_000,
})

const NO_NAME = new Set(['ENOTFOUND', 'ENODATA'])
// compare IPv6 answers in one canonical spelling
const canon = (ip: string) => (isIP(ip) === 6 ? new URL(`http://[${ip}]`).hostname : ip)

export async function lookupOne(ip: string, c: DnsClient, now = () => Math.floor(Date.now() / 1000)): Promise<DnsResult> {
  const done = (status: DnsStatus, names: string[] = [], forward: DnsResult['forward'] = ''): DnsResult => ({ ip, status, names, forward, source: c.source, at: now() })
  let names: string[]
  try {
    names = [...new Set((await c.reverse(ip)).map((n) => n.replace(/\.$/, '').toLowerCase()))].sort()
  } catch (e) {
    return done(NO_NAME.has((e as NodeJS.ErrnoException).code ?? '') ? 'none' : 'failed')
  }
  if (!names.length) return done('none')
  // forward check: does any returned name point back at this address?
  let unanswered = false
  for (const n of names.slice(0, 10)) {
    try {
      if ((await c.forward(n, isIP(ip) === 6 ? 6 : 4)).some((a) => canon(a) === canon(ip))) return done('found', names, 'yes')
    } catch (e) {
      if (!NO_NAME.has((e as NodeJS.ErrnoException).code ?? '')) unanswered = true
    }
  }
  return done('found', names, unanswered ? 'unverified' : 'no')
}

export interface DnsClients { pub: DnsClient; own: DnsClient; internal?: DnsClient }
export function dnsClients(cfg: DnsConfig): DnsClients {
  const own = nodeClient([])
  return { own, pub: cfg.publicServers.length ? nodeClient(cfg.publicServers) : own, internal: cfg.internalServers?.length ? nodeClient(cfg.internalServers) : undefined }
}
/** The resolver asked first for an address. */
export const firstClient = (ip: string, c: DnsClients) => (ipClass(ip) === 'Public' ? c.pub : c.internal ?? c.own)

/** One address, with the routing above. A failure of the first resolver is not hidden by a "no name" answer from the second. */
export async function resolveIp(ip: string, c: DnsClients): Promise<DnsResult> {
  const first = await lookupOne(ip, firstClient(ip, c))
  if (ipClass(ip) === 'Public' || !c.internal || first.status === 'found') return first
  const second = await lookupOne(ip, c.own)
  if (second.status === 'found') return second
  const asked = `${first.source}; ${second.source}`
  return { ...(first.status === 'failed' ? first : second), source: asked }
}

export async function enrich(ips: string[], cfg: DnsConfig = dnsConfig(), clients?: DnsClients, concurrency = 12): Promise<DnsReport> {
  const results = new Map<string, DnsResult>()
  if (!cfg.enabled) return { enabled: false, results }
  const c = clients ?? dnsClients(cfg)
  let next = 0, expired = false
  const worker = async () => { while (!expired && next < ips.length) { const ip = ips[next++]; const r = await resolveIp(ip, c); if (!expired) results.set(ip, r) } }
  let timer: NodeJS.Timeout | undefined
  await Promise.race([
    Promise.all(Array.from({ length: concurrency }, worker)),
    new Promise<void>((r) => { timer = setTimeout(r, cfg.budgetMs) }),
  ])
  clearTimeout(timer)
  expired = true
  const at = Math.floor(Date.now() / 1000)
  for (const ip of ips) if (!results.has(ip)) results.set(ip, { ip, status: 'not_completed', names: [], forward: '', source: firstClient(ip, c).source, at })
  return { enabled: true, results }
}
