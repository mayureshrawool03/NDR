// Shared-infrastructure knowledge: which addresses belong to a cloud provider, a CDN, a reverse proxy or shared hosting. Used ONLY to make blocking SAFER:
//   * a match NEVER makes an address malicious (see analysis.ts: ownership is not an input to any detection);
//   * a match can stop a block from being recommended (a CDN or proxy in front of the website) or demand extra review (a cloud address).
// Knowing nothing is reported as UNKNOWN, never as "not shared". Sources, in order: operator-supplied range file (TI_PROVIDER_RANGES_FILE), the small built-in Cloudflare list,
// and the descriptors in the reputation cache (ISP / usage type) as a weaker hint.
import { readFileSync } from 'node:fs'
import { all } from '../auth/db.ts'
import { cidrContainsIp, parseCidr, type Cidr } from './ioc.ts'

export type SharedKind = 'cloud' | 'cdn' | 'proxy' | 'shared_hosting'
export interface Range { provider: string; kind: SharedKind; cidr: Cidr; text: string; source: string }

// Cloudflare publishes these at https://www.cloudflare.com/ips/ ; they change rarely. Built in because a CDN in front of the website is the highest-impact case for a block.
// Verify against the live list when you review this module; operator files take precedence.
const CLOUDFLARE_V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22']
const CLOUDFLARE_V6 = ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']

const make = (provider: string, kind: SharedKind, list: string[], source: string): Range[] => list.flatMap((t) => { const c = parseCidr(t); return c.ok ? [{ provider, kind, cidr: c.cidr, text: `${c.cidr.base}/${c.cidr.prefix}`, source }] : [] })
export const BUILTIN: Range[] = [...make('Cloudflare', 'cdn', CLOUDFLARE_V4, 'built-in list (cloudflare.com/ips)'), ...make('Cloudflare', 'cdn', CLOUDFLARE_V6, 'built-in list (cloudflare.com/ips)')]

/**
 * Accepted file shapes (anything else is an error, never a silent empty list):
 *   { "providers": [ { "provider": "AWS", "kind": "cloud", "ranges": ["13.248.0.0/16", ...] }, ... ] }
 *   the AWS ip-ranges.json shape: { "prefixes": [ { "ip_prefix": "...", "service": "..." } ], "ipv6_prefixes": [ { "ipv6_prefix": "..." } ] }  -> provider "AWS", kind cloud
 */
export function parseProviderFile(text: string, source: string): { ranges: Range[]; skipped: number } {
  const j = JSON.parse(text)
  const out: Range[] = []; let skipped = 0
  const add = (provider: string, kind: SharedKind, list: unknown[]) => { for (const t of list) { const r = make(provider, kind, [String(t)], source); if (r.length) out.push(...r); else skipped++ } }
  if (Array.isArray(j?.providers)) for (const p of j.providers) { if (!p || typeof p.provider !== 'string' || !['cloud', 'cdn', 'proxy', 'shared_hosting'].includes(p.kind) || !Array.isArray(p.ranges)) throw new Error('each provider needs provider, kind (cloud|cdn|proxy|shared_hosting) and ranges'); add(p.provider.slice(0, 60), p.kind, p.ranges) }
  else if (Array.isArray(j?.prefixes)) { add('AWS', 'cloud', j.prefixes.map((x: any) => x?.ip_prefix)); if (Array.isArray(j.ipv6_prefixes)) add('AWS', 'cloud', j.ipv6_prefixes.map((x: any) => x?.ipv6_prefix)) }
  else throw new Error('unrecognised provider range file')
  return { ranges: out, skipped }
}

let loaded: { at: number; ranges: Range[]; file: string; error: string | null } | null = null
export function providerRanges(file = process.env.TI_PROVIDER_RANGES_FILE ?? ''): { ranges: Range[]; file: string; error: string | null; operator_ranges: number } {
  if (loaded && loaded.file === file && Date.now() - loaded.at < 600_000) return { ranges: loaded.ranges, file, error: loaded.error, operator_ranges: loaded.ranges.length - BUILTIN.length }
  let ranges = [...BUILTIN], error: string | null = null
  if (file) { try { ranges = [...parseProviderFile(readFileSync(file, 'utf8'), `operator file ${file.split('/').pop()}`).ranges, ...BUILTIN] } catch (e) { error = `provider range file could not be used: ${(e as Error).message.slice(0, 160)}` } }
  loaded = { at: Date.now(), ranges, file, error }
  return { ranges, file, error, operator_ranges: ranges.length - BUILTIN.length }
}
export const resetProviderCache = () => { loaded = null }

export interface Ownership { shared: 'yes' | 'unknown'; kind: SharedKind | null; provider: string | null; basis: 'range' | 'reputation' | 'none'; detail: string; ranges_loaded: number; operator_ranges: number }

const HINT: [RegExp, SharedKind, string][] = [
  [/content delivery|cdn\b|cloudflare|akamai|fastly|cloudfront|incapsula|imperva|stackpath|bunny/i, 'cdn', 'CDN'],
  [/amazon|aws|microsoft|azure|google|oracle cloud|alibaba|aliyun|tencent|digitalocean|linode|vultr|ovh|hetzner|scaleway|rackspace|ibm cloud/i, 'cloud', 'cloud / hosting provider'],
  [/data center|web hosting|hosting|transit|colocation/i, 'shared_hosting', 'data-center / hosting'],
]

/** The loaded range an address (or a network that contains a range's base) falls in. Pure given the loaded ranges; operator ranges come first. */
export function matchRange(target: { cidr?: Cidr }, ips: string[]): Range | null {
  const { ranges } = providerRanges()
  return ranges.find((r) => ips.some((ip) => cidrContainsIp(r.cidr, ip))) ?? ranges.find((r) => target.cidr && cidrContainsIp(target.cidr, r.cidr.base)) ?? null
}

/** Ownership of a target (address or network). */
export async function ownershipOf(target: { kind: 'ip' | 'cidr'; text: string; cidr?: Cidr }, ips: string[]): Promise<Ownership> {
  const { ranges, error, operator_ranges } = providerRanges()
  const hit = matchRange(target, ips)
  if (hit) return { shared: 'yes', kind: hit.kind, provider: hit.provider, basis: 'range', detail: `${target.text} is inside ${hit.provider} range ${hit.text} (${hit.source}).`, ranges_loaded: ranges.length, operator_ranges }
  // weaker hint: what the reputation provider said about the address, if it was ever looked up (never triggers a lookup here)
  for (const ip of ips.slice(0, 2)) {
    const r = await all<any>('SELECT data FROM intel_ip_reputation WHERE ip = ?', ip).catch(() => [])
    const d = r[0]?.data
    if (d && (d.isp || d.usage_type || d.domain)) {
      const text = `${d.isp ?? ''} ${d.usage_type ?? ''} ${d.domain ?? ''}`
      for (const [re, kind, label] of HINT) if (re.test(text)) return { shared: 'yes', kind, provider: String(d.isp ?? d.domain ?? 'unknown').slice(0, 80), basis: 'reputation', detail: `The cached reputation record describes ${ip} as ${label} (ISP "${String(d.isp ?? '').slice(0, 60)}", usage "${String(d.usage_type ?? '').slice(0, 40)}"). This is a hint from a third party, not proof.`, ranges_loaded: ranges.length, operator_ranges }
    }
  }
  return { shared: 'unknown', kind: null, provider: null, basis: 'none', detail: `Not found in the ${ranges.length} loaded provider range(s)${operator_ranges ? '' : ' (only the built-in Cloudflare list is loaded; set TI_PROVIDER_RANGES_FILE for cloud providers)'}. That is NOT proof the address is dedicated: whether it is shared infrastructure is UNKNOWN.${error ? ` ${error}` : ''}`, ranges_loaded: ranges.length, operator_ranges }
}
