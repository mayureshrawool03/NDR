// Decides whether an address may be sent to a public reputation service. Only globally routable unicast addresses qualify: a private, loopback, link-local, multicast,
// documentation or other special-purpose address is never a public threat indicator, and sending it out would also leak internal addressing.
import { normalizeIp } from '../inventory/model.ts'
import { ipScope } from '../v4/geo.ts'

export type IpClass = 'public' | 'private' | 'loopback' | 'link-local' | 'cgnat' | 'multicast' | 'reserved' | 'invalid'
export interface Classified { ip: string | null; family: 4 | 6 | 0; scope: IpClass; lookup_eligible: boolean; reason: string }

const REASON: Record<IpClass, string> = {
  public: 'Globally routable unicast address.',
  private: 'Private address space (RFC 1918 / IPv6 unique-local): internal asset inventory and NDR history apply; it is never sent to a public service.',
  loopback: 'Loopback address.', 'link-local': 'Link-local address.', cgnat: 'Shared (carrier-grade NAT, 100.64.0.0/10) address space: not globally routable.',
  multicast: 'Multicast address.', reserved: 'Reserved or special-purpose address (documentation, benchmarking, unspecified, 6to4, Teredo ...).', invalid: 'Not a valid IP address.',
}

/** Parses the 16 bytes of a normalised IPv6 address. */
function v6bytes(ip: string): number[] {
  const [head, tail = ''] = ip.split('::')
  const h = head ? head.split(':') : [], t = ip.includes('::') && tail ? tail.split(':') : []
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h
  return groups.flatMap((g) => { const n = parseInt(g || '0', 16); return [n >> 8, n & 255] })
}

export function classifyIp(raw: unknown): Classified {
  const text = typeof raw === 'string' ? raw.trim() : ''
  // normalizeIp accepts only canonical dotted quads / valid IPv6 and rejects leading zeros (read as octal by some tools), so what is sent is exactly what was meant
  const ip = text.length <= 45 ? normalizeIp(text) : null
  if (!ip) return { ip: null, family: 0, scope: 'invalid', lookup_eligible: false, reason: REASON.invalid }
  if (!ip.includes(':')) {
    const s = ipScope(ip).scope
    const scope: IpClass = s === 'invalid' ? 'invalid' : s
    return { ip, family: 4, scope, lookup_eligible: scope === 'public', reason: REASON[scope] }
  }
  const b = v6bytes(ip)
  // IPv4-mapped (::ffff:a.b.c.d) is classified by the embedded IPv4 address, but only the IPv4 form is ever looked up
  if (b.slice(0, 10).every((x) => x === 0) && b[10] === 255 && b[11] === 255) {
    const inner = classifyIp(b.slice(12).join('.'))
    return { ...inner, ip, family: 6, lookup_eligible: false, reason: `IPv4-mapped IPv6 address; the embedded ${inner.ip} is ${inner.scope}. Look up the IPv4 form instead.` }
  }
  let scope: IpClass
  if (b.every((x) => x === 0)) scope = 'reserved'                       // ::
  else if (b.slice(0, 15).every((x) => x === 0) && b[15] === 1) scope = 'loopback'
  else if ((b[0] & 0xfe) === 0xfc) scope = 'private'                    // fc00::/7
  else if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) scope = 'link-local' // fe80::/10
  else if (b[0] === 0xff) scope = 'multicast'
  else if ((b[0] & 0xe0) !== 0x20) scope = 'reserved'                   // outside 2000::/3 (global unicast)
  else if (b[0] === 0x20 && b[1] === 0x01 && b[2] <= 0x01) scope = 'reserved'                 // 2001::/23 IETF protocol assignments incl. Teredo
  else if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) scope = 'reserved' // 2001:db8::/32 documentation
  else if (b[0] === 0x20 && b[1] === 0x02) scope = 'reserved'           // 2002::/16 6to4
  else if (b[0] === 0x3f && b[1] === 0xff && (b[2] & 0xf0) === 0) scope = 'reserved' // 3fff::/20 documentation
  else scope = 'public'
  return { ip, family: 6, scope, lookup_eligible: scope === 'public', reason: REASON[scope] }
}
