// AWS public IP range index and IP lookup. Pure: no I/O, no clock except the `at` argument, so every result is reproducible and testable.
//
// Source: the official feed https://ip-ranges.amazonaws.com/ip-ranges.json ({ syncToken, createDate, prefixes[], ipv6_prefixes[] }).
// What a match means: the address is inside a range AWS publishes. It says where the address is hosted. It does NOT say whether a request from or
// to it is legitimate or abusive: AWS hosts both. Nothing in this module (or its callers) allowlists, blocks or suppresses anything.
// What a non-match means: the address is not in the ranges of the feed version used. It does NOT mean the address is safe.
import { isIP } from 'node:net'
import { ipClass } from '../v4/flowReport.ts'

export interface AwsEntry { prefix: string; service: string; region: string | null; network_border_group: string | null }
export type AwsStatus = 'aws' | 'not_in_aws' | 'private' | 'reserved' | 'invalid' | 'feed_unavailable'

export const LABELS: Record<AwsStatus, string> = {
  aws: 'AWS address',
  not_in_aws: 'Not found in current AWS ranges',
  private: 'Private address (not checked against AWS ranges)',
  reserved: 'Reserved or special-use address (not checked against AWS ranges)',
  invalid: 'Invalid IP address',
  feed_unavailable: 'AWS range data unavailable (not checked)',
}
export const NOTES: Record<AwsStatus, string> = {
  aws: 'AWS ownership shows where the address is hosted, not whether the traffic is legitimate or malicious: AWS hosts both. Review it with the behaviour in the alert and the expected business purpose of this traffic. This match does not allowlist, block or suppress anything.',
  not_in_aws: 'The address is not in the AWS ranges of this feed version. That does not make it safe.',
  private: 'Private addresses are not routable on the internet and are never in AWS public ranges.',
  reserved: 'Loopback, link-local, multicast, documentation, carrier-grade NAT and other special-use addresses are never in AWS public ranges.',
  invalid: 'The value is not a valid IPv4 or IPv6 address, so it was not checked.',
  feed_unavailable: 'No AWS range feed has been loaded, so this address was not checked. This is not a "not found" result.',
}

export interface FeedRef { create_date: string; create_epoch: number; sync_token: string }
export interface AwsLookup {
  input: string
  ip: string | null               // canonical text of the address that was checked (an IPv4-mapped IPv6 address is checked as its IPv4 form)
  family: 4 | 6 | null
  ipv4_mapped: boolean
  status: AwsStatus
  label: string
  /** most specific matching range, with the fields AWS publishes for it */
  range: string | null; service: string | null; region: string | null; network_border_group: string | null
  /** every service that lists this address across all matching ranges (AMAZON is a superset of the others) */
  services: string[]
  /** all matching entries, most specific first (AWS publishes the same address under several services) */
  matches: AwsEntry[]
  feed: FeedRef | null            // the feed version this answer came from, for audit
  feed_stale: boolean
  looked_up_at: number            // epoch seconds, UTC
  note: string
}

// ---------- address parsing ----------
export interface ParsedIp { family: 4 | 6; value: bigint; text: string; mapped: boolean }

function v4ToBig(s: string): bigint | null {
  const p = s.split('.')
  if (p.length !== 4) return null
  let v = 0n
  for (const x of p) { if (!/^\d{1,3}$/.test(x) || Number(x) > 255 || (x.length > 1 && x[0] === '0')) return null; v = (v << 8n) | BigInt(x) }
  return v
}
function v6ToBig(s: string): bigint | null {
  let str = s
  const dot = str.lastIndexOf('.')
  if (dot >= 0) { // embedded IPv4 tail, e.g. ::ffff:1.2.3.4
    const cut = str.lastIndexOf(':')
    const tail = v4ToBig(str.slice(cut + 1))
    if (tail === null) return null
    str = `${str.slice(0, cut + 1)}${(tail >> 16n).toString(16)}:${(tail & 0xffffn).toString(16)}`
  }
  const halves = str.split('::')
  if (halves.length > 2) return null
  const group = (h: string) => (h === '' ? [] : h.split(':'))
  const head = group(halves[0]), tail = halves.length === 2 ? group(halves[1]) : []
  const missing = 8 - head.length - tail.length
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null
  const parts = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill('0'), ...tail]
  let v = 0n
  for (const g of parts) { if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null; v = (v << 16n) | BigInt(`0x${g}`) }
  return v
}

/** null = not a valid address. Zone identifiers (fe80::1%eth0), ports, CIDRs, whitespace inside, and leading-zero octets are all invalid. */
export function parseIp(input: unknown): ParsedIp | null {
  if (typeof input !== 'string') return null
  const s = input.trim()
  if (!s || s.length > 45 || s.includes('%') || s.includes('/') || /\s/.test(s)) return null
  const fam = isIP(s)
  if (!fam) return null
  if (fam === 4) { const v = v4ToBig(s); return v === null ? null : { family: 4, value: v, text: s, mapped: false } }
  const v = v6ToBig(s)
  if (v === null) return null
  if (v >> 32n === 0xffffn) { // ::ffff:a.b.c.d is an IPv4 address carried in IPv6 notation
    const low = v & 0xffffffffn
    return { family: 4, value: low, text: [24n, 16n, 8n, 0n].map((sh) => String((low >> sh) & 0xffn)).join('.'), mapped: true }
  }
  return { family: 6, value: v, text: s.toLowerCase(), mapped: false }
}

// ---------- CIDR parsing ----------
export function parseCidr(c: unknown): { family: 4 | 6; value: bigint; len: number } | null {
  if (typeof c !== 'string') return null
  const i = c.indexOf('/')
  if (i < 1 || c.indexOf('/', i + 1) >= 0) return null
  const len = /^\d{1,3}$/.test(c.slice(i + 1)) ? Number(c.slice(i + 1)) : -1
  const addr = parseIp(c.slice(0, i))
  if (!addr || addr.mapped || len < 0 || len > (addr.family === 4 ? 32 : 128)) return null
  const bits = BigInt(addr.family === 4 ? 32 : 128)
  const mask = len === 0 ? 0n : ((1n << BigInt(len)) - 1n) << (bits - BigInt(len))
  if ((addr.value & mask) !== addr.value) return null // host bits set: not a canonical prefix, so not trusted
  return { family: addr.family, value: addr.value, len }
}

// ---------- index ----------
export interface AwsFeed {
  sync_token: string; create_date: string; create_epoch: number
  v4_prefixes: number; v6_prefixes: number; skipped: number
  lookup(a: ParsedIp): AwsEntry[]
}

/** The feed's createDate is "YYYY-MM-DD-HH-MM-SS" in UTC. */
export function parseCreateDate(s: unknown): number | null {
  const m = typeof s === 'string' ? /^(\d{4})-(\d{2})-(\d{2})-(\d{2})-(\d{2})-(\d{2})$/.exec(s) : null
  if (!m) return null
  const [y, mo, d, h, mi, se] = m.slice(1).map(Number)
  const t = Date.UTC(y, mo - 1, d, h, mi, se)
  const back = new Date(t)
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d || back.getUTCHours() !== h) return null
  return Math.floor(t / 1000)
}

export interface ParseOptions { minPrefixes?: number; maxSkippedShare?: number }
/** Real feed: about 10,000 IPv4 and 2,000 IPv6 prefixes. A feed far below that is truncated or wrong and must not replace a good one. */
export const MIN_PREFIXES = 1000

export function parseFeed(raw: unknown, o: ParseOptions = {}): AwsFeed {
  const bad = (m: string) => new Error(`AWS range feed rejected: ${m}`)
  if (!raw || typeof raw !== 'object') throw bad('not a JSON object')
  const j = raw as Record<string, unknown>
  const epoch = parseCreateDate(j.createDate)
  if (epoch === null) throw bad('createDate is missing or not in the YYYY-MM-DD-HH-MM-SS form')
  if (typeof j.syncToken !== 'string' || !j.syncToken || j.syncToken.length > 64) throw bad('syncToken is missing')
  if (!Array.isArray(j.prefixes) || !Array.isArray(j.ipv6_prefixes)) throw bad('prefixes or ipv6_prefixes is missing')
  const idx: Record<4 | 6, Map<number, Map<bigint, AwsEntry[]>>> = { 4: new Map(), 6: new Map() }
  let skipped = 0, n4 = 0, n6 = 0
  const add = (r: any, key: 'ip_prefix' | 'ipv6_prefix', fam: 4 | 6) => {
    const c = r && typeof r === 'object' ? parseCidr(r[key]) : null
    const service = r && typeof r.service === 'string' ? r.service.trim().slice(0, 64) : ''
    if (!c || c.family !== fam || !service) { skipped++; return }
    const clean = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, 64) : null)
    const e: AwsEntry = { prefix: r[key], service, region: clean(r.region), network_border_group: clean(r.network_border_group) }
    let byLen = idx[fam].get(c.len)
    if (!byLen) idx[fam].set(c.len, (byLen = new Map()))
    const list = byLen.get(c.value) ?? []
    if (!list.some((x) => x.service === e.service && x.region === e.region && x.network_border_group === e.network_border_group)) list.push(e)
    byLen.set(c.value, list)
    if (fam === 4) n4++; else n6++
  }
  for (const r of j.prefixes) add(r, 'ip_prefix', 4)
  for (const r of j.ipv6_prefixes) add(r, 'ipv6_prefix', 6)
  const total = n4 + n6
  if (total < (o.minPrefixes ?? MIN_PREFIXES)) throw bad(`only ${total} valid prefixes (expected thousands)`)
  if (skipped > (o.maxSkippedShare ?? 0.01) * (total + skipped)) throw bad(`${skipped} of ${total + skipped} entries are malformed`)
  const lens = { 4: [...idx[4].keys()].sort((a, b) => b - a), 6: [...idx[6].keys()].sort((a, b) => b - a) }
  return {
    sync_token: j.syncToken, create_date: j.createDate as string, create_epoch: epoch, v4_prefixes: n4, v6_prefixes: n6, skipped,
    lookup(a) {
      const bits = a.family === 4 ? 32n : 128n, out: AwsEntry[] = []
      for (const len of lens[a.family]) {
        const mask = len === 0 ? 0n : ((1n << BigInt(len)) - 1n) << (bits - BigInt(len))
        const hit = idx[a.family].get(len)?.get(a.value & mask)
        if (hit) out.push(...[...hit].sort((x, y) => x.service.localeCompare(y.service) || (x.region ?? '').localeCompare(y.region ?? '')))
      }
      return out // longest prefix first
    },
  }
}

// ---------- lookup ----------
export interface FeedState { feed: AwsFeed | null; stale: boolean }

/** Order services so the specific ones come first; AMAZON covers everything AWS owns and says little. */
export const servicesOf = (m: AwsEntry[]) => [...new Set(m.map((e) => e.service))].sort((a, b) => Number(a === 'AMAZON') - Number(b === 'AMAZON') || a.localeCompare(b))

/**
 * One address. Order of decisions: invalid -> private / reserved (never checked against AWS public ranges, reported separately) -> feed unavailable
 * -> AWS match -> not found. A missing feed is never reported as "not found", and a stale feed still answers but is flagged `feed_stale`.
 */
export function lookupIp(input: unknown, st: FeedState, at: number): AwsLookup {
  const text = typeof input === 'string' ? input : String(input ?? '')
  const base = { input: text.slice(0, 64), range: null, service: null, region: null, network_border_group: null, services: [] as string[], matches: [] as AwsEntry[], looked_up_at: at }
  const ref: FeedRef | null = st.feed ? { create_date: st.feed.create_date, create_epoch: st.feed.create_epoch, sync_token: st.feed.sync_token } : null
  const done = (status: AwsStatus, p: ParsedIp | null, extra: Partial<AwsLookup> = {}): AwsLookup =>
    ({ ...base, ip: p?.text ?? null, family: p?.family ?? null, ipv4_mapped: !!p?.mapped, status, label: LABELS[status], feed: ref, feed_stale: !!st.feed && st.stale, note: NOTES[status], ...extra })
  const p = parseIp(input)
  if (!p) return done('invalid', null)
  const cls = ipClass(p.text)
  if (cls === 'Private') return done('private', p)
  if (cls === 'Special') return done('reserved', p)
  if (!st.feed) return done('feed_unavailable', p, { feed: null, feed_stale: false })
  const m = st.feed.lookup(p)
  if (!m.length) return done('not_in_aws', p)
  const top = m[0]
  return done('aws', p, { range: top.prefix, service: servicesOf(m.filter((e) => e.prefix === top.prefix))[0] ?? top.service, region: top.region, network_border_group: top.network_border_group, services: servicesOf(m), matches: m })
}
