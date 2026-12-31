// Indicator parsing, normalisation and validation. Pure functions (no I/O), so every rule is unit-tested without a database.
// Rules that matter:
//   * Defanged text ("1[.]2[.]3[.]4", "hxxp", "example[dot]com") is restored; the ORIGINAL text is always kept next to the normalised value.
//   * Every address, domain, hash and network is validated. A malformed or ambiguous token is REJECTED with a reason; it never becomes a detection or an enforcement input.
//   * Shorthand lists as printed in advisories ("193.37.32.72, .90, .103" / "45.92.229.1-11") are expanded to explicit addresses, never to a wider network than printed.
//   * Addresses that cannot be an internet indicator (private, loopback, link-local, multicast, reserved) are rejected: matching them would flag internal traffic.
//   * A network indicator broader than the configured limit is rejected (default /24 for IPv4, /64 for IPv6), so one line in a file can never describe a large range.
import { domainToASCII } from 'node:url'
import net from 'node:net'
import { classifyIp } from '../intel/classify.ts'
import { normalizeIp } from '../inventory/model.ts'

export const IOC_TYPES = ['ip', 'cidr', 'domain', 'sha256', 'file_name', 'file_name_pattern', 'ja3s', 'tls_cert_subject', 'http_header', 'http_uri_path', 'user_agent', 'tcp_magic', 'sni_domain', 'body_sha256'] as const
export type IocType = (typeof IOC_TYPES)[number]
export const isIocType = (t: unknown): t is IocType => typeof t === 'string' && (IOC_TYPES as readonly string[]).includes(t)

/**
 * What telemetry would be needed to match each type, and whether this platform HAS it. The firewall traffic log has addresses, ports, zones, bytes and actions; the threat log adds
 * a URL/file name field. There is no DNS, SNI, TLS, HTTP header/URI/body, file-hash or endpoint data, so those types are stored for reference and can never produce a match.
 */
export const TYPE_INFO: Record<IocType, { label: string; matchable: boolean; telemetry: string; needs?: string }> = {
  ip: { label: 'IP address', matchable: true, telemetry: 'traffic_logs and threat_logs source/destination address (and NAT address)' },
  cidr: { label: 'Network (CIDR)', matchable: true, telemetry: 'traffic_logs and threat_logs source/destination address' },
  domain: { label: 'Domain', matchable: true, telemetry: 'threat_logs URL field only (traffic_logs carries no domain)', needs: 'DNS, proxy or TLS-SNI logs for complete domain coverage' },
  sha256: { label: 'SHA-256 hash', matchable: false, telemetry: 'none', needs: 'endpoint (EDR) or file-analysis telemetry with file hashes' },
  file_name: { label: 'File name', matchable: true, telemetry: 'threat_logs URL/file-name field (weak indicator: a name alone is not proof)', needs: 'endpoint file telemetry for reliable coverage' },
  file_name_pattern: { label: 'File name pattern', matchable: false, telemetry: 'none', needs: 'endpoint file telemetry; the advisory prints a range or wildcard that is not expanded' },
  ja3s: { label: 'JA3S fingerprint', matchable: false, telemetry: 'none', needs: 'TLS handshake metadata (Zeek, Suricata or a TLS-inspecting gateway)' },
  tls_cert_subject: { label: 'TLS certificate subject', matchable: false, telemetry: 'none', needs: 'TLS certificate metadata' },
  http_header: { label: 'HTTP header', matchable: false, telemetry: 'none', needs: 'decrypted HTTP request headers' },
  http_uri_path: { label: 'HTTP URI path', matchable: false, telemetry: 'none', needs: 'HTTP request URIs (proxy, WAF or web-server logs)' },
  user_agent: { label: 'User agent', matchable: false, telemetry: 'none', needs: 'HTTP request headers' },
  tcp_magic: { label: 'TCP payload marker', matchable: false, telemetry: 'none', needs: 'packet payload inspection' },
  sni_domain: { label: 'TLS SNI / DNS name (context)', matchable: false, telemetry: 'none', needs: 'DNS query or TLS-SNI logs' },
  body_sha256: { label: 'HTTP response body hash', matchable: false, telemetry: 'none', needs: 'HTTP response bodies' },
}

export interface Reject { code: string; message: string }
export type Parsed = { ok: true; type: IocType; normalized: string; warnings: string[] } | { ok: false; type: IocType | null; reject: Reject }

// ---------------------------------------------------------------- text hygiene
// control, zero-width, bidirectional-override characters: removed so a hidden character cannot make two different strings look identical or smuggle markup into the UI
const HIDDEN = /[\u0000-\u001f\u007f​-‏‪-‮⁠⁦-⁩﻿]/g

/** Restores common defanging. Keeps everything else as it was so the result is still recognisably the same indicator. */
export function defang(raw: string): string {
  let t = raw.replace(HIDDEN, '').trim()
  t = t.replace(/^[\s•*>"'`]+|[\s"'`,;]+$/g, '')
  t = t.replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)|\\\./gi, '.')
  t = t.replace(/\[\s*:\s*\]|\(\s*:\s*\)/g, ':').replace(/\[\s*\/\s*\]/g, '/')
  t = t.replace(/^hxxp(s?)/i, 'http$1').replace(/^h\*\*p(s?)/i, 'http$1').replace(/^fxp/i, 'ftp')
  return t
}

// ---------------------------------------------------------------- IPv4 arithmetic
export const v4ToInt = (ip: string): number => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0)
export const intToV4 = (n: number): string => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
const isV4 = (s: string) => net.isIPv4(s) && s.split('.').every((o) => o === String(Number(o)))

export interface Cidr { family: 4 | 6; base: string; prefix: number }
/** Parses "a.b.c.d/n" or an IPv6 "addr/n". The network address is canonicalised (host bits cleared); the caller is told when that changed it. */
export function parseCidr(text: string): { ok: true; cidr: Cidr; changed: boolean } | { ok: false; message: string } {
  const m = /^([^/\s]+)\/(\d{1,3})$/.exec(text)
  if (!m) return { ok: false, message: 'not in address/prefix form' }
  const prefix = Number(m[2])
  if (isV4(m[1])) {
    if (prefix < 0 || prefix > 32) return { ok: false, message: 'IPv4 prefix must be 0 to 32' }
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
    const base = (v4ToInt(m[1]) & mask) >>> 0
    return { ok: true, cidr: { family: 4, base: intToV4(base), prefix }, changed: intToV4(base) !== m[1] }
  }
  const v6 = normalizeIp(m[1])
  if (v6 && v6.includes(':')) {
    if (prefix < 0 || prefix > 128) return { ok: false, message: 'IPv6 prefix must be 0 to 128' }
    const b = v6bytes(v6)
    for (let i = 0; i < 16; i++) { const keep = Math.max(0, Math.min(8, prefix - i * 8)); b[i] &= keep === 0 ? 0 : (0xff << (8 - keep)) & 0xff }
    const base = bytesToV6(b)
    return { ok: true, cidr: { family: 6, base, prefix }, changed: base !== v6 }
  }
  return { ok: false, message: 'the address part is not a valid IP address' }
}
function v6bytes(ip: string): number[] {
  const [head, tail = ''] = ip.split('::')
  const h = head ? head.split(':') : [], t = ip.includes('::') && tail ? tail.split(':') : []
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h
  return groups.flatMap((g) => { const n = parseInt(g || '0', 16); return [n >> 8, n & 255] })
}
function bytesToV6(b: number[]): string {
  const g = Array.from({ length: 8 }, (_, i) => ((b[i * 2] << 8) | b[i * 2 + 1]).toString(16))
  return normalizeIp(g.join(':')) ?? g.join(':')
}
/** Number of addresses in a network, as a plain number (IPv6 capped at 2^53 for display purposes only). */
export const cidrSize = (c: Cidr) => (c.family === 4 ? 2 ** (32 - c.prefix) : 2 ** Math.min(53, 128 - c.prefix))
export function cidrContainsIp(c: Cidr, ip: string): boolean {
  if (c.family === 4) { if (!isV4(ip)) return false; const mask = c.prefix === 0 ? 0 : (0xffffffff << (32 - c.prefix)) >>> 0; return ((v4ToInt(ip) & mask) >>> 0) === v4ToInt(c.base) }
  const n = normalizeIp(ip); if (!n || !n.includes(':')) return false
  const a = v6bytes(n), b = v6bytes(c.base)
  for (let i = 0; i < 16; i++) { const keep = Math.max(0, Math.min(8, c.prefix - i * 8)); const m = keep === 0 ? 0 : (0xff << (8 - keep)) & 0xff; if ((a[i] & m) !== (b[i] & m)) return false }
  return true
}

export const LIMITS = { maxV4PrefixBreadth: 24, maxV6PrefixBreadth: 64, maxExpandPerEntry: 512, domain: 253, text: 300 }

// ---------------------------------------------------------------- single indicators
const FILE_EXT = new Set(['jsp', 'jspx', 'war', 'jar', 'py', 'sh', 'bash', 'ps1', 'bat', 'cmd', 'exe', 'dll', 'so', 'dat', 'bin', 'tar', 'gz', 'zip', 'b64', 'xml', 'txt', 'csv', 'sql', 'out', 'js', 'php', 'asp', 'aspx', 'pl', 'rb', 'json', 'log', 'conf', 'cfg', 'ini', 'tmp'])

export function parseIp(raw: string, opts: { allowPrivate?: boolean } = {}): Parsed {
  const t = defang(raw)
  const ip = t.length <= 45 ? normalizeIp(t) : null
  if (!ip) return { ok: false, type: 'ip', reject: { code: 'invalid_ip', message: `"${clip(t)}" is not a valid IP address (octets must be 0-255 with no leading zeros)` } }
  const c = classifyIp(ip)
  if (!opts.allowPrivate && c.scope !== 'public') return { ok: false, type: 'ip', reject: { code: 'not_public', message: `${ip} is a ${c.scope} address, not a public internet indicator; matching it would flag internal traffic` } }
  return { ok: true, type: 'ip', normalized: ip, warnings: [] }
}

export function parseCidrIndicator(raw: string, limits = LIMITS): Parsed {
  const t = defang(raw)
  const r = parseCidr(t)
  if (!r.ok) return { ok: false, type: 'cidr', reject: { code: 'invalid_cidr', message: `"${clip(t)}": ${r.message}` } }
  const { cidr } = r
  const floor = cidr.family === 4 ? limits.maxV4PrefixBreadth : limits.maxV6PrefixBreadth
  if (cidr.prefix < floor) return { ok: false, type: 'cidr', reject: { code: 'range_too_broad', message: `${cidr.base}/${cidr.prefix} is broader than the allowed /${floor}. A wide network is never imported from a single line; list the addresses or a narrower range` } }
  if (cidr.prefix === (cidr.family === 4 ? 32 : 128)) return parseIp(cidr.base)   // a /32 is just an address
  const first = classifyIp(cidr.base)
  if (first.scope !== 'public') return { ok: false, type: 'cidr', reject: { code: 'not_public', message: `${cidr.base}/${cidr.prefix} starts in ${first.scope} address space` } }
  const norm = `${cidr.base}/${cidr.prefix}`
  return { ok: true, type: 'cidr', normalized: norm, warnings: r.changed ? [`host bits were cleared: stored as ${norm}`] : [] }
}

export function parseDomain(raw: string, type: 'domain' | 'sni_domain' = 'domain'): Parsed {
  let t = defang(raw).toLowerCase()
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(t)) { try { t = new URL(t).hostname } catch { return { ok: false, type, reject: { code: 'invalid_domain', message: `"${clip(t)}" is not a valid URL` } } } }
  t = t.replace(/\.$/, '')
  const bad = (m: string, code = 'invalid_domain'): Parsed => ({ ok: false, type, reject: { code, message: `"${clip(t)}" ${m}` } })
  if (!t) return bad('is empty')
  if (t.includes('*')) return bad('contains a wildcard; list the exact domain', 'wildcard')
  if (net.isIP(t)) return bad('is an IP address, not a domain', 'is_ip')
  const a = domainToASCII(t)
  if (!a || a.length > LIMITS.domain) return bad('is not a valid domain name')
  const labels = a.split('.')
  if (labels.length < 2) return bad('has a single label; a domain needs a registrable name and a TLD')
  for (const l of labels) if (!/^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(l)) return bad(`has an invalid label "${clip(l, 20)}"`)
  const tld = labels[labels.length - 1]
  if (!/^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) return bad('has an invalid top-level domain')
  return { ok: true, type, normalized: a, warnings: a !== t ? [`internationalised name stored as ${a}`] : [] }
}

export function parseSha256(raw: string, type: 'sha256' | 'body_sha256' = 'sha256'): Parsed {
  const t = defang(raw).replace(/^sha-?256[:=\s]+/i, '').toLowerCase()
  if (/^[0-9a-f]{64}$/.test(t)) return /^0{64}$/.test(t) ? { ok: false, type, reject: { code: 'invalid_hash', message: 'all-zero hash' } } : { ok: true, type, normalized: t, warnings: [] }
  const len = /^[0-9a-f]+$/.test(t) ? t.length : 0
  const why = len === 32 ? 'looks like an MD5 hash; only SHA-256 is accepted' : len === 40 ? 'looks like a SHA-1 hash; only SHA-256 is accepted' : `is not a SHA-256 hash (64 hexadecimal characters expected, got ${len || 'non-hex'} )`
  return { ok: false, type, reject: { code: 'invalid_hash', message: `"${clip(t, 70)}" ${why}` } }
}

export function parseFileName(raw: string): Parsed {
  const t = raw.replace(HIDDEN, '').trim()
  if (!t || t.length > 200) return { ok: false, type: 'file_name', reject: { code: 'invalid_file_name', message: 'file name is empty or longer than 200 characters' } }
  if (/[\\/<>:"|?*\u0000]/.test(t)) return { ok: false, type: 'file_name', reject: { code: 'invalid_file_name', message: `"${clip(t)}" contains path or reserved characters; give the bare file name` } }
  return { ok: true, type: 'file_name', normalized: t.toLowerCase(), warnings: [] }
}

/** Reference-only values (fingerprints, headers, paths ...): bounded, printable, kept verbatim. */
function parseReference(type: IocType, raw: string): Parsed {
  const t = raw.replace(HIDDEN, '').trim()
  if (!t || t.length > LIMITS.text) return { ok: false, type, reject: { code: 'invalid_value', message: `${TYPE_INFO[type].label} is empty or longer than ${LIMITS.text} characters` } }
  if (type === 'ja3s' && !/^[0-9a-f]{32}$/i.test(t)) return { ok: false, type, reject: { code: 'invalid_value', message: 'a JA3S fingerprint is 32 hexadecimal characters' } }
  return { ok: true, type, normalized: type === 'ja3s' ? t.toLowerCase() : t, warnings: [] }
}

/** Guess the type of a bare value. File names are never guessed from a domain-looking string with a file extension. */
export function detectType(raw: string): IocType | null {
  const t = defang(raw)
  if (/^[0-9a-f]{64}$/i.test(t)) return 'sha256'
  if (/\/\d{1,3}$/.test(t)) return 'cidr'
  if (net.isIP(t) || /^\d{1,3}(\.\d{1,3}){3}([,\s-]|$)/.test(t)) return 'ip'
  const ext = t.toLowerCase().split('.').pop() ?? ''
  if (FILE_EXT.has(ext)) return 'file_name'
  if (parseDomain(t).ok) return 'domain'
  return null
}

export function parseSingle(type: IocType, raw: string, limits = LIMITS): Parsed {
  switch (type) {
    case 'ip': return parseIp(raw)
    case 'cidr': return parseCidrIndicator(raw, limits)
    case 'domain': case 'sni_domain': return parseDomain(raw, type)
    case 'sha256': case 'body_sha256': return parseSha256(raw, type)
    case 'file_name': return parseFileName(raw)
    default: return parseReference(type, raw)
  }
}

// ---------------------------------------------------------------- shorthand address lists (as printed in advisories)
export interface Expansion { addresses: string[]; rejected: { token: string; code: string; message: string }[]; shorthand: boolean }

/**
 * "193.37.32.72, .90, .103, .105"   -> four addresses in 193.37.32.0/24
 * "45.92.229.1-11"                  -> .1 to .11
 * "173.239.211.147-175, 234-251"    -> two runs in one /24
 * "111.68.4.13 -.14", ".131-.36"    -> the second is REJECTED (range end below its start: probably a typo for .136) and nothing is guessed
 * Only the last octet may vary, so the largest possible expansion is one /24. A token that is not understood is rejected on its own; the rest of the line still imports.
 */
export function expandAddressList(raw: string): Expansion {
  const text = defang(raw).replace(/[‐-―−]/g, '-').replace(/\s*-\s*/g, '-')
  const out: string[] = [], rejected: Expansion['rejected'] = []
  const tokens = text.split(/[,;]\s*|\s+/).map((s) => s.trim()).filter(Boolean)
  const shorthand = tokens.length > 1 || /-/.test(text)
  let prefix = ''
  const reject = (token: string, code: string, message: string) => rejected.push({ token, code, message })
  const push = (last: number, token: string): boolean => { if (last < 0 || last > 255) { reject(token, 'invalid_ip', `last octet ${last} is outside 0-255`); return false } out.push(`${prefix}${last}`); return true }
  const octet = (s: string) => (/^\d{1,3}$/.test(s) && String(Number(s)) === s ? Number(s) : null)
  for (const tok of tokens) {
    const full = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})(?:-(?:\1\.)?\.?(\d{1,3}))?$/.exec(tok)
    if (full) {
      const a = octet(full[2]), b = full[3] === undefined ? null : octet(full[3])
      if (full[2] !== undefined && a === null) { reject(tok, 'invalid_ip', 'octets must not have leading zeros'); continue }
      if (full[1].split('.').some((o) => octet(o) === null || Number(o) > 255)) { reject(tok, 'invalid_ip', 'octets must be 0-255 with no leading zeros'); continue }
      prefix = `${full[1]}.`
      if (b === null && full[3] === undefined) { push(a!, tok); continue }
      if (b === null || b > 255) { reject(tok, 'invalid_ip', 'range end is not a valid last octet (0-255)'); continue }
      if (b < a!) { reject(tok, 'ambiguous_range', `range end ${b} is below its start ${a}; likely a typo in the source, so nothing was imported for this token`); continue }
      for (let i = a!; i <= b; i++) push(i, tok)
      continue
    }
    const rel = /^\.?(\d{1,3})(?:-\.?(\d{1,3}))?$/.exec(tok)
    if (!rel || !prefix) { reject(tok, 'unparsable', prefix ? 'not an address, a last-octet or a last-octet range' : 'a shorthand token before any full address'); continue }
    const a = octet(rel[1]), b = rel[2] === undefined ? null : octet(rel[2])
    if (a === null || a > 255 || (rel[2] !== undefined && (b === null || b > 255))) { reject(tok, 'invalid_ip', 'octets must be 0-255 with no leading zeros'); continue }
    if (b === null) { push(a, tok); continue }
    if (b < a) { reject(tok, 'ambiguous_range', `range end ${b} is below its start ${a}; likely a typo in the source (for example .131-.36), so nothing was imported for this token`); continue }
    for (let i = a; i <= b; i++) push(i, tok)
  }
  if (out.length > LIMITS.maxExpandPerEntry) return { addresses: [], rejected: [{ token: clip(text, 40), code: 'too_many', message: `expands to ${out.length} addresses (limit ${LIMITS.maxExpandPerEntry} per entry)` }], shorthand }
  return { addresses: [...new Set(out)], rejected, shorthand }
}

const clip = (s: string, n = 60) => (s.length > n ? `${s.slice(0, n)}...` : s)

// ---------------------------------------------------------------- a raw entry -> normalised indicators
export interface RawEntry {
  raw: string
  type_hint?: string | null
  source_id: string
  section?: string
  note?: string
  file_name?: string
  classification?: string | null
  confidence?: number | null
  expires_at?: number | null
}
export interface Normalised { type: IocType; normalized: string; original: string; expanded_from: string | null; warnings: string[] }
export interface EntryResult { entry: RawEntry; items: Normalised[]; rejects: { token: string; code: string; message: string }[] }

/** One input line can produce several indicators (shorthand list) and several rejections. */
export function normaliseEntry(e: RawEntry, limits = LIMITS): EntryResult {
  const original = e.raw.replace(HIDDEN, '').trim()
  const rejects: EntryResult['rejects'] = []
  const items: Normalised[] = []
  if (!original) return { entry: e, items, rejects: [{ token: '', code: 'empty', message: 'empty value' }] }
  if (original.length > 2000) return { entry: e, items, rejects: [{ token: clip(original, 40), code: 'too_long', message: 'entry is longer than 2000 characters' }] }
  const hinted = e.type_hint && String(e.type_hint).trim() ? String(e.type_hint).trim().toLowerCase() : null
  if (hinted && !isIocType(hinted)) return { entry: e, items, rejects: [{ token: clip(original), code: 'unknown_type', message: `unknown indicator type "${clip(hinted, 30)}"` }] }
  const type = (hinted as IocType | null) ?? detectType(original)
  if (!type) return { entry: e, items, rejects: [{ token: clip(original), code: 'unknown_type', message: 'the type could not be determined; give it explicitly' }] }
  if (type === 'ip' && defang(original).includes(':')) {            // IPv6 is never a shorthand list
    const p = parseIp(original)
    if (p.ok) items.push({ type: 'ip', normalized: p.normalized, original, expanded_from: null, warnings: p.warnings }); else rejects.push({ token: clip(original), code: p.reject.code, message: p.reject.message })
    return { entry: e, items, rejects }
  }
  if (type === 'ip') {
    const ex = expandAddressList(original)
    for (const r of ex.rejected) rejects.push(r)
    for (const a of ex.addresses) {
      const p = parseIp(a)
      if (p.ok) items.push({ type: 'ip', normalized: p.normalized, original, expanded_from: ex.shorthand ? original : null, warnings: p.warnings })
      else rejects.push({ token: a, code: p.reject.code, message: p.reject.message })
    }
    return { entry: e, items, rejects }
  }
  const p = parseSingle(type, original, limits)
  if (p.ok) items.push({ type: p.type, normalized: p.normalized, original, expanded_from: null, warnings: p.warnings })
  else rejects.push({ token: clip(original), code: p.reject.code, message: p.reject.message })
  return { entry: e, items, rejects }
}

/** The key two indicators share when they are the same thing. */
export const iocKey = (type: string, normalized: string) => `${type}|${normalized}`

/** Does this indicator's address (or network) contain `ip`? Used by tests and by the safety assessment. */
export function iocCoversIp(type: IocType, normalized: string, ip: string): boolean {
  if (type === 'ip') return normalized === (normalizeIp(ip) ?? ip)
  if (type === 'cidr') { const c = parseCidr(normalized); return c.ok && cidrContainsIp(c.cidr, ip) }
  return false
}
