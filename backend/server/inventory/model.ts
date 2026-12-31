// Server inventory: the types, the CSV/JSON parsers and the validation. Pure functions, no I/O, so every rule is unit-tested without a database.
// The inventory is the ONLY source of server names, environments, roles and criticality in this system. Nothing is inferred from hostnames, zones or address ranges.
import net from 'node:net'
import { ipScope } from '../v4/geo.ts'

export const ENVIRONMENTS = ['production', 'staging', 'development', 'other'] as const
export const CRITICALITIES = ['critical', 'high', 'medium', 'low', 'unknown'] as const
export type Environment = (typeof ENVIRONMENTS)[number]
export type Criticality = (typeof CRITICALITIES)[number]
export type IpScope = 'public' | 'private'
/** `host`: the address belongs to exactly one server. `shared`: a load balancer, reverse proxy, NAT front or Kubernetes service address that several servers sit behind. */
export type IpKind = 'host' | 'shared'

export interface InvIp { ip: string; scope: IpScope; kind: IpKind }
export interface InvService { port: number; protocol: 'tcp' | 'udp' | 'any'; name: string }
export interface InvK8s { cluster?: string; namespace?: string; service?: string; node?: string }
export interface InvAsset {
  name: string; hostname: string; environment: Environment; role: string; criticality: Criticality; owner: string
  ips: InvIp[]; services: InvService[]; k8s: InvK8s | null; notes: string
}
export interface Issue { row: number; field: string; message: string }
export interface Parsed { assets: InvAsset[]; errors: Issue[]; warnings: Issue[] }

export const LIMITS = { maxBytes: 900_000, maxAssets: 5000, maxIps: 32, maxServices: 64, name: 100, text: 200, notes: 500 }

const ENV_ALIASES: Record<string, Environment> = { production: 'production', prod: 'production', prd: 'production', live: 'production', staging: 'staging', stage: 'staging', stg: 'staging', preprod: 'staging', 'pre-prod': 'staging', development: 'development', dev: 'development', other: 'other', test: 'other', qa: 'other', uat: 'other', dr: 'other', lab: 'other' }

const ctl = /[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/g
/** Free text that came from a file: control and bidirectional characters removed, angle brackets and backticks neutralised, length bounded. */
export const cleanText = (v: unknown, max = LIMITS.text): string => String(v ?? '').replace(ctl, ' ').replace(/[<>`]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)

/** Canonical text form of an IP address, or null. IPv4 must be a plain dotted quad (no leading zeros, which different tools read as octal). IPv6 is lower-cased and compressed. */
export function normalizeIp(raw: string): string | null {
  const t = raw.trim()
  if (net.isIPv4(t)) return t.split('.').every((o) => o === String(Number(o))) ? t : null
  if (net.isIPv6(t)) { try { return new URL(`http://[${t}]/`).hostname.slice(1, -1) } catch { return null } }
  return null
}

/** Scope of an inventory address. Addresses that can never identify a server (loopback, link-local, multicast, reserved, unspecified) return an error text. */
export function classifyIp(ip: string): { scope: IpScope } | { error: string } {
  const s = ipScope(ip).scope
  if (s === 'public') return { scope: 'public' }
  if (s === 'private' || s === 'cgnat') return { scope: 'private' }
  return { error: `${ip} is a ${s} address and cannot identify a server` }
}

// ------------------------------------------------------------------ parsing
/** One input row before validation. Both file formats are reduced to this shape, so the validator is written once. */
export interface RawRow { name?: unknown; hostname?: unknown; environment?: unknown; role?: unknown; criticality?: unknown; owner?: unknown; notes?: unknown
  public_ip?: unknown; private_ip?: unknown; shared_ip?: unknown; services?: unknown; k8s_cluster?: unknown; k8s_namespace?: unknown; k8s_service?: unknown; k8s_node?: unknown; _skip?: boolean }

/** RFC 4180 style CSV: quoted fields, doubled quotes, embedded commas and newlines. Returns rows of cells; a trailing empty line is ignored. */
export function parseCsv(text: string, delimiter = ','): string[][] {
  const rows: string[][] = []
  let row: string[] = [], cell = '', q = false
  const src = text.replace(/^﻿/, '')
  for (let i = 0; i < src.length; i++) {
    const c = src[i]
    if (q) { if (c === '"') { if (src[i + 1] === '"') { cell += '"'; i++ } else q = false } else cell += c; continue }
    if (c === '"' && cell === '') q = true
    else if (c === delimiter) { row.push(cell); cell = '' }
    else if (c === '\n' || c === '\r') { if (c === '\r' && src[i + 1] === '\n') i++; row.push(cell); cell = ''; if (row.some((x) => x.trim() !== '')) rows.push(row); row = [] }
    else cell += c
  }
  if (q) throw new Error('the CSV has an unterminated quoted field')
  row.push(cell)
  if (row.some((x) => x.trim() !== '')) rows.push(row)
  return rows
}

const HEADER_ALIASES: Record<string, keyof RawRow> = {
  name: 'name', server: 'name', server_name: 'name', servername: 'name', hostname: 'hostname', host: 'hostname', fqdn: 'hostname', environment: 'environment', env: 'environment', role: 'role', server_role: 'role', criticality: 'criticality', business_criticality: 'criticality', owner: 'owner', asset_owner: 'owner', notes: 'notes',
  host_name: 'name', nm_public_ip: 'public_ip', nm_private_ip: 'private_ip', public_ip: 'public_ip', public_ips: 'public_ip', public: 'public_ip', private_ip: 'private_ip', private_ips: 'private_ip', private: 'private_ip', shared_ip: 'shared_ip', shared_ips: 'shared_ip', vip: 'shared_ip',
  services: 'services', ports: 'services', listening_ports: 'services', k8s_cluster: 'k8s_cluster', k8s_namespace: 'k8s_namespace', namespace: 'k8s_namespace', k8s_service: 'k8s_service', k8s_node: 'k8s_node',
}

/** Placeholders a spreadsheet uses for "no value" (for example "Free-IP" in a NAT table). */
const PLACEHOLDER = /^(free[\s_-]*ip|free|n\/?a|none|null|-+)$/i

export function rowsFromCsv(text: string): { rows: RawRow[]; errors: Issue[] } {
  // A tab-separated export (for example a copied NAT table) is accepted as well as a comma-separated file.
  const firstLine = text.replace(/^﻿/, '').split(/\r?\n/, 1)[0] ?? ''
  const cells = parseCsv(text, firstLine.includes('\t') && !firstLine.includes(',') ? '\t' : ',')
  if (!cells.length) return { rows: [], errors: [{ row: 0, field: 'file', message: 'the file is empty' }] }
  const errors: Issue[] = []
  const cols = cells[0].map((h) => HEADER_ALIASES[h.trim().toLowerCase().replace(/[\s-]+/g, '_')] ?? null)
  cells[0].forEach((h, i) => { if (!cols[i] && h.trim()) errors.push({ row: 1, field: 'header', message: `unknown column "${cleanText(h, 40)}" is ignored` }) })
  if (!cols.includes('name')) return { rows: [], errors: [{ row: 1, field: 'header', message: 'a "name" column is required' }] }
  const seen = new Set<string>()
  for (const c of cols) { if (c && seen.has(c)) return { rows: [], errors: [{ row: 1, field: 'header', message: `column "${c}" appears twice` }] }; if (c) seen.add(c) }
  const rows = cells.slice(1).map((r) => { const o: RawRow = {}; cols.forEach((c, i) => { if (c) (o as any)[c] = r[i] ?? '' }); return o })
  // Rows stay in place (so reported line numbers match the file); a row that is not a server is flagged _skip and reported as a warning.
  const first = new Map<string, RawRow>()
  rows.forEach((o, idx) => {
    const line = idx + 2
    for (const f of ['public_ip', 'private_ip', 'shared_ip'] as const) if (PLACEHOLDER.test(String(o[f] ?? '').trim())) o[f] = ''
    const name = cleanText(o.name, LIMITS.name + 1)
    if (name && PLACEHOLDER.test(name)) { o._skip = true; errors.push({ row: line, field: 'name', message: `"${name}" is a placeholder, not a server; the row is ignored` }); return }
    const key = name.toLowerCase(), prev = key ? first.get(key) : undefined
    if (!prev || cleanText(o.hostname, 260) || cleanText(prev.hostname, 260)) { if (key && !prev) first.set(key, o); return }
    // The same name on several lines (and no host name to tell them apart) is one server with several addresses.
    for (const f of ['public_ip', 'private_ip', 'shared_ip'] as const) { const extra = String(o[f] ?? '').trim(); if (extra) prev[f] = [String(prev[f] ?? '').trim(), extra].filter(Boolean).join(';') }
    o._skip = true
    errors.push({ row: line, field: 'name', message: `"${name}" is repeated; its addresses were added to the first "${name}" row` })
  })
  return { rows, errors }
}

const asList = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : String(v ?? '').split(/[;|\s]+/)).map((x) => x.trim()).filter(Boolean)

export function rowsFromJson(text: string): { rows: RawRow[]; errors: Issue[] } {
  let j: any
  try { j = JSON.parse(text) } catch { return { rows: [], errors: [{ row: 0, field: 'file', message: 'the file is not valid JSON' }] } }
  const list = Array.isArray(j) ? j : Array.isArray(j?.assets) ? j.assets : null
  if (!list) return { rows: [], errors: [{ row: 0, field: 'file', message: 'expected a list of servers, or an object with an "assets" list' }] }
  const rows = list.map((a: any): RawRow => {
    if (!a || typeof a !== 'object' || Array.isArray(a)) return { name: '' }
    const k = a.kubernetes ?? a.k8s ?? {}
    return { name: a.name ?? a.server_name, hostname: a.hostname, environment: a.environment, role: a.role, criticality: a.criticality, owner: a.owner, notes: a.notes,
      public_ip: a.public_ips ?? a.public_ip, private_ip: a.private_ips ?? a.private_ip, shared_ip: a.shared_ips ?? a.shared_ip,
      services: Array.isArray(a.services) ? a.services.map((s: any) => (typeof s === 'object' && s ? `${s.port}/${s.protocol ?? 'tcp'}${s.name ? `:${s.name}` : ''}` : String(s))) : a.services,
      k8s_cluster: k.cluster, k8s_namespace: k.namespace, k8s_service: k.service, k8s_node: k.node }
  })
  return { rows, errors: [] }
}

// ------------------------------------------------------------------ validation
const HOST_RE = /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:/ -]{0,99}$/

function parseServices(v: unknown, row: number, errors: Issue[]): InvService[] {
  const out: InvService[] = []
  for (const tok of asList(v)) {
    const m = /^(\d{1,5})(?:\/(tcp|udp|any))?(?::([A-Za-z0-9._-]{1,40}))?$/i.exec(tok)
    const port = m ? Number(m[1]) : 0
    if (!m || port < 1 || port > 65535) { errors.push({ row, field: 'services', message: `"${cleanText(tok, 40)}" is not a service; use port/protocol or port/protocol:name, for example 443/tcp:https` }); continue }
    const s: InvService = { port, protocol: (m[2]?.toLowerCase() as InvService['protocol']) ?? 'tcp', name: m[3] ?? '' }
    if (!out.some((x) => x.port === s.port && x.protocol === s.protocol)) out.push(s)
  }
  return out
}

/** Validates reduced rows. A row with any error is dropped from `assets` and reported; nothing is silently corrected except case and whitespace. Row numbers are 1-based file lines (CSV: header is line 1). */
export function validateRows(rows: RawRow[], firstRow = 2): Parsed {
  const errors: Issue[] = [], warnings: Issue[] = []
  const assets: InvAsset[] = []
  if (rows.length > LIMITS.maxAssets) return { assets, errors: [{ row: 0, field: 'file', message: `more than ${LIMITS.maxAssets} servers in one import` }], warnings }
  const names = new Map<string, number>(), hosts = new Map<string, number>()
  rows.forEach((r, idx) => {
    if (r._skip) return
    const row = firstRow + idx, before = errors.length
    const err = (field: string, message: string) => errors.push({ row, field, message })
    const name = cleanText(r.name, LIMITS.name + 1)
    if (!name) err('name', 'name is required')
    else if (name.length > LIMITS.name || !NAME_RE.test(name)) err('name', `"${cleanText(name, 40)}" is not a valid name (letters, digits, . _ : / - and spaces; at most ${LIMITS.name} characters)`)
    else if (names.has(name.toLowerCase())) err('name', `duplicate name "${name}" (also on row ${names.get(name.toLowerCase())})`)
    else names.set(name.toLowerCase(), row)
    const hostname = cleanText(r.hostname, 260).toLowerCase()
    if (hostname) {
      if (!HOST_RE.test(hostname)) err('hostname', `"${cleanText(hostname, 60)}" is not a valid host name`)
      else if (hosts.has(hostname)) err('hostname', `duplicate hostname "${hostname}" (also on row ${hosts.get(hostname)})`)
      else hosts.set(hostname, row)
    }
    const envRaw = cleanText(r.environment, 40).toLowerCase()
    let environment: Environment = 'other'
    if (!envRaw) warnings.push({ row, field: 'environment', message: 'environment is empty: stored as other' })
    else if (!ENV_ALIASES[envRaw]) err('environment', `"${cleanText(envRaw, 30)}" is not an environment (${ENVIRONMENTS.join(', ')})`)
    else environment = ENV_ALIASES[envRaw]
    const critRaw = cleanText(r.criticality, 20).toLowerCase()
    let criticality: Criticality = 'unknown'
    if (!critRaw) warnings.push({ row, field: 'criticality', message: 'criticality is empty: stored as unknown, so this server is not weighted in risk scoring' })
    else if (!(CRITICALITIES as readonly string[]).includes(critRaw)) err('criticality', `"${cleanText(critRaw, 20)}" is not a criticality (${CRITICALITIES.join(', ')})`)
    else criticality = critRaw as Criticality

    const ips: InvIp[] = []
    const add = (field: 'public_ip' | 'private_ip' | 'shared_ip', want: IpScope | null, kind: IpKind) => {
      for (const tok of asList((r as any)[field])) {
        const ip = normalizeIp(tok)
        if (!ip) { err(field, `"${cleanText(tok, 50)}" is not a valid IP address`); continue }
        const c = classifyIp(ip)
        if ('error' in c) { err(field, c.error); continue }
        if (want && c.scope !== want) { err(field, `${ip} is a ${c.scope} address but is listed under ${field}`); continue }
        const dup = ips.find((x) => x.ip === ip)
        if (dup) { if (dup.kind !== kind) err(field, `${ip} is listed as both host and shared on this server`); else warnings.push({ row, field, message: `${ip} is listed twice on this server; kept once` }); continue }
        ips.push({ ip, scope: c.scope, kind })
      }
    }
    add('public_ip', 'public', 'host'); add('private_ip', 'private', 'host'); add('shared_ip', null, 'shared')
    if (!ips.length && name) err('public_ip', 'at least one public, private or shared IP address is required')
    if (ips.length > LIMITS.maxIps) err('public_ip', `more than ${LIMITS.maxIps} addresses on one server`)

    const services = parseServices(r.services, row, errors)
    if (services.length > LIMITS.maxServices) err('services', `more than ${LIMITS.maxServices} services on one server`)
    const k8s: InvK8s = {}
    for (const [k, v] of [['cluster', r.k8s_cluster], ['namespace', r.k8s_namespace], ['service', r.k8s_service], ['node', r.k8s_node]] as const) { const t = cleanText(v, 80); if (t) k8s[k] = t }
    if (errors.length === before && name) {
      assets.push({ name, hostname, environment, role: cleanText(r.role, 80), criticality, owner: cleanText(r.owner, 80), ips, services, k8s: Object.keys(k8s).length ? k8s : null, notes: cleanText(r.notes, LIMITS.notes) })
    }
  })
  return { assets, errors, warnings }
}

/**
 * Cross-server checks: one address on two servers is a conflict unless BOTH list it as shared. A shared address that is also a host address of another server is a conflict too.
 * `existing` are servers already stored that the incoming set does not replace. Returns issues attached to the incoming row that introduced the conflict.
 */
export function crossCheck(incoming: { asset: InvAsset; row: number }[], existing: InvAsset[]): { errors: Issue[]; warnings: Issue[] } {
  const errors: Issue[] = [], warnings: Issue[] = []
  const owners = new Map<string, { name: string; kind: IpKind; fromFile: boolean }[]>()
  const put = (a: InvAsset, fromFile: boolean) => { for (const i of a.ips) { const l = owners.get(i.ip) ?? []; l.push({ name: a.name, kind: i.kind, fromFile }); owners.set(i.ip, l) } }
  existing.forEach((a) => put(a, false)); incoming.forEach((x) => put(x.asset, true))
  const seen = new Set<string>()
  for (const { asset, row } of incoming) {
    for (const i of asset.ips) {
      const others = (owners.get(i.ip) ?? []).filter((o) => o.name !== asset.name)
      if (!others.length) continue
      const conflict = i.kind === 'host' || others.some((o) => o.kind === 'host')
      const key = `${row}:${i.ip}`
      if (seen.has(key)) continue
      seen.add(key)
      if (conflict) errors.push({ row, field: i.scope === 'public' ? 'public_ip' : 'private_ip', message: `${i.ip} is already assigned to ${others.map((o) => `"${o.name}"${o.fromFile ? '' : ' (existing)'}`).join(', ')}; an address can belong to one server unless every server lists it as shared_ip` })
      else warnings.push({ row, field: 'shared_ip', message: `${i.ip} is shared with ${others.map((o) => `"${o.name}"`).join(', ')}; a destination on it is mapped only when the internal address or the port singles out one server` })
    }
  }
  return { errors, warnings }
}

/** Parse + validate one upload. `existing` are stored servers NOT replaced by this upload. */
export function parseImport(format: 'csv' | 'json', content: string, existing: InvAsset[] = []): Parsed & { total_rows: number } {
  if (typeof content !== 'string' || !content.trim()) return { assets: [], errors: [{ row: 0, field: 'file', message: 'the file is empty' }], warnings: [], total_rows: 0 }
  if (content.length > LIMITS.maxBytes) return { assets: [], errors: [{ row: 0, field: 'file', message: `the file is larger than ${LIMITS.maxBytes / 1_000_000} MB` }], warnings: [], total_rows: 0 }
  let src: { rows: RawRow[]; errors: Issue[] }
  try { src = format === 'csv' ? rowsFromCsv(content) : rowsFromJson(content) } catch (e) { return { assets: [], errors: [{ row: 0, field: 'file', message: (e as Error).message }], warnings: [], total_rows: 0 } }
  const soft = (e: Issue) => /is ignored$|were added to the first/.test(e.message)
  const fatal = src.errors.filter((e) => !soft(e))
  if (fatal.length) return { assets: [], errors: fatal, warnings: src.errors.filter(soft), total_rows: 0 }
  const v = validateRows(src.rows, format === 'csv' ? 2 : 1)
  const rowOf = new Map<string, number>()
  v.assets.forEach((a) => { const i = src.rows.findIndex((r) => cleanText(r.name, LIMITS.name + 1) === a.name); rowOf.set(a.name, (format === 'csv' ? 2 : 1) + i) })
  const x = crossCheck(v.assets.map((a) => ({ asset: a, row: rowOf.get(a.name) ?? 0 })), existing)
  const bad = new Set(x.errors.map((e) => e.row))
  return { assets: v.assets.filter((a) => !bad.has(rowOf.get(a.name) ?? -1)), errors: [...v.errors, ...x.errors], warnings: [...src.errors.filter(soft), ...v.warnings, ...x.warnings], total_rows: src.rows.length }
}
