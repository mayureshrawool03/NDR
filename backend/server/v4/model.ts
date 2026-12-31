// NDR v4 normalized data model and safe filter compiler.
//
// Two ClickHouse tables are exposed through one vocabulary of normalized field ids. Every identifier below comes from this whitelist and
// every value reaches ClickHouse as a bound parameter, so nothing the browser sends is ever concatenated into SQL.
import { ApiError } from '../ch.ts'
import { config } from '../config.ts'
import { TH } from '../ndr.ts'
import { Params } from '../sql.ts'
import { rawFor } from './geo.ts'

export type Kind = 'traffic' | 'threat'
export const KINDS: Kind[] = ['traffic', 'threat']
export const TABLE: Record<Kind, string> = { traffic: `\`${config.database}\`.\`${config.table}\``, threat: TH }

export type FieldType = 'str' | 'int' | 'time' | 'ip' | 'uuid' | 'arr'
export interface FieldDef {
  id: string
  label: string
  group: string
  type: FieldType
  /** ClickHouse column per table; absent = the table does not have this field */
  traffic?: string
  threat?: string
  /** UInt64 values that exceed 2^53 travel as strings */
  big?: boolean
}
const f = (id: string, label: string, group: string, type: FieldType, traffic?: string | true, threat?: string | true, big = false): FieldDef => ({
  id, label, group, type, big,
  traffic: traffic === true ? id : traffic, threat: threat === true ? id : threat,
})

export const FIELDS: FieldDef[] = [
  f('event_time', 'Event time', 'Time', 'time', true, true),
  f('ingest_time', 'Ingest time', 'Time', 'time', true, true),
  f('receive_time', 'Receive time', 'Time', 'time', true, true),
  f('start_time', 'Session start', 'Time', 'time', true),
  f('generated_time', 'Generated time', 'Time', 'time', undefined, true),
  f('elapsed_sec', 'Duration (s)', 'Time', 'int', true),

  f('src_ip', 'Source IP', 'Network', 'ip', true, true),
  f('dst_ip', 'Destination IP', 'Network', 'ip', true, true),
  f('src_port', 'Source port', 'Network', 'int', true, true),
  f('dst_port', 'Destination port', 'Network', 'int', true, true),
  f('nat_src_ip', 'NAT source IP', 'Network', 'ip', true, true),
  f('nat_dst_ip', 'NAT destination IP', 'Network', 'ip', true, true),
  f('nat_src_port', 'NAT source port', 'Network', 'int', true, true),
  f('nat_dst_port', 'NAT destination port', 'Network', 'int', true, true),
  f('protocol', 'Protocol', 'Network', 'str', true, true),

  f('src_country', 'Source location', 'Location', 'str', 'src_location', 'src_location'),
  f('dst_country', 'Destination location', 'Location', 'str', 'dst_location', 'dst_location'),
  f('src_zone', 'Source zone', 'Zones', 'str', true, true),
  f('dst_zone', 'Destination zone', 'Zones', 'str', true, true),
  f('in_interface', 'Ingress interface', 'Zones', 'str', true, true),
  f('out_interface', 'Egress interface', 'Zones', 'str', true, true),

  f('action', 'Action', 'Policy', 'str', true, true),
  f('rule', 'Rule', 'Policy', 'str', 'rule_name', 'rule_name'),
  f('rule_uuid', 'Rule UUID', 'Policy', 'uuid', true, true),
  f('log_subtype', 'Log subtype', 'Policy', 'str', true, true),
  f('log_type', 'Log type', 'Policy', 'str', true, true),
  f('session_end_reason', 'End reason', 'Policy', 'str', true),
  f('action_source', 'Action source', 'Policy', 'str', true),
  f('log_forwarding_profile', 'Log forwarding profile', 'Policy', 'str', true, true),

  f('firewall', 'Firewall', 'Device', 'str', 'firewall_host', 'firewall_host'),
  f('serial_number', 'Serial number', 'Device', 'str', true, true),
  f('device_name', 'Device name', 'Device', 'str', true, true),
  f('vsys', 'VSYS', 'Device', 'str', true, true),

  f('session_id', 'Session ID', 'Session', 'int', true, true),
  f('repeat_count', 'Repeat count', 'Session', 'int', true, true),
  f('sequence_number', 'Sequence number', 'Session', 'int', true, true, true),
  f('flags', 'Flags', 'Session', 'str', true, true),
  f('parent_session_id', 'Parent session ID', 'Session', 'int', undefined, true),

  f('bytes', 'Bytes', 'Volume', 'int', true),
  f('bytes_sent', 'Bytes sent', 'Volume', 'int', true),
  f('bytes_received', 'Bytes received', 'Volume', 'int', true),
  f('packets', 'Packets', 'Volume', 'int', true),
  f('packets_sent', 'Packets sent', 'Volume', 'int', true),
  f('packets_received', 'Packets received', 'Volume', 'int', true),

  f('application', 'Application', 'Application', 'str', true, true),
  f('app_category', 'App category', 'Application', 'str', true, true),
  f('app_subcategory', 'App subcategory', 'Application', 'str', true, true),
  f('app_technology', 'App technology', 'Application', 'str', true, true),
  f('app_risk', 'App risk', 'Application', 'int', true, true),
  f('url_category', 'URL category', 'Application', 'str', true, true),
  f('tunneled_app', 'Tunneled app', 'Application', 'str', true, true),

  f('src_user', 'Source user', 'Identity', 'str', true, true),
  f('dst_user', 'Destination user', 'Identity', 'str', true, true),

  f('severity', 'Severity', 'Threat', 'str', undefined, true),
  f('threat_name', 'Threat name', 'Threat', 'str', undefined, true),
  f('threat_id', 'Threat ID', 'Threat', 'int', undefined, true),
  f('threat_category', 'Threat category', 'Threat', 'str', undefined, true),
  f('direction', 'Direction (firewall)', 'Threat', 'str', undefined, true),
  f('url_or_filename', 'URL / filename', 'Threat', 'str', undefined, true),
  f('content_version', 'Content version', 'Threat', 'str', undefined, true),
  f('sig_flags', 'Signature flags', 'Threat', 'str', undefined, true),
  f('tunnel_type', 'Tunnel type', 'Threat', 'str', undefined, true),
  f('config_version', 'Config version', 'Threat', 'str', undefined, true),

  f('source_file', 'Source file', 'Source', 'str', true, true),
  f('shipper_host', 'Shipper host', 'Source', 'str', true, true),
  f('raw_message', 'Raw log', 'Source', 'str', true, true),
]
export const FIELD: Record<string, FieldDef> = Object.fromEntries(FIELDS.map((x) => [x.id, x]))
export const colOf = (id: string, kind: Kind): string | undefined => FIELD[id]?.[kind]
export const q = (col: string) => `\`${col}\``

/** Select expression for a normalized field on a table, aliased to the normalized id. */
export function sel(id: string, kind: Kind): string {
  const d = FIELD[id]
  const col = d?.[kind]
  if (!col) throw new ApiError('bad_request', `Field ${id} is not available in ${kind} logs`, 400)
  if (d.big) return `toString(${q(col)}) AS ${q(id)}`
  if (d.type === 'uuid') return `toString(${q(col)}) AS ${q(id)}`
  if (d.type === 'time') return `toUnixTimestamp(${q(col)}) AS ${q(id)}`
  return col === id ? q(col) : `${q(col)} AS ${q(id)}`
}

// ---------- configurable derived classifications (always labelled as derived in the UI) ----------
const zoneList = (process.env.NDR_EXTERNAL_ZONES ?? 'WAN').split(',').map((s) => s.trim()).filter(Boolean)
for (const z of zoneList) if (!/^[A-Za-z0-9_. -]{1,40}$/.test(z)) throw new Error(`Invalid NDR_EXTERNAL_ZONES entry: ${z}`)
export const EXTERNAL_ZONES = zoneList
const EXT = EXTERNAL_ZONES.map((z) => `'${z}'`).join(',')
/** Direction from firewall zones: a zone named in NDR_EXTERNAL_ZONES (default WAN) is the outside. Empty zones give no direction. */
export const DIRECTION_SQL = `multiIf(src_zone = '' OR dst_zone = '', 'unknown',
  src_zone IN (${EXT}) AND dst_zone NOT IN (${EXT}), 'inbound',
  src_zone NOT IN (${EXT}) AND dst_zone IN (${EXT}), 'outbound',
  src_zone NOT IN (${EXT}) AND dst_zone NOT IN (${EXT}), 'internal', 'external')`
/** Traffic deny classes: the firewall refused the session. */
export const DENIED = `(action IN ('deny','drop') OR startsWith(action,'reset') OR startsWith(action,'drop') OR startsWith(action,'block'))`
export const ALLOWED = `action = 'allow'`
/** Threat logs: alert = detected only; everything else is an enforcement action the firewall reports (reset/drop/block). */
export const T_ENFORCED = `(action != 'alert' AND action != '')`
export const SESSION_KEY = `serial_number, session_id, start_time`

// ---------- scope: time + filters ----------
export interface TreeNode { type: 'cond' | 'group'; field?: string; op?: string; value?: unknown; op2?: 'AND' | 'OR'; not?: boolean; children?: TreeNode[] }
export interface Filters {
  ip?: string; src_ip?: string; dst_ip?: string
  port?: number | string; src_port?: number | string; dst_port?: number | string
  protocol?: string[]; outcome?: 'allowed' | 'denied'; action?: string[]
  application?: string[]; rule?: string[]; firewall?: string[]; zone?: string[]; src_zone?: string[]; dst_zone?: string[]
  country?: string[]; src_country?: string[]; dst_country?: string[]
  direction?: string; severity?: string[]; threat_name?: string; threat_id?: number | string; threat_category?: string[]
  min_bytes?: number | string; session_id?: number | string; q?: string
  /** exact-match equality on any whitelisted field (pivots from tables) */
  eq?: Record<string, string | number>
  /** "Does not equal": field -> values to exclude. Each value hides the rows that match it; a field may list several. Keys are the same names as above. */
  not?: Record<string, string | number | (string | number)[]>
}
export interface Scope { from: number; to: number; filters?: Filters; tree?: TreeNode }

const bad = (m: string) => new ApiError('invalid_filter', m, 400)
const asArr = (v: unknown, name: string, max = 200): string[] => {
  const a = Array.isArray(v) ? v : v == null || v === '' ? [] : [v]
  if (a.length > max) throw bad(`${name}: too many values (max ${max})`)
  return a.map((x) => String(x).slice(0, 200))
}
const IP_PAT = /^[0-9a-fA-F:.]{2,45}(\/\d{1,3})?$/
const IP_PREFIX = /^[0-9a-fA-F:.]{1,45}\*$/
function intVal(v: unknown, name: string): number {
  const n = Number(String(v).trim())
  if (!Number.isFinite(n) || n < 0 || !Number.isInteger(n)) throw bad(`${name} must be a non-negative integer`)
  return n
}

const FALSE = '0'
/** `col` condition for an IP-typed column. Exact, CIDR (a.b.c.d/nn) or trailing-`*` prefix. */
function ipCond(col: string, v: string, p: Params): string {
  const s = v.trim()
  if (IP_PREFIX.test(s)) return `startsWith(${col}, ${p.str(s.slice(0, -1))})`
  if (!IP_PAT.test(s)) throw bad(`"${s.slice(0, 48)}" is not an IP address, CIDR range or prefix*`)
  if (s.includes('/')) return `if(isIPv4String(${col}) OR isIPv6String(${col}), isIPAddressInRange(${col}, ${p.str(s)}), 0)`
  return `${col} = ${p.str(s)}`
}

/** One operator on one normalized field of one table. A field the table does not have can never match (compiles to false). */
export function condSql(kind: Kind, field: string, op: string, value: unknown, p: Params): string {
  const d = FIELD[field]
  if (!d) throw bad(`Unknown field: ${field}`)
  const col0 = d[kind]
  if (!col0) return FALSE
  const col = d.type === 'uuid' ? `toString(${q(col0)})` : q(col0)
  const t = d.type
  const num = (v: unknown) => p.add('UInt64', intVal(v, d.label))
  const one = (v: unknown) => (t === 'int' ? num(v) : t === 'time' ? `fromUnixTimestamp(${p.add('UInt32', intVal(v, d.label))})` : p.str(String(v ?? '')))
  const strCol = t === 'int' || t === 'time' ? `toString(${col})` : col
  const list = () => {
    const a = asArr(value, d.label, 500)
    if (!a.length) throw bad(`${d.label}: empty list`)
    return a
  }
  switch (op) {
    case '=': return t === 'ip' ? ipCond(col, String(value), p) : `${col} = ${one(value)}`
    case '!=': return t === 'ip' ? `NOT (${ipCond(col, String(value), p)})` : `${col} != ${one(value)}`
    case '>': case '>=': case '<': case '<=':
      if (t !== 'int' && t !== 'time') throw bad(`${op} needs a numeric or time field (${d.label})`)
      return `${col} ${op} ${one(value)}`
    case 'in': return t === 'ip' ? `(${list().map((x) => ipCond(col, x, p)).join(' OR ')})` : `${col} IN (${list().map(one).join(',')})`
    case 'not_in': return t === 'ip' ? `NOT (${list().map((x) => ipCond(col, x, p)).join(' OR ')})` : `${col} NOT IN (${list().map(one).join(',')})`
    case 'contains': return `positionCaseInsensitive(${strCol}, ${p.str(String(value ?? '').slice(0, 200))}) > 0`
    case 'not_contains': return `positionCaseInsensitive(${strCol}, ${p.str(String(value ?? '').slice(0, 200))}) = 0`
    case 'starts': return `startsWith(${strCol}, ${p.str(String(value ?? '').slice(0, 200))})`
    case 'regex': {
      const s = String(value ?? '')
      if (!s || s.length > 300) throw bad(`${d.label}: regex must be 1-300 characters`)
      return `match(${strCol}, ${p.str(s)})`
    }
    case 'exists': return t === 'int' ? `${col} != 0` : t === 'time' ? `toUnixTimestamp(${col}) != 0` : `notEmpty(${strCol})`
    case 'not_exists': return t === 'int' ? `${col} = 0` : t === 'time' ? `toUnixTimestamp(${col}) = 0` : `empty(${strCol})`
    default: throw bad(`Unsupported operator: ${op}`)
  }
}
export const OPERATORS = ['=', '!=', '>', '>=', '<', '<=', 'in', 'not_in', 'contains', 'not_contains', 'starts', 'regex', 'exists', 'not_exists'] as const

function treeSql(kind: Kind, n: TreeNode, p: Params, depth: number, budget: { n: number }): string {
  if (depth > 6) throw bad('Query nesting too deep (max 6)')
  if (++budget.n > 60) throw bad('Query too large (max 60 nodes)')
  if (n.type === 'cond') {
    if (!n.field || !n.op) throw bad('Incomplete condition')
    return condSql(kind, n.field, n.op, n.value, p)
  }
  if (n.type !== 'group' || !Array.isArray(n.children)) throw bad('Malformed query node')
  const parts = n.children.map((c) => treeSql(kind, c, p, depth + 1, budget))
  if (!parts.length) return ''
  const body = `(${parts.join(n.op2 === 'OR' ? ' OR ' : ' AND ')})`
  return n.not ? `NOT ${body}` : body
}

const countryRaw = (side: 'src' | 'dst' | 'any', keys: string[], kind: Kind, p: Params): string => {
  const raws = [...new Set(keys.flatMap(rawFor))]
  if (!raws.length) return FALSE
  const ph = raws.slice(0, 500).map((r) => p.str(r)).join(',')
  const a = `${q(colOf('src_country', kind)!)} IN (${ph})`, b = `${q(colOf('dst_country', kind)!)} IN (${ph})`
  return side === 'src' ? a : side === 'dst' ? b : `(${a} OR ${b})`
}

/** Free-text search: an IP/CIDR matches either side; a number matches ports and session; anything else is a case-insensitive substring on the descriptive fields. */
function freeText(kind: Kind, text: string, p: Params): string {
  const s = text.trim().slice(0, 120)
  if (!s) return ''
  if (IP_PAT.test(s) || IP_PREFIX.test(s)) return `(${ipCond('src_ip', s, p)} OR ${ipCond('dst_ip', s, p)})`
  const ph = p.str(s)
  const cols = kind === 'traffic'
    ? ['application', 'rule_name', 'src_zone', 'dst_zone', 'firewall_host', 'src_location', 'dst_location', 'protocol', 'action', 'url_category']
    : ['threat_name', 'threat_category', 'application', 'rule_name', 'severity', 'src_location', 'dst_location', 'protocol', 'action', 'url_or_filename']
  const parts = cols.map((c) => `positionCaseInsensitive(${q(c)}, ${ph}) > 0`)
  if (/^\d{1,10}$/.test(s)) {
    const n = p.add('UInt64', Number(s))
    parts.push(`dst_port = ${n}`, `src_port = ${n}`, `session_id = ${n}`)
    if (kind === 'threat') parts.push(`threat_id = ${n}`)
  }
  return `(${parts.join(' OR ')})`
}

const PORT_FIELDS = ['port', 'src_port', 'dst_port'] as const
/** Conditions for one Filters object (everything except time, the tree and `not`). Also used per value to build exclusions. */
function filterConds(kind: Kind, fl: Filters, p: Params): string[] {
  const w: string[] = []
  for (const k of PORT_FIELDS) if (fl[k] != null && fl[k] !== '' && intVal(fl[k], 'Port') > 65535) throw bad('Port must be a whole number from 0 to 65535')
  const add = (c: string) => { if (c) w.push(c) }
  const c = (field: string, op: string, v: unknown) => add(condSql(kind, field, op, v, p))

  if (fl.ip) add(`(${condSql(kind, 'src_ip', '=', fl.ip, p)} OR ${condSql(kind, 'dst_ip', '=', fl.ip, p)})`)
  if (fl.src_ip) c('src_ip', '=', fl.src_ip)
  if (fl.dst_ip) c('dst_ip', '=', fl.dst_ip)
  if (fl.port != null && fl.port !== '') { const n = p.add('UInt64', intVal(fl.port, 'port')); add(`(dst_port = ${n} OR src_port = ${n})`) }
  if (fl.dst_port != null && fl.dst_port !== '') c('dst_port', '=', fl.dst_port)
  if (fl.src_port != null && fl.src_port !== '') c('src_port', '=', fl.src_port)
  const lists: [string, string[] | undefined][] = [['protocol', fl.protocol], ['action', fl.action], ['application', fl.application], ['rule', fl.rule], ['firewall', fl.firewall], ['src_zone', fl.src_zone], ['dst_zone', fl.dst_zone], ['severity', fl.severity], ['threat_category', fl.threat_category]]
  for (const [field, v] of lists) { const a = asArr(v, field); if (a.length) c(field, 'in', a) }
  const zone = asArr(fl.zone, 'zone')
  if (zone.length) add(`(${condSql(kind, 'src_zone', 'in', zone, p)} OR ${condSql(kind, 'dst_zone', 'in', zone, p)})`)
  const country = asArr(fl.country, 'country'), sc = asArr(fl.src_country, 'src_country'), dc = asArr(fl.dst_country, 'dst_country')
  if (country.length) add(countryRaw('any', country, kind, p))
  if (sc.length) add(countryRaw('src', sc, kind, p))
  if (dc.length) add(countryRaw('dst', dc, kind, p))
  if (fl.outcome === 'allowed') add(kind === 'traffic' ? ALLOWED : `action = 'alert'`)
  else if (fl.outcome === 'denied') add(kind === 'traffic' ? DENIED : T_ENFORCED)
  else if (fl.outcome != null) throw bad('outcome must be "allowed" or "denied"')
  if (fl.direction) {
    if (!['inbound', 'outbound', 'internal', 'external', 'unknown'].includes(fl.direction)) throw bad('Unknown direction')
    add(`${DIRECTION_SQL} = ${p.str(fl.direction)}`)
  }
  if (fl.threat_name) c('threat_name', 'contains', fl.threat_name)
  if (fl.threat_id != null && fl.threat_id !== '') c('threat_id', '=', fl.threat_id)
  if (fl.min_bytes != null && fl.min_bytes !== '') c('bytes', '>=', fl.min_bytes)
  if (fl.session_id != null && fl.session_id !== '') c('session_id', '=', fl.session_id)
  for (const [field, v] of Object.entries(fl.eq ?? {})) c(field, '=', v)
  if (fl.q) add(freeText(kind, String(fl.q), p))
  return w
}

/** Fields that accept "Does not equal". The rest (free text, minimum bytes, threat-name contains) have no meaningful complement. */
export const NEGATABLE = new Set(['ip', 'src_ip', 'dst_ip', 'port', 'src_port', 'dst_port', 'protocol', 'action', 'application', 'rule', 'firewall', 'zone', 'src_zone', 'dst_zone',
  'country', 'src_country', 'dst_country', 'direction', 'severity', 'threat_category', 'threat_id', 'session_id', 'outcome'])
const LIST_KEYS = new Set(['protocol', 'action', 'application', 'rule', 'firewall', 'zone', 'src_zone', 'dst_zone', 'country', 'src_country', 'dst_country', 'severity', 'threat_category'])

/** One `NOT (...)` per excluded value, so several exclusions on a field mean "none of these" (they are ANDed with everything else). */
function excludeConds(kind: Kind, not: unknown, p: Params): string[] {
  if (not == null) return []
  if (typeof not !== 'object' || Array.isArray(not)) throw bad('"not" must map a field to the values to exclude')
  const out: string[] = []
  for (const [field, raw] of Object.entries(not as Record<string, unknown>)) {
    if (!NEGATABLE.has(field)) throw bad(`"Does not equal" is not available for ${field}`)
    for (const v of asArr(raw, field, 200).filter((x) => x !== '')) {
      if (out.length >= 400) throw bad('Too many "does not equal" values (max 400)')
      const cs = filterConds(kind, { [field]: LIST_KEYS.has(field) ? [v] : v } as Filters, p)
      if (cs.length) out.push(`NOT (${cs.join(' AND ')})`)
    }
  }
  return out
}

export interface Compiled { where: string; params: Record<string, string | number>; p: Params; impossible: boolean }

/**
 * WHERE clause for one table. Time comes first so partitions and the primary key prune. `impossible` means a required field does not
 * exist in this table (for example `severity` on traffic logs), so the table cannot contribute any rows and the caller can skip the query.
 */
export function compile(kind: Kind, s: Scope, extra: string[] = [], prefix = 'p'): Compiled {
  const from = Math.floor(Number(s.from)), to = Math.ceil(Number(s.to))
  if (!Number.isFinite(from) || !Number.isFinite(to) || from <= 0) throw new ApiError('bad_request', 'from/to (epoch seconds) are required', 400)
  if (to <= from) throw new ApiError('bad_request', '"to" must be after "from"', 400)
  if (to - from > 31 * 86400) throw new ApiError('bad_request', 'The time range is limited to 31 days per query.', 400)
  const p = new Params(prefix)
  const w = [`event_time >= fromUnixTimestamp(${p.add('UInt32', from)})`, `event_time < fromUnixTimestamp(${p.add('UInt32', to)})`]
  const add = (c: string) => { if (c) w.push(c) }
  const fl = s.filters ?? {}
  for (const c of filterConds(kind, fl, p)) add(c)   // Equals filters: every field must match (AND); a list on one field matches any of its values (IN)
  for (const c of excludeConds(kind, fl.not, p)) add(c) // Does-not-equal filters: each excluded value is removed from the rows (AND NOT)
  if (s.tree) add(treeSql(kind, s.tree, p, 0, { n: 0 }))
  for (const x of extra) add(x)
  return { where: `WHERE ${w.join('\n  AND ')}`, params: p.vals, p, impossible: w.includes(FALSE) }
}

export const kindsOf = (v: unknown): Kind[] => {
  const a = (Array.isArray(v) ? v : v === 'both' || v == null ? KINDS : [v]) as string[]
  const out = a.filter((x): x is Kind => x === 'traffic' || x === 'threat')
  if (!out.length) throw new ApiError('bad_request', 'kind must be traffic, threat or both', 400)
  return out
}

export const clamp = (v: unknown, lo: number, hi: number, d: number) => {
  const n = Math.floor(Number(v))
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d
}
