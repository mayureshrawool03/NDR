// Safe SQL construction: every identifier comes from a whitelist, every value is a bound parameter.
import { COLUMN_MAP, VIRTUAL_MAP } from '../shared/schema.ts'
import type { Filter, Op, QueryNode, Scope, Scalar } from '../shared/filters.ts'
import { ApiError, type ParamMap } from './ch.ts'

// ---------- reusable SQL expressions (derived, labelled as such in the UI) ----------
export const DENIED = `(action IN ('deny','drop') OR startsWith(action,'reset') OR startsWith(action,'drop'))`
export const ALLOWED = `action = 'allow'`
export const SESSION_KEY = `serial_number, session_id, start_time`
export const HIGH_RISK = `app_risk >= 4`
export const UNSANCT_SAAS = `(app_is_saas = 1 AND app_sanctioned = 0)`
export const TUNNELED = `(tunneled_app NOT IN ('', 'no', 'not-tunneled', 'none', 'unknown'))`
export const UNKNOWN_APP = `(startsWith(application,'unknown-') OR application IN ('incomplete','insufficient-data','not-applicable',''))`
const priv = (c: string) =>
  `multiIf(isIPv4String(${c}), (isIPAddressInRange(${c},'10.0.0.0/8') OR isIPAddressInRange(${c},'172.16.0.0/12') OR isIPAddressInRange(${c},'192.168.0.0/16') OR isIPAddressInRange(${c},'127.0.0.0/8') OR isIPAddressInRange(${c},'169.254.0.0/16') OR isIPAddressInRange(${c},'100.64.0.0/10') OR isIPAddressInRange(${c},'224.0.0.0/3')), isIPv6String(${c}), (isIPAddressInRange(${c},'fc00::/7') OR isIPAddressInRange(${c},'fe80::/10') OR isIPAddressInRange(${c},'::1/128') OR isIPAddressInRange(${c},'ff00::/8')), 1)`
export const EXTERNAL_DST = `(NOT ${priv('dst_ip')})`
export const EXTERNAL_SRC = `(NOT ${priv('src_ip')})`

const VIRTUAL_EXPR: Record<string, string> = {
  denied: DENIED,
  external_dst: EXTERNAL_DST,
  tunneled: TUNNELED,
  unknown_app: UNKNOWN_APP,
}
const VIRTUAL_MULTI: Record<string, string[]> = {
  any_ip: ['src_ip', 'dst_ip'],
  any_user: ['src_user', 'dst_user'],
  any_zone: ['src_zone', 'dst_zone'],
}

export class Params {
  vals: ParamMap = {}
  private n = 0
  private pfx: string
  constructor(prefix = 'p') {
    this.pfx = prefix
  }
  add(type: string, v: string | number): string {
    const k = `${this.pfx}${this.n++}`
    this.vals[k] = v
    return `{${k}:${type}}`
  }
  str(v: Scalar) {
    return this.add('String', String(v))
  }
}

const NEGATED: Partial<Record<Op, Op>> = { '!=': '=', not_in: 'in', not_like: 'like', not_exists: 'exists' }
const bad = (m: string) => new ApiError('invalid_filter', m, 400)

function num(v: unknown, field: string): number {
  const n = typeof v === 'number' ? v : Number(String(v).trim())
  if (!Number.isFinite(n)) throw bad(`Value for ${field} must be numeric`)
  return n
}
function numParam(p: Params, v: unknown, field: string): string {
  const n = num(v, field)
  if (Number.isInteger(n) && n >= 0) return p.add('UInt64', n)
  return p.add('Float64', n)
}
function timeParam(p: Params, v: unknown, field: string): string {
  let sec: number
  if (typeof v === 'number' || /^\d+$/.test(String(v))) sec = Number(v)
  else {
    const t = Date.parse(String(v).includes('T') || String(v).endsWith('Z') ? String(v) : String(v).replace(' ', 'T') + 'Z')
    if (!Number.isFinite(t)) throw bad(`Value for ${field} must be a timestamp`)
    sec = Math.floor(t / 1000)
  }
  return `fromUnixTimestamp(${p.add('UInt32', sec)})`
}
const list = (v: unknown, field: string): Scalar[] => {
  const a = Array.isArray(v) ? v : String(v ?? '').split(',').map((s) => s.trim()).filter(Boolean)
  if (!a.length) throw bad(`${field}: list is empty`)
  if (a.length > 500) throw bad(`${field}: too many list values (max 500)`)
  return a as Scalar[]
}

/** Compile one condition against one SQL left-hand expression of a given kind. Positive ops only. */
function condOn(lhs: string, kind: string, op: Op, value: unknown, field: string, p: Params): string {
  const isNum = kind === 'uint' || kind === 'bool'
  const isTime = kind === 'time'
  const isArr = kind === 'array'
  const val1 = (v: unknown) => (isNum ? numParam(p, v, field) : isTime ? timeParam(p, v, field) : p.str(v as Scalar))
  const strLhs = isNum || isTime ? `toString(${lhs})` : isArr ? `arrayStringConcat(${lhs}, ',')` : lhs
  switch (op) {
    case '=':
      if (isArr) return `has(${lhs}, ${p.str(value as Scalar)})`
      return `${lhs} = ${val1(value)}`
    case '>': case '<': case '>=': case '<=':
      if (!isNum && !isTime) throw bad(`${op} needs a numeric or time field (${field})`)
      return `${lhs} ${op} ${val1(value)}`
    case 'in': {
      const vs = list(value, field)
      if (isArr) return `hasAny(${lhs}, [${vs.map((x) => p.str(x)).join(',')}])`
      return `${lhs} IN (${vs.map((x) => val1(x)).join(',')})`
    }
    case 'like': {
      let s = String(value ?? '')
      if (!/[%_]/.test(s)) s = `%${s}%`
      if (isArr) return `arrayExists(x -> x LIKE ${p.str(s)}, ${lhs})`
      return `${strLhs} LIKE ${p.str(s)}`
    }
    case 'regex': {
      const s = String(value ?? '')
      if (!s || s.length > 500) throw bad(`${field}: regex must be 1-500 characters`)
      return `match(${strLhs}, ${p.str(s)})`
    }
    case 'exists':
      return isNum ? `${lhs} != 0` : isTime ? `toUnixTimestamp(${lhs}) != 0` : isArr ? `notEmpty(${lhs})` : `notEmpty(${lhs})`
    case 'between': {
      const v = Array.isArray(value) ? value : String(value ?? '').split(',')
      if (v.length !== 2) throw bad(`${field}: BETWEEN needs exactly two values`)
      return `${lhs} BETWEEN ${val1(v[0])} AND ${val1(v[1])}`
    }
    default:
      throw bad(`Unsupported operator ${op}`)
  }
}

export function compileFilter(f: Filter, p: Params): string {
  if (!f || typeof f.field !== 'string' || typeof f.op !== 'string') throw bad('Malformed filter')
  const neg = NEGATED[f.op]
  const op = (neg ?? f.op) as Op
  const wrap = (s: string) => (neg ? `NOT (${s})` : s)

  if (f.field in VIRTUAL_MULTI) {
    const parts = VIRTUAL_MULTI[f.field].map((c) => condOn(c, 'string', op, f.value, f.field, p))
    return wrap(`(${parts.join(' OR ')})`)
  }
  if (f.field in VIRTUAL_EXPR) {
    return wrap(condOn(`toUInt8(${VIRTUAL_EXPR[f.field]})`, 'bool', op, f.value, f.field, p))
  }
  const col = COLUMN_MAP[f.field]
  if (!col) throw bad(`Unknown field: ${f.field}`)
  const lhs = col.kind === 'uuid' ? `toString(\`${col.name}\`)` : `\`${col.name}\``
  const kind = col.kind === 'uuid' ? 'string' : col.kind
  return wrap(condOn(lhs, kind, op, f.value, f.field, p))
}

function compileNode(n: QueryNode, p: Params, depth: number, count: { n: number }): string {
  if (depth > 8) throw bad('Query nesting too deep')
  if (++count.n > 200) throw bad('Query too large')
  if (n.type === 'cond') return compileFilter(n, p)
  if (n.type !== 'group' || !Array.isArray(n.children)) throw bad('Malformed query node')
  const parts = n.children.map((c) => compileNode(c, p, depth + 1, count)).filter(Boolean)
  if (!parts.length) return ''
  const body = `(${parts.join(n.op === 'OR' ? ' OR ' : ' AND ')})`
  return n.not ? `NOT ${body}` : body
}

const FORBIDDEN = /\b(select|from|union|join|insert|alter|drop|create|truncate|attach|detach|rename|optimize|system|grant|revoke|kill|set|settings|format|into|outfile|with|show|describe|exchange|url|file|s3|remote|cluster|mysql|postgresql|odbc|jdbc|input|executable|dictget|currentuser|getsetting|hdfs|azureblobstorage|mongodb|redis|sqlite|numbers|zeros|generaterandom)\b/i

/** Validates a bare WHERE expression typed in Advanced mode. Execution is additionally read-only. */
export function sanitizeWhere(raw: string): string {
  const s = raw.trim()
  if (!s) return ''
  if (s.length > 4000) throw bad('WHERE expression too long')
  // strip string literals before inspecting tokens
  let stripped = ''
  let i = 0
  while (i < s.length) {
    const ch = s[i]
    if (ch === "'") {
      i++
      while (i < s.length && (s[i] !== "'" || s[i - 1] === '\\')) i++
      if (i >= s.length) throw bad('Unterminated string literal')
      i++
      stripped += "''"
    } else if (ch === '`' || ch === '"') {
      const q = ch
      let j = i + 1
      while (j < s.length && s[j] !== q) j++
      if (j >= s.length) throw bad('Unterminated quoted identifier')
      stripped += s.slice(i + 1, j)
      i = j + 1
    } else {
      stripped += ch
      i++
    }
  }
  if (/;|--|\/\*|\*\/|#|\\/.test(stripped)) throw bad('Comments, semicolons and escapes are not allowed outside strings')
  const m = FORBIDDEN.exec(stripped)
  if (m) throw bad(`Keyword/function not allowed in WHERE: ${m[1]}`)
  let depth = 0
  for (const ch of stripped) {
    if (ch === '(') depth++
    if (ch === ')' && --depth < 0) throw bad('Unbalanced parentheses')
  }
  if (depth !== 0) throw bad('Unbalanced parentheses')
  return s
}

export interface Compiled {
  where: string
  params: ParamMap
  p: Params
}

/** Builds WHERE (time first, so the primary key / partitions prune) + filters. */
export function compileScope(scope: Scope, extra: string[] = []): Compiled {
  if (!scope || !Number.isFinite(scope.from) || !Number.isFinite(scope.to)) throw new ApiError('bad_request', 'scope.from / scope.to (epoch seconds) are required', 400)
  if (scope.to <= scope.from) throw new ApiError('bad_request', 'scope.to must be after scope.from', 400)
  const p = new Params()
  const parts = [
    `event_time >= fromUnixTimestamp(${p.add('UInt32', Math.floor(scope.from))})`,
    `event_time < fromUnixTimestamp(${p.add('UInt32', Math.ceil(scope.to))})`,
  ]
  for (const f of scope.filters ?? []) parts.push(compileFilter(f, p))
  if (scope.tree) {
    const t = compileNode(scope.tree, p, 0, { n: 0 })
    if (t) parts.push(t)
  }
  if (scope.where) {
    const w = sanitizeWhere(scope.where)
    if (w) parts.push(`(${w})`)
  }
  parts.push(...extra)
  return { where: `WHERE ${parts.join('\n  AND ')}`, params: p.vals, p }
}
