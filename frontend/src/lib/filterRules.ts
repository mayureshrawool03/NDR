// Filter value rules, shared by the "Add filter" form. Pure functions, no imports, so they are easy to test.
// The server validates again (model.ts); these checks exist so the analyst gets a clear message before anything is sent.

/** URL parameter for a "Does not equal" filter: `dst=8.8.8.8` is Equals, `not_dst=8.8.8.8` is Does not equal. */
export const NEG_PREFIX = 'not_'
export type Op = 'eq' | 'not'
export const OP_LABEL: Record<Op, string> = { eq: 'Equals', not: 'Does not equal' }

/** Plain-language rule for how filters combine, shown in the Add filter form and as a tooltip on the scope bar. */
export const COMBINE_RULE = 'All filters apply together (AND). Several Equals values on one field match any of them. Several Does not equal values on one field hide every one of them.'

const V4 = /^\d{1,3}(\.\d{1,3}){3}$/
const isV4 = (s: string) => V4.test(s) && s.split('.').every((o) => Number(o) <= 255)
const isV6 = (s: string) => {
  if (!s.includes(':') || !/^[0-9a-fA-F:.]+$/.test(s)) return false
  try { new URL(`http://[${s}]`); return true } catch { return false }
}
const IP_MSG = 'Enter a valid IP address (8.8.8.8), CIDR range (10.0.0.0/8) or prefix (10.10.*).'

export function validateIp(v: string): string | null {
  if (v.endsWith('*')) return /^[0-9a-fA-F:.]{1,45}$/.test(v.slice(0, -1)) ? null : IP_MSG
  if (v.includes('/')) {
    const [addr, len, ...rest] = v.split('/')
    if (rest.length || !/^\d{1,3}$/.test(len ?? '')) return IP_MSG
    if (isV4(addr)) return Number(len) <= 32 ? null : 'An IPv4 CIDR prefix length must be between 0 and 32.'
    if (isV6(addr)) return Number(len) <= 128 ? null : 'An IPv6 CIDR prefix length must be between 0 and 128.'
    return IP_MSG
  }
  return isV4(v) || isV6(v) ? null : IP_MSG
}

const PORTS = new Set(['port', 'dport', 'sport'])
const IPS = new Set(['ip', 'src', 'dst'])
const COUNTRIES = new Set(['cc', 'scc', 'dcc'])
const ENUMS: Record<string, { label: string; values: string[] }> = {
  out: { label: 'Outcome', values: ['allowed', 'denied'] },
  dir: { label: 'Direction', values: ['inbound', 'outbound', 'internal', 'external', 'unknown'] },
  sev: { label: 'Severity', values: ['critical', 'high', 'medium', 'low', 'informational'] },
}

/** null when the value is acceptable for this filter field (by its URL key, e.g. "dst", "dport"), otherwise a message the analyst can act on. */
export function validateFilterValue(key: string, raw: string): string | null {
  const v = raw.trim()
  if (!v) return 'Enter a value.'
  if (v.includes('|')) return 'The "|" character cannot be used in a value.'
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f]/.test(v)) return 'Remove the control characters from the value.'
  if (IPS.has(key)) return validateIp(v)
  if (PORTS.has(key)) return /^\d{1,5}$/.test(v) && Number(v) <= 65535 ? null : 'A port must be a whole number from 0 to 65535.'
  if (key === 'tid' || key === 'sid') return /^\d{1,18}$/.test(v) ? null : `${key === 'tid' ? 'Threat ID' : 'Session ID'} must be a whole number (digits only).`
  if (key === 'minb') return /^\d{1,15}$/.test(v) ? null : 'Minimum bytes must be a whole number.'
  if (key === 'proto') return /^[A-Za-z0-9_-]{1,20}$/.test(v) ? null : 'A protocol is a single word such as tcp, udp or icmp.'
  if (key === 'act') return /^[A-Za-z0-9_.-]{1,40}$/.test(v) ? null : 'An action is a single word such as allow, deny, drop or reset-both.'
  if (COUNTRIES.has(key)) return /^[\p{L}\p{M}\s.'(),-]{2,100}$/u.test(v) ? null : 'Enter a country name as it appears in the logs, for example United States.'
  const e = ENUMS[key]
  if (e) return e.values.includes(v) ? null : `${e.label} must be one of: ${e.values.join(', ')}.`
  const max = key === 'q' ? 120 : 200
  return v.length <= max ? null : `The value is too long (maximum ${max} characters).`
}

/** Adding a value that the same field already excludes (or requires) would leave nothing to show. Say so instead of silently producing an empty view. */
export function conflictMessage(label: string, op: Op, value: string, equals: string[], excluded: string[]): string | null {
  const same = (list: string[]) => list.some((x) => x.toLowerCase() === value.toLowerCase())
  if (op === 'not' && same(equals)) return `${label} is already filtered to equal ${value}. Remove that filter first; otherwise nothing would match.`
  if (op === 'eq' && same(excluded)) return `${label} is already set to not equal ${value}. Remove that filter first; otherwise nothing would match.`
  return null
}
