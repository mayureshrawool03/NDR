// The analyst's current scope (time range + filters) lives in the URL, so every view is linkable and the browser's Back button walks the investigation.
import { useCallback, useMemo, useSyncExternalStore } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { NEG_PREFIX } from './filterRules'

/** `neg`: the field also accepts "Does not equal" (URL key `not_<key>`). Free text, minimum bytes and threat-name-contains have no meaningful complement. */
export interface FilterDef { key: string; api: string; label: string; multi?: boolean; num?: boolean; neg?: boolean }
export const FILTERS: FilterDef[] = [
  { key: 'ip', api: 'ip', label: 'IP (src or dst)', neg: true }, { key: 'src', api: 'src_ip', label: 'Source IP', neg: true }, { key: 'dst', api: 'dst_ip', label: 'Destination IP', neg: true },
  { key: 'port', api: 'port', label: 'Port (src or dst)', num: true, neg: true }, { key: 'dport', api: 'dst_port', label: 'Destination port', num: true, neg: true }, { key: 'sport', api: 'src_port', label: 'Source port', num: true, neg: true },
  { key: 'proto', api: 'protocol', label: 'Protocol', multi: true, neg: true }, { key: 'out', api: 'outcome', label: 'Outcome', neg: true }, { key: 'act', api: 'action', label: 'Action', multi: true, neg: true },
  { key: 'app', api: 'application', label: 'Application', multi: true, neg: true }, { key: 'rule', api: 'rule', label: 'Rule', multi: true, neg: true }, { key: 'fw', api: 'firewall', label: 'Firewall', multi: true, neg: true },
  { key: 'zone', api: 'zone', label: 'Zone (src or dst)', multi: true, neg: true }, { key: 'cc', api: 'country', label: 'Country (src or dst)', multi: true, neg: true },
  { key: 'scc', api: 'src_country', label: 'Source country', multi: true, neg: true }, { key: 'dcc', api: 'dst_country', label: 'Destination country', multi: true, neg: true },
  { key: 'dir', api: 'direction', label: 'Direction', neg: true }, { key: 'sev', api: 'severity', label: 'Severity', multi: true, neg: true }, { key: 'thr', api: 'threat_name', label: 'Threat name contains' },
  { key: 'tid', api: 'threat_id', label: 'Threat ID', num: true, neg: true }, { key: 'cat', api: 'threat_category', label: 'Threat category', multi: true, neg: true },
  { key: 'minb', api: 'min_bytes', label: 'Min bytes', num: true }, { key: 'sid', api: 'session_id', label: 'Session ID', num: true, neg: true }, { key: 'q', api: 'q', label: 'Text' },
]
const BY_KEY = Object.fromEntries(FILTERS.map((f) => [f.key, f]))
export const OUTCOME_LABEL: Record<string, string> = { allowed: 'Allowed', denied: 'Denied / enforced' }

export const RANGES = [
  { id: '5m', label: 'Last 5 minutes', sec: 300 }, { id: '15m', label: 'Last 15 minutes', sec: 900 }, { id: '1h', label: 'Last hour', sec: 3600 },
  { id: '24h', label: 'Last 24 hours', sec: 86400 }, { id: '7d', label: 'Last 7 days', sec: 7 * 86400 },
] as const

// ---- a shared clock: all queries in a refresh cycle use the same "now" ----
let nowSec = Math.floor(Date.now() / 1000)
let refreshedAt = Date.now()
const subs = new Set<() => void>()
const emit = () => subs.forEach((f) => f())
export const tickClock = () => { nowSec = Math.floor(Date.now() / 1000); emit() }
export const markRefreshed = () => { refreshedAt = Date.now(); emit() }
const sub = (f: () => void) => { subs.add(f); return () => { subs.delete(f) } }
export const useNowSec = () => useSyncExternalStore(sub, () => nowSec)
export const useRefreshedAt = () => useSyncExternalStore(sub, () => refreshedAt)

/** `not` maps an API field name to the values it must NOT equal ("Does not equal"). */
export type Filters = Record<string, string | number | string[] | Record<string, string[]> | undefined>
export interface Scope { from: number; to: number; filters: Filters }

export function useScope(opts: { exact?: boolean } = {}) {
  const [sp, setSp] = useSearchParams()
  const now = useNowSec()
  const rangeId = sp.get('r') ?? '24h'
  const spec = RANGES.find((r) => r.id === rangeId)
  const customFrom = Number(sp.get('from')), customTo = Number(sp.get('to'))
  const custom = rangeId === 'c' && customFrom > 0 && customTo > customFrom
  const to = custom ? customTo : opts.exact ? now + 1 : Math.floor(now / 15) * 15
  const from = custom ? customFrom : to - (spec?.sec ?? 86400)
  const spStr = sp.toString()
  const filters = useMemo<Filters>(() => {
    const f: Filters = {}
    const not: Record<string, string[]> = {}
    for (const d of FILTERS) {
      const raw = sp.get(d.key)
      if (raw != null && raw !== '') f[d.api] = d.multi ? raw.split('|').filter(Boolean) : d.num ? Number(raw) : raw
      const nr = d.neg ? sp.get(NEG_PREFIX + d.key) : null
      const vals = nr ? nr.split('|').filter(Boolean) : []
      if (vals.length) not[d.api] = vals
    }
    if (Object.keys(not).length) f.not = not
    return f
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [spStr])
  /** One entry per active filter chip: Equals filters first, then Does-not-equal ones. `param` is the URL key that removes it. */
  const active = useMemo(() => FILTERS.flatMap((d) => {
    const out: { def: FilterDef; values: string[]; neg: boolean; param: string }[] = []
    const raw = sp.get(d.key)
    if (raw) out.push({ def: d, values: d.multi ? raw.split('|').filter(Boolean) : [raw], neg: false, param: d.key })
    const nr = d.neg ? sp.get(NEG_PREFIX + d.key) : null
    if (nr) out.push({ def: d, values: nr.split('|').filter(Boolean), neg: true, param: NEG_PREFIX + d.key })
    return out
  }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [spStr])
  const scope = useMemo<Scope>(() => ({ from, to, filters }), [from, to, filters])

  const patch = useCallback((p: Record<string, string | number | string[] | null | undefined>, opts?: { replace?: boolean }) => {
    setSp((cur) => {
      const n = new URLSearchParams(cur)
      for (const [k, v] of Object.entries(p)) {
        if (v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length)) n.delete(k)
        else n.set(k, Array.isArray(v) ? v.join('|') : String(v))
      }
      return n
    }, { replace: opts?.replace })
  }, [setSp])
  const setRange = useCallback((id: string, f?: number, t?: number) => patch(id === 'c' ? { r: 'c', from: f, to: t } : { r: id === '24h' ? null : id, from: null, to: null }), [patch])
  const clearFilters = useCallback(() => setSp((cur) => { const n = new URLSearchParams(); for (const k of ['r', 'from', 'to']) if (cur.get(k)) n.set(k, cur.get(k)!); return n }), [setSp])
  return { rangeId, custom, from, to, spanSec: to - from, rangeLabel: custom ? 'Custom range' : spec?.label ?? 'Last 24 hours', filters, active, scope, patch, setRange, clearFilters, sp }
}

/** Build a link that keeps the time range, replaces the filters with `patch` (null removes one), and goes to `path`. */
export function useGo() {
  const nav = useNavigate()
  const [sp] = useSearchParams()
  return useCallback((path: string, patch: Record<string, string | number | string[] | null | undefined> = {}, opts?: { keepFilters?: boolean; extra?: Record<string, string> }) => {
    const n = new URLSearchParams()
    for (const k of ['r', 'from', 'to']) if (sp.get(k)) n.set(k, sp.get(k)!)
    if (opts?.keepFilters) for (const d of FILTERS) for (const k of [d.key, NEG_PREFIX + d.key]) if (sp.get(k)) n.set(k, sp.get(k)!)
    for (const [k, v] of Object.entries(patch)) { if (v === null || v === undefined || v === '') n.delete(k); else n.set(k, Array.isArray(v) ? v.join('|') : String(v)) }
    for (const [k, v] of Object.entries(opts?.extra ?? {})) n.set(k, v)
    const qs = n.toString()
    nav(`${path}${qs ? `?${qs}` : ''}`)
  }, [nav, sp])
}
export const isFilterKey = (k: string) => k in BY_KEY || (k.startsWith(NEG_PREFIX) && BY_KEY[k.slice(NEG_PREFIX.length)]?.neg === true)
