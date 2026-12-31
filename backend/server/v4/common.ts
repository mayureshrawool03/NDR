// Shared plumbing for the v4 API: query runner with per-request tracing, request metrics, and small helpers.
import { query, type ParamMap, type Result } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import type { QueryMeta } from '../../shared/types.ts'

export interface QueryTrace { label: string; ms: number; rowsRead?: number; sql?: string }
export interface Reply { data: unknown; meta: { queries: QueryTrace[]; sql_visible: boolean } }

/** Collects the queries one request ran, so the response can show timings and (for permitted users) the exact SQL. */
export class Trace {
  queries: QueryTrace[] = []
  showSql: boolean
  /** SQL is always captured; the route wrapper removes it from replies for users without hunt.run / settings.view (cached replies are shared between users). */
  constructor(_ctx: Ctx) { this.showSql = true }
  async q<T = Record<string, any>>(label: string, sql: string, params: ParamMap = {}, opts: { heavy?: boolean } = {}): Promise<Result<T>> {
    const r = await query<T>(sql, params, opts)
    const m: QueryMeta = r.meta
    this.queries.push({ label, ms: m.elapsed_ms, rowsRead: m.rows_read, sql: this.showSql ? m.sql : undefined })
    if (m.elapsed_ms > 1500) console.warn(`[slow-query] ${label} ${m.elapsed_ms}ms rows_read=${m.rows_read ?? '?'}`)
    return r
  }
  reply(data: unknown): Reply { return { data, meta: { queries: this.queries, sql_visible: this.showSql } } }
}

// ---------- request metrics (in memory; surfaced on the Data Health page) ----------
interface RouteStat { count: number; errors: number; ms: number[]; last: number }
const routes = new Map<string, RouteStat>()
const recentErrors: { at: number; route: string; kind: string; message: string; user: string }[] = []
export const startedAt = Date.now()

export function record(route: string, ms: number, error?: { kind: string; message: string }, user = '') {
  let s = routes.get(route)
  if (!s) routes.set(route, (s = { count: 0, errors: 0, ms: [], last: 0 }))
  s.count++; s.last = Date.now()
  s.ms.push(ms); if (s.ms.length > 200) s.ms.shift()
  if (error) {
    s.errors++
    recentErrors.push({ at: Math.floor(Date.now() / 1000), route, kind: error.kind, message: error.message.slice(0, 240), user })
    if (recentErrors.length > 50) recentErrors.shift()
  }
}
const pct = (a: number[], p: number) => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))] }
export function requestStats() {
  const out = [...routes.entries()].map(([route, s]) => ({ route, count: s.count, errors: s.errors, p50_ms: pct(s.ms, 50), p95_ms: pct(s.ms, 95), last: Math.floor(s.last / 1000) }))
  return { routes: out.sort((a, b) => b.count - a.count), recent_errors: [...recentErrors].reverse(), total: out.reduce((a, r) => a + r.count, 0), failed: out.reduce((a, r) => a + r.errors, 0) }
}

// ---------- helpers ----------
const NICE = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400]
/** Bucket width (seconds) giving about `target` points across the span. */
export const bucketFor = (span: number, target = 96) => NICE.find((n) => n >= span / target) ?? 86400
export const num = (v: unknown) => { const n = Number(v); return Number.isFinite(n) ? n : 0 }
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const
export const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1 }
/** `countIf` columns for each severity, to be used in a threat_logs SELECT. */
export const SEV_COLS = `countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high, countIf(severity = 'medium') AS medium, countIf(severity = 'low') AS low, countIf(severity = 'informational') AS informational`

