// Aggregation cache for the dashboard endpoints.
//   * A live dashboard re-asks the same aggregate questions every few seconds. Re-scanning millions of rows each time would load ClickHouse for
//     no analytical gain, so identical requests inside a TTL are answered from memory, and concurrent identical requests share one query.
//   * The TTL scales with the range: a 5-minute window may change every 10 s, a 24-hour window barely moves in a minute.
//   * Relative windows (ending "now") are floored to the TTL so repeated polls produce the same key; the response carries the exact window used.
//   * Absolute (custom) windows are never altered, so their numbers always equal a direct ClickHouse query for the same bounds.
import type { Handler } from './routes.ts'

const MAX_ENTRIES = 400
const store = new Map<string, { at: number; ttl: number; v: Promise<{ data: unknown; meta: unknown }> }>()
export const cacheStats = { hits: 0, misses: 0 }

/** Seconds a result for this window may be reused. */
export const ttlFor = (spanSec: number) => Math.min(60, Math.max(10, Math.round(spanSec / 1000)))

export interface Window { from: number; to: number; relative: boolean }
export function windowOf(scope: { from?: number; to?: number } | undefined, nowSec = Math.floor(Date.now() / 1000)): Window | null {
  if (!scope || !Number.isFinite(scope.from) || !Number.isFinite(scope.to)) return null
  const from = Number(scope.from), to = Number(scope.to)
  // a window that ends within two minutes of now is a "live" one; anything older is an explicit, immutable selection
  return { from, to, relative: Math.abs(nowSec - to) <= 120 }
}

export function cached(name: string, h: Handler, now: () => number = () => Date.now()): Handler {
  return (body, ctx) => {
    const w = windowOf(body?.scope, Math.floor(now() / 1000))
    if (!w) return h(body, ctx)
    const span = w.to - w.from
    const ttl = w.relative ? ttlFor(span) : 300
    let b = body
    if (w.relative) {
      // floor the end to the TTL and keep the span, so every poll inside the TTL asks the identical question
      const to = Math.floor(w.to / ttl) * ttl
      b = { ...body, scope: { ...body.scope, from: to - span, to } }
    }
    const key = `${name}|${JSON.stringify(b)}`
    const hit = store.get(key)
    if (hit && now() - hit.at < hit.ttl * 1000) { cacheStats.hits++; return hit.v }
    cacheStats.misses++
    const v = h(b, ctx)
    store.set(key, { at: now(), ttl, v })
    v.catch(() => { if (store.get(key)?.v === v) store.delete(key) })
    if (store.size > MAX_ENTRIES) for (const k of store.keys()) { if (k !== key) store.delete(k); if (store.size <= MAX_ENTRIES * 0.75) break }
    return v
  }
}
export const clearCache = () => store.clear()
