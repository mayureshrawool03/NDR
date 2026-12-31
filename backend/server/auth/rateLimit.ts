/** Fixed-window in-memory limiter. Single-process; put a shared limiter (nginx / Redis) in front for multiple replicas. */
const buckets = new Map<string, { n: number; reset: number }>()

export function hit(key: string, limit: number, windowSec: number): { ok: boolean; retryAfter: number } {
  const t = Date.now()
  const b = buckets.get(key)
  if (!b || b.reset <= t) { buckets.set(key, { n: 1, reset: t + windowSec * 1000 }); sweep(t); return { ok: true, retryAfter: 0 } }
  b.n++
  return b.n > limit ? { ok: false, retryAfter: Math.ceil((b.reset - t) / 1000) } : { ok: true, retryAfter: 0 }
}
let last = 0
function sweep(t: number) { if (t - last < 60_000) return; last = t; for (const [k, v] of buckets) if (v.reset <= t) buckets.delete(k) }
export const resetLimits = () => buckets.clear()
