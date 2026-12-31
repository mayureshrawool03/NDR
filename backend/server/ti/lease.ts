// A small lease so two processes (the notifier and a manual run from the API) never scan at once. Atomic in PostgreSQL; a crashed holder's lease simply expires.
import { get, now, run } from '../auth/db.ts'
import { randomUUID } from 'node:crypto'

export async function acquire(key: string, ttlSec: number): Promise<string | null> {
  const owner = randomUUID(), t = now()
  await run("INSERT INTO ti_state (key, value, updated_at) VALUES (?, '{}'::jsonb, 0) ON CONFLICT (key) DO NOTHING", `lease:${key}`)
  const n = await run("UPDATE ti_state SET value = ?::jsonb, updated_at = ? WHERE key = ? AND COALESCE((value->>'until')::bigint, 0) < ?", JSON.stringify({ owner, until: t + ttlSec }), t, `lease:${key}`, t)
  return n ? owner : null
}
export async function release(key: string, owner: string): Promise<void> {
  await run("UPDATE ti_state SET value = '{}'::jsonb WHERE key = ? AND value->>'owner' = ?", `lease:${key}`, owner)
}
export async function holder(key: string): Promise<{ until: number } | null> {
  const r = await get<{ value: { until?: number } }>('SELECT value FROM ti_state WHERE key = ?', `lease:${key}`)
  return r?.value?.until && r.value.until > now() ? { until: r.value.until } : null
}
