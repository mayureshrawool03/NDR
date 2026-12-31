// PostgreSQL: the analysis queue and the system of record for AI analyses (transactional claiming and de-duplication, like the notification outbox). Completed analyses are
// mirrored to ClickHouse (ndr_ml_llm_analyses) for history and audit. What is stored: the bounded, sanitised evidence package that was sent (aggregates only, no raw log lines),
// the validated assessment, model name and digest, schema and prompt versions, timing and the validation result.
import { all, get, now, q, run, tx } from '../auth/db.ts'

export const AI_SCHEMA = `
CREATE TABLE IF NOT EXISTS ml_ai_analyses (
  id BIGSERIAL PRIMARY KEY,
  incident_id TEXT NOT NULL, state_key TEXT NOT NULL, prompt_version TEXT NOT NULL, schema_version TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed')),
  trigger TEXT NOT NULL DEFAULT 'auto', requested_by TEXT, priority INTEGER NOT NULL DEFAULT 50, incident_severity TEXT,
  attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 4, next_attempt_at BIGINT NOT NULL, locked_until BIGINT NOT NULL DEFAULT 0,
  model TEXT, model_digest TEXT, evidence_hash TEXT, evidence JSONB, evidence_refs JSONB, sanitization JSONB,
  result JSONB, validation JSONB, disagreement JSONB, error TEXT, error_kind TEXT,
  created_at BIGINT NOT NULL, started_at BIGINT, finished_at BIGINT, duration_ms INTEGER, prompt_tokens INTEGER, output_tokens INTEGER,
  mirrored BOOLEAN NOT NULL DEFAULT FALSE,
  UNIQUE (incident_id, state_key, prompt_version)
);
CREATE INDEX IF NOT EXISTS ml_ai_due ON ml_ai_analyses (status, priority DESC, next_attempt_at);
CREATE INDEX IF NOT EXISTS ml_ai_incident ON ml_ai_analyses (incident_id, id DESC);
CREATE TABLE IF NOT EXISTS ml_ai_state (key TEXT PRIMARY KEY, value JSONB NOT NULL, updated_at BIGINT NOT NULL);
`
export const initAi = () => q(AI_SCHEMA)

export const PRIORITY: Record<string, number> = { critical: 100, high: 80, medium: 50, low: 20, informational: 5 }

export async function enqueueAnalysis(o: { incidentId: string; stateKey: string; promptVersion: string; schemaVersion: string; severity: string; priority: number; trigger: 'auto' | 'manual'; by?: string; maxAttempts?: number }): Promise<number | null> {
  const r = await get<{ id: number }>(`INSERT INTO ml_ai_analyses (incident_id, state_key, prompt_version, schema_version, trigger, requested_by, priority, incident_severity, max_attempts, next_attempt_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (incident_id, state_key, prompt_version) DO NOTHING RETURNING id`, o.incidentId, o.stateKey, o.promptVersion, o.schemaVersion, o.trigger, o.by ?? null, o.priority, o.severity, o.maxAttempts ?? 4, now(), now())
  return r?.id ?? null
}
export const pendingCount = async () => (await get<{ n: number }>("SELECT count(*) AS n FROM ml_ai_analyses WHERE status IN ('pending','running')"))!.n
export const latestCompleted = (incidentId: string) => get<any>("SELECT id, finished_at, incident_severity, state_key, prompt_version, schema_version FROM ml_ai_analyses WHERE incident_id = ? AND status = 'completed' ORDER BY id DESC LIMIT 1", incidentId)
export const hasOpen = async (incidentId: string) => !!(await get("SELECT 1 FROM ml_ai_analyses WHERE incident_id = ? AND status IN ('pending','running') LIMIT 1", incidentId))

export interface AiJob { id: number; incident_id: string; state_key: string; trigger: string; priority: number; incident_severity: string | null; attempts: number; max_attempts: number; created_at: number; requested_by: string | null }
/** Atomically leases the highest-priority due jobs. A job whose worker died is re-claimed after its lease. */
export async function claim(limit: number, leaseSec: number): Promise<AiJob[]> {
  const t = now()
  return all<AiJob>(`UPDATE ml_ai_analyses SET status = 'running', attempts = attempts + 1, locked_until = ?, started_at = ? WHERE id IN (
      SELECT id FROM ml_ai_analyses WHERE (status = 'pending' AND next_attempt_at <= ?) OR (status = 'running' AND locked_until < ?) ORDER BY priority DESC, next_attempt_at, id LIMIT ? FOR UPDATE SKIP LOCKED)
    RETURNING id, incident_id, state_key, trigger, priority, incident_severity, attempts, max_attempts, created_at, requested_by`, t + leaseSec, t, t, t, limit)
}
export const release = (ids: number[]) => ids.length ? run("UPDATE ml_ai_analyses SET status = 'pending', locked_until = 0, attempts = GREATEST(0, attempts - 1) WHERE id = ANY(?) AND status = 'running'", `{${ids.join(',')}}`) : Promise.resolve(0)

export async function complete(id: number, o: { model: string; digest?: string; evidenceHash: string; evidence: unknown; refs: unknown; sanitization: unknown; result: unknown; validation: unknown; disagreement: unknown; durationMs: number; promptTokens?: number; outputTokens?: number; severity: string }) {
  await run(`UPDATE ml_ai_analyses SET status = 'completed', model = ?, model_digest = ?, evidence_hash = ?, evidence = ?::jsonb, evidence_refs = ?::jsonb, sanitization = ?::jsonb, result = ?::jsonb, validation = ?::jsonb, disagreement = ?::jsonb,
    duration_ms = ?, prompt_tokens = ?, output_tokens = ?, incident_severity = ?, finished_at = ?, error = NULL, error_kind = NULL, locked_until = 0 WHERE id = ?`, o.model, o.digest ?? null, o.evidenceHash, JSON.stringify(o.evidence), JSON.stringify(o.refs), JSON.stringify(o.sanitization),
    JSON.stringify(o.result), JSON.stringify(o.validation), o.disagreement ? JSON.stringify(o.disagreement) : null, o.durationMs, o.promptTokens ?? null, o.outputTokens ?? null, o.severity, now(), id)
}
/** Failure. `retryInSec` re-queues the job; null makes it final. Connectivity failures (unavailable / circuit_open / timeout) do not consume an attempt, so an Ollama outage never exhausts the budget. */
export async function fail(job: AiJob, kind: string, error: string, retryInSec: number | null, keepAttempt = false, extra: { validation?: unknown; model?: string; durationMs?: number } = {}) {
  const giveUp = retryInSec == null || (!keepAttempt && job.attempts >= job.max_attempts) || now() - job.created_at > 24 * 3600
  if (giveUp) await run("UPDATE ml_ai_analyses SET status = 'failed', error = ?, error_kind = ?, finished_at = ?, locked_until = 0, validation = ?::jsonb, model = COALESCE(?, model), duration_ms = ? WHERE id = ?", error.slice(0, 500), kind, now(), extra.validation ? JSON.stringify(extra.validation) : null, extra.model ?? null, extra.durationMs ?? null, job.id)
  else await run("UPDATE ml_ai_analyses SET status = 'pending', error = ?, error_kind = ?, next_attempt_at = ?, locked_until = 0, attempts = attempts - ? WHERE id = ?", error.slice(0, 500), kind, now() + retryInSec, keepAttempt ? 1 : 0, job.id)
  return giveUp ? 'failed' : 'retry'
}

export const latestFor = (incidentId: string) => get<any>('SELECT * FROM ml_ai_analyses WHERE incident_id = ? ORDER BY (status = \'completed\') DESC, id DESC LIMIT 1', incidentId)
export const latestAny = (incidentId: string) => get<any>('SELECT * FROM ml_ai_analyses WHERE incident_id = ? ORDER BY id DESC LIMIT 1', incidentId)
export const historyFor = (incidentId: string, n = 6) => all<any>('SELECT id, status, trigger, requested_by, model, model_digest, created_at, finished_at, duration_ms, error_kind, error, evidence_hash, incident_severity FROM ml_ai_analyses WHERE incident_id = ? ORDER BY id DESC LIMIT ?', incidentId, n)
export async function briefs(ids: string[]): Promise<Map<string, any>> {
  if (!ids.length) return new Map()
  const rows = await all<any>("SELECT DISTINCT ON (incident_id) incident_id, result, model, finished_at, validation, disagreement FROM ml_ai_analyses WHERE incident_id = ANY(?) AND status = 'completed' ORDER BY incident_id, id DESC", `{${ids.join(',')}}`)
  return new Map(rows.map((r: any) => [r.incident_id, r]))
}
export const unmirrored = () => all<any>("SELECT * FROM ml_ai_analyses WHERE NOT mirrored AND status IN ('completed','failed') ORDER BY id LIMIT 50")
export const markMirrored = (ids: number[]) => ids.length ? run('UPDATE ml_ai_analyses SET mirrored = TRUE WHERE id = ANY(?)', `{${ids.join(',')}}`) : Promise.resolve(0)

export async function setState(key: string, value: unknown) { await run('INSERT INTO ml_ai_state (key, value, updated_at) VALUES (?, ?::jsonb, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at', key, JSON.stringify(value), now()) }
export const getState = async <T = any>(key: string): Promise<T | null> => (await get<{ value: T }>('SELECT value FROM ml_ai_state WHERE key = ?', key))?.value ?? null
export async function queueStats() {
  const r = await all<{ status: string; n: number }>("SELECT status, count(*) AS n FROM ml_ai_analyses WHERE created_at > ? OR status IN ('pending','running') GROUP BY status", now() - 86400)
  const by = Object.fromEntries(r.map((x: any) => [x.status, Number(x.n)]))
  const oldest = await get<{ t: number | null }>("SELECT min(created_at) AS t FROM ml_ai_analyses WHERE status = 'pending'")
  return { pending: by.pending ?? 0, running: by.running ?? 0, completed_24h: by.completed ?? 0, failed_24h: by.failed ?? 0, oldest_pending_age_sec: oldest?.t ? now() - oldest.t : 0 }
}
export { tx }
