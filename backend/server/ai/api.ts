// API for the AI analysis: read the latest analysis of an incident, read the AI health/queue, and ask for an analysis. Nothing here calls Ollama: a request only inserts a queue row,
// the worker does the inference, so the API never waits on a model. Evidence shown to users is the already-sanitised package that was sent to the model.
import { audit } from '../auth/audit.ts'
import { get, now } from '../auth/db.ts'
import { hit } from '../auth/rateLimit.ts'
import { ApiError } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import type { H } from '../v4/explore.ts'
import { loadAiConfig, sevAtLeast } from './config.ts'
import { PROMPT_VERSION } from './prompt.ts'
import { SCHEMA_VERSION } from './schema.ts'
import { briefFrom } from './service.ts'
import * as store from './store.ts'

const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const bad = (m: string) => new ApiError('bad_request', m, 400)
const need = (ctx: Ctx, p: string) => { if (!ctx.permissions.has(p)) throw new ApiError('forbidden', 'You do not have permission for this action.', 403) }
const id = (v: unknown) => { if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(v)) throw bad('invalid id'); return v }

/** Whether AI analysis is on. The worker publishes its own view (so the API deployment needs no Ollama settings); the API's environment is only a fallback before the worker has reported. */
async function enabledState(): Promise<{ enabled: boolean; reason: string | null; ollama: any }> {
  const ollama = await store.getState<any>('ollama'), cfg = loadAiConfig()
  if (ollama && typeof ollama.enabled === 'boolean') return { enabled: ollama.enabled, reason: ollama.enabled ? null : (ollama.reason ?? cfg.reason), ollama }
  return { enabled: cfg.enabled, reason: cfg.enabled ? null : cfg.reason, ollama }
}

/** pending | running | completed | failed | unavailable | not_configured, derived from the newest job and the worker's last health check. */
export function statusOf(cfgEnabled: boolean, latest: any, ollama: any): string {
  if (!cfgEnabled) return 'not_configured'
  if (!latest) return 'pending'
  if (latest.status === 'completed') return 'completed'
  if (latest.status === 'failed') return 'failed'
  if (latest.status === 'running') return 'running'
  if (['unavailable', 'timeout', 'circuit_open', 'model_missing'].includes(latest.error_kind) || (ollama && (!ollama.reachable || ollama.model?.present === false))) return 'unavailable'
  return 'pending'
}

export const aiAnalysis: H = async (b: Record<string, any>, ctx: Ctx) => {
  need(ctx, 'alerts.view')
  const incident = id(b.id)
  const [latestDone, latest, history, st] = await Promise.all([store.latestFor(incident), store.latestAny(incident), store.historyFor(incident), enabledState()])
  const cfg = { enabled: st.enabled, reason: st.reason ?? '' }, ollama = st.ollama
  const done = latestDone?.status === 'completed' ? latestDone : null
  const status = done && latest?.status !== 'running' && latest?.status !== 'pending' ? 'completed' : statusOf(cfg.enabled, latest, ollama)
  return reply({
    enabled: cfg.enabled, reason: cfg.enabled ? null : cfg.reason, status, label: 'AI-generated analysis: advisory hypotheses from the evidence below, not confirmed security facts. It does not change the detection or its severity.',
    analysis: done ? { id: done.id, brief: briefFrom(done), assessment: done.result, validation: done.validation, disagreement: done.disagreement, model: done.model, model_digest: done.model_digest, prompt_version: done.prompt_version, schema_version: done.schema_version,
      created_at: done.created_at, finished_at: done.finished_at, duration_ms: done.duration_ms, evidence: done.evidence, evidence_hash: done.evidence_hash, sanitization: done.sanitization, trigger: done.trigger } : null,
    in_progress: latest && ['pending', 'running'].includes(latest.status) ? { status: latest.status, attempts: latest.attempts, last_error: latest.error_kind ? `${latest.error_kind}` : null, next_attempt_at: latest.next_attempt_at } : null,
    last_failure: latest?.status === 'failed' ? { error_kind: latest.error_kind, error: latest.error, validation: latest.validation, at: latest.finished_at } : null, history,
  })
}

export const aiStatus: H = async (_b: Record<string, any>, ctx: Ctx) => {
  need(ctx, 'detection.view')
  const st = await enabledState(), cfg0 = loadAiConfig(), cfg = { enabled: st.enabled, reason: st.reason ?? '', model: st.ollama?.configured_model ?? cfg0.model }
  const [runtime, queue] = [await store.getState<any>('ai_runtime'), await store.queueStats()]
  const ollama = st.ollama
  const age = ollama?.checked_at ? now() - ollama.checked_at : null
  return reply({
    enabled: cfg.enabled, reason: cfg.enabled ? null : cfg.reason, configured_model: cfg.model || null, worker_seen: age != null && age < 180, last_health_check_age_sec: age,
    ollama: ollama ? { reachable: ollama.reachable, model: ollama.model, models_available: ollama.models_available, error: ollama.error, circuit: ollama.circuit, in_flight: ollama.in_flight, endpoint_host: ollama.endpoint_host, limits: ollama.limits, request_stats: ollama.stats } : null,
    runtime: runtime ?? null, queue, versions: { prompt: PROMPT_VERSION, schema: SCHEMA_VERSION },
    note: 'Ollama is optional. When it is unavailable, detection, correlation and alerting continue unchanged; analyses are retried when it returns.',
  })
}

export const aiAnalyze: H = async (b: Record<string, any>, ctx: Ctx) => {
  need(ctx, 'alert.acknowledge')
  const incident = id(b.id), st = await enabledState()
  if (!st.enabled) throw bad(st.reason ?? 'AI analysis is not configured')
  const g = hit(`ai-analyze:${ctx.user}`, 5, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many analysis requests. Try again in ${g.retryAfter} s.`, 429)
  const a = await get<any>('SELECT id, severity FROM ml_alerts WHERE id = ?', incident)
  if (!a) throw new ApiError('bad_request', 'Incident alert not found', 404)
  if (await store.hasOpen(incident)) return reply({ queued: false, note: 'An analysis for this incident is already queued or running.' })
  const jid = await store.enqueueAnalysis({ incidentId: incident, stateKey: `manual:${Date.now()}`, promptVersion: PROMPT_VERSION, schemaVersion: SCHEMA_VERSION, severity: a.severity, priority: 90, trigger: 'manual', by: ctx.user })
  await audit({ type: 'AI_ANALYSIS_REQUESTED', meta: { actor_login: ctx.user, incident_id: incident } })
  return reply({ queued: !!jid, note: 'Queued. The AI worker analyses it in the background; the result appears on the incident page. Detection and alerting do not wait for it.' })
}
export { sevAtLeast }
