// AI analysis worker logic. Detection, correlation and alerting do not depend on any of this: the worker only READS incidents and alerts, and adds an advisory analysis next to them.
// It never changes a severity, a score, a status or a notification route, never calls Ollama inside an API request, and never lets the model touch ClickHouse, PostgreSQL or Kubernetes.
import { all, get, now } from '../auth/db.ts'
import { query } from '../ch.ts'
import { config } from '../config.ts'
import { insertRows, writerConfigured } from '../notify/chwrite.ts'
import { buildPayload, type AiBrief, type AlertSummary } from '../notify/payload.ts'
import { plan } from '../notify/policy.ts'
import * as nstore from '../notify/store.ts'
import { loadAiConfig, sevAtLeast, SEVERITY_ORDER, type AiConfig } from './config.ts'
import { buildEvidence, type Q } from './evidence.ts'
import { loadIndex } from '../inventory/store.ts'
import { OllamaClient, OllamaError } from './ollama.ts'
import { PROMPT_VERSION } from './prompt.ts'
import { briefOf, cachedView, reputationFor } from '../intel/service.ts'
import { checkClaims, disagreement, SCHEMA_VERSION, validateAssessment } from './schema.ts'
import * as store from './store.ts'

export interface Deps { inventory?: () => Promise<import('../inventory/resolve.ts').Index>; cfg: AiConfig; client: OllamaClient; q: Q; db: string; trafficTable: string; publicUrl: () => string; reputation?: (ip: string) => Promise<import('../intel/service.ts').RepBrief | null> }
const log = (level: string, msg: string, extra: Record<string, unknown> = {}) => console.log(JSON.stringify({ ts: new Date().toISOString(), level, component: 'ndr-ai-worker', msg, ...extra }))

export const chQ: Q = async (label, sql, params = {}) => (await query(sql, params as Record<string, string | number>)).rows as any[]
export function makeDeps(cfg = loadAiConfig(), fetchImpl: typeof fetch = fetch, q: Q = chQ): Deps {
  return { cfg, client: new OllamaClient(cfg, fetchImpl), q, db: config.database, trafficTable: config.table, publicUrl: () => process.env.PUBLIC_URL ?? 'http://localhost:8180', reputation: async (ip) => briefOf(await cachedView(ip)) }
}

export const metrics = { jobsOk: 0, jobsFailed: 0, validationFailures: 0, injectionFlagged: 0, lastSuccess: 0, lastError: '', latencies: [] as number[], scans: 0, enqueued: 0, skippedQueueFull: 0, followups: 0 }
const pct = (xs: number[], p: number) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))] }

/** PG row -> the brief shown in the UI and attached to notifications. */
export function briefFrom(row: any): AiBrief | null {
  const r = row?.result
  if (!r) return null
  return { summary: r.incident_summary, assessment: r.assessment, facts: r.observed_facts ?? [], supporting: r.supporting_evidence ?? [], contradictory: r.contradictory_evidence ?? [], hypotheses: r.hypotheses ?? [], benign: r.benign_explanations ?? [], actions: r.recommended_actions ?? [],
    missing: r.missing_telemetry ?? [], confidence: r.analysis_confidence, model: row.model ?? '', at: Number(row.finished_at) || 0, warnings: row.validation?.warnings ?? [], disagrees: row.disagreement?.note,
    // present only for schema v2 analyses; an older stored analysis simply lacks them
    outcomeView: r.outcome_view, confidenceReason: r.confidence_reason, conclusions: Array.isArray(r.conclusions) ? r.conclusions : undefined }
}

/** Which incidents get analysed: only alerts at or above AI_MIN_SEVERITY that are still open, once per material change, bounded queue. Never every event. */
export async function scanTick(d: Deps): Promise<number> {
  if (!d.cfg.enabled) return 0
  metrics.scans++
  const sevs = SEVERITY_ORDER.filter((s) => sevAtLeast(s, d.cfg.minSeverity))
  const rows = await all<any>("SELECT id, severity, summary FROM ml_alerts WHERE severity = ANY(?) AND status IN ('new','acknowledged','investigating') AND NOT suppressed AND updated_at > ? ORDER BY risk DESC LIMIT 300", `{${sevs.join(',')}}`, now() - 86400)
  let n = 0
  for (const a of rows) {
    if (await store.hasOpen(a.id)) continue
    const detections = a.summary?.incident?.detections ?? 0
    const stateKey = `${a.severity}:${detections}`
    const last = await store.latestCompleted(a.id)
    const rose = last && sevAtLeast(a.severity, last.incident_severity ?? 'informational') && a.severity !== last.incident_severity
    // a newer prompt or schema re-analyses an incident once, so analysts see the structured report instead of the older format
    const outdated = !!last && last.prompt_version !== PROMPT_VERSION
    if (last && last.state_key === stateKey && !outdated) continue
    if (last && !rose && !outdated && now() - Number(last.finished_at) < d.cfg.reanalyzeSec) continue
    const pending = await store.pendingCount()
    if (pending >= d.cfg.maxQueue && a.severity !== 'critical') { metrics.skippedQueueFull++; continue }
    if (pending >= d.cfg.maxQueue * 2) { metrics.skippedQueueFull++; continue }
    const id = await store.enqueueAnalysis({ incidentId: a.id, stateKey, promptVersion: PROMPT_VERSION, schemaVersion: SCHEMA_VERSION, severity: a.severity, priority: store.PRIORITY[a.severity] ?? 20, trigger: 'auto' })
    if (id) { n++; metrics.enqueued++ }
  }
  return n
}

const backoff = (attempt: number) => Math.min(900, 30 * 2 ** Math.max(0, attempt - 1))

export async function runJob(d: Deps, job: store.AiJob): Promise<'completed' | 'retry' | 'failed'> {
  if (!d.cfg.enabled) return (await store.fail(job, 'disabled', d.cfg.reason, null)) as 'failed'
  let built
  try { built = await buildEvidence(job.incident_id, d.q, { db: d.db, trafficTable: d.trafficTable, maxChars: d.cfg.maxEvidenceChars, inventory: d.inventory ?? loadIndex, reputation: d.reputation }) }
  catch (e) { metrics.jobsFailed++; return (await store.fail(job, 'evidence_error', `evidence could not be prepared: ${(e as Error).message}`, 60)) as 'retry' | 'failed' }
  if (!built) { metrics.jobsFailed++; return (await store.fail(job, 'no_evidence', 'the incident has no usable evidence (not found, or larger than the limit after pruning)', null)) as 'failed' }
  metrics.injectionFlagged += built.sanitization.flagged
  const t0 = Date.now()
  let res
  try { res = await d.client.chat(built.json) }
  catch (e) {
    const err = e as OllamaError, kind = err.kind ?? 'unavailable'
    metrics.jobsFailed++; metrics.lastError = `${kind}: ${err.message}`.slice(0, 200)
    const conn = ['unavailable', 'timeout', 'circuit_open', 'model_missing'].includes(kind)
    // an outage or a missing model is not the job's fault: it waits (up to 24 h) without consuming attempts
    return (await store.fail(job, kind, err.message, kind === 'model_missing' ? 300 : kind === 'circuit_open' ? Math.ceil(d.cfg.breakerCooldownMs / 1000) + 5 : backoff(job.attempts), conn)) as 'retry' | 'failed'
  }
  const v = validateAssessment(res.content, d.cfg.maxResponseChars)
  if (!v.ok || !v.value) {
    metrics.validationFailures++; metrics.jobsFailed++
    return (await store.fail(job, 'invalid_response', `the model's reply failed validation: ${v.errors.slice(0, 3).join('; ')}`, backoff(job.attempts), false, { validation: { ok: false, errors: v.errors, warnings: [] }, model: res.model, durationMs: res.durationMs })) as 'retry' | 'failed'
  }
  const warnings = checkClaims(v.value, built.json)
  const dis = disagreement(v.value, built.evidence.incident.computed_severity, built.evidence.incident.original_firewall_severity ?? '')
  const st = await store.getState<any>('ollama')
  await store.complete(job.id, { model: res.model, digest: st?.model?.digest, evidenceHash: built.hash, evidence: built.evidence, refs: built.refs, sanitization: built.sanitization, result: v.value, validation: { ok: true, errors: [], warnings, schema: SCHEMA_VERSION, prompt: PROMPT_VERSION },
    disagreement: dis, durationMs: res.durationMs, promptTokens: res.promptTokens, outputTokens: res.outputTokens, severity: built.evidence.incident.computed_severity })
  metrics.jobsOk++; metrics.lastSuccess = now(); metrics.latencies = [...metrics.latencies, res.durationMs].slice(-100)
  await store.setState('ai_runtime', { last_success: metrics.lastSuccess, p50_ms: pct(metrics.latencies, 0.5), p95_ms: pct(metrics.latencies, 0.95), jobs_ok: metrics.jobsOk, jobs_failed: metrics.jobsFailed, validation_failures: metrics.validationFailures, injection_flagged: metrics.injectionFlagged })
  if (job.trigger === 'auto' && d.cfg.followupNotify) await followup(d, job.incident_id, built.hash).catch((e) => log('warn', 'follow-up failed', { error: (e as Error).message }))
  return 'completed'
}

/** The alert was already sent without waiting for the model. When the analysis completes, a follow-up carries it to the channels that were told, once per analysis. */
export async function followup(d: Deps, incidentId: string, hash: string): Promise<number> {
  const a = await get<any>('SELECT id, severity, status, suppressed, first_seen, first_notified_at, summary FROM ml_alerts WHERE id = ?', incidentId)
  if (!a || a.first_notified_at == null || a.status !== 'new') return 0
  const row = await store.latestCompleted(incidentId); const full = await store.latestFor(incidentId); const brief = briefFrom(full)
  if (!row || !brief) return 0
  const settings = await nstore.getSettings(), channels = await nstore.listChannels()
  const targets = plan({ id: a.id, severity: a.severity, status: a.status, suppressed: a.suppressed, first_seen: Number(a.first_seen) + 0 }, { ...settings, max_age_min: 1440 }, channels, now())
  const summary = a.summary as AlertSummary
  const payload = buildPayload({ ...summary, ai: brief, ai_status: 'completed', reputation: (d.reputation ? await d.reputation(summary.src_ip).catch(() => null) : await reputationFor(summary.src_ip)) ?? summary.reputation ?? null }, d.publicUrl())
  payload.note = `AI ANALYSIS FOLLOW-UP for alert ${a.id}. The deterministic alert was already sent and is unchanged. ${payload.note}`
  const n = await nstore.enqueue(targets.map((t) => ({ dedupe: `ai:${a.id}:${t.channel}:${hash.slice(0, 12)}`, kind: 'analysis' as const, alertId: a.id, channel: t.channel, severity: a.severity, payload })), settings.delivery.max_attempts)
  metrics.followups += n
  return n
}

/** Runs up to OLLAMA_MAX_CONCURRENT_REQUESTS jobs; the client enforces the cap too, so a larger claim can only queue, never overload Ollama. */
export async function runTick(d: Deps): Promise<number> {
  if (!d.cfg.enabled) return 0
  const jobs = await store.claim(d.cfg.maxConcurrent, d.cfg.timeoutMs / 1000 * (d.cfg.maxRetries + 2) + 60)
  await Promise.allSettled(jobs.map((j) => runJob(d, j).catch(async (e) => { log('error', 'analysis job crashed', { job: j.id, error: (e as Error).message }); await store.fail(j, 'internal_error', (e as Error).message, 120) })))
  return jobs.length
}

export async function healthTick(d: Deps) {
  const h = d.cfg.enabled ? await d.client.health() : { reachable: false, model: { present: false }, error: d.cfg.reason }
  const q = await store.queueStats()
  await store.setState('ollama', { enabled: d.cfg.enabled, reason: d.cfg.reason, configured_model: d.cfg.model || null, endpoint_host: d.cfg.baseUrl ? (() => { try { return new URL(d.cfg.baseUrl).host } catch { return null } })() : null,
    reachable: h.reachable, model: h.model, models_available: (h as any).models ?? [], error: h.error ?? null, circuit: d.client.circuit, in_flight: d.client.inFlight, queued_in_client: d.client.queued, stats: d.client.stats, checked_at: now(),
    limits: { timeout_s: d.cfg.timeoutMs / 1000, max_concurrent: d.cfg.maxConcurrent, max_retries: d.cfg.maxRetries, max_queue: d.cfg.maxQueue, min_severity: d.cfg.minSeverity, max_evidence_chars: d.cfg.maxEvidenceChars }, queue: q })
  return h
}

export async function mirrorTick(): Promise<number> {
  if (!writerConfigured()) return 0
  const rows = await store.unmirrored()
  if (!rows.length) return 0
  const dt = (s: number | null) => new Date((s ?? now()) * 1000).toISOString().replace('T', ' ').slice(0, 23)
  await insertRows('ndr_ml_llm_analyses', rows.map((r: any) => ({ analysis_id: r.id, incident_id: r.incident_id, created_at: dt(r.created_at), finished_at: dt(r.finished_at), status: r.status, trigger: r.trigger, model: r.model ?? '', model_digest: r.model_digest ?? '', prompt_version: r.prompt_version, schema_version: r.schema_version,
    evidence_hash: r.evidence_hash ?? '', evidence_refs: JSON.stringify(r.evidence_refs ?? {}), assessment: JSON.stringify(r.result ?? {}), validation: JSON.stringify(r.validation ?? {}), disagreement: JSON.stringify(r.disagreement ?? {}), duration_ms: r.duration_ms ?? 0, error_kind: r.error_kind ?? '' })))
  await store.markMirrored(rows.map((r: any) => r.id))
  return rows.length
}

