// `node server/ai/worker.ts`: the AI analysis worker, its own Deployment so a slow model can never slow detection or notifications. Health on AI_HEALTH_PORT (default 8082):
// /healthz (loop alive), /readyz (always ready when the loop runs: Ollama is optional; the body says whether it is reachable), /metrics. Graceful shutdown re-queues running jobs.
import http from 'node:http'
import { pool } from '../auth/db.ts'
import { initNotify } from '../notify/store.ts'
import { loadAiConfig } from './config.ts'
import { healthTick, makeDeps, metrics, mirrorTick, runTick, scanTick } from './service.ts'
import { aiTick as tiAiTick } from '../ti/ai.ts'
import * as store from './store.ts'

const deps = makeDeps(loadAiConfig())
await initNotify(); await store.initAi()
let stopping = false, lastTick = Date.now(), lastHealth = 0, lastScan = 0, lastMirror = 0
const errors: Record<string, string> = {}
const log = (m: string, x: Record<string, unknown> = {}) => console.log(JSON.stringify({ ts: new Date().toISOString(), component: 'ndr-ai-worker', msg: m, ...x }))
log(deps.cfg.enabled ? 'AI analysis enabled' : 'AI analysis disabled', { reason: deps.cfg.reason, model: deps.cfg.model || null, concurrency: deps.cfg.maxConcurrent })

const srv = http.createServer(async (req, res) => {
  const send = (c: number, b: unknown, t = 'application/json') => { res.writeHead(c, { 'Content-Type': t }); res.end(typeof b === 'string' ? b : JSON.stringify(b)) }
  const alive = Date.now() - lastTick < 60_000
  if (req.url === '/healthz') return send(alive ? 200 : 503, { alive })
  if (req.url === '/readyz') return send(alive ? 200 : 503, { ready: alive, ai_enabled: deps.cfg.enabled, circuit: deps.client.circuit, errors, note: 'Ollama is optional; readiness does not depend on it.' })
  if (req.url === '/metrics') {
    const q = await store.queueStats().catch(() => null)
    const p = (xs: number[], f: number) => (xs.length ? [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(f * xs.length))] : 'NaN')
    return send(200, [`ndr_ai_queue_depth ${q ? q.pending + q.running : 'NaN'}`, `ndr_ai_in_flight ${deps.client.inFlight}`, `ndr_ai_jobs_ok_total ${metrics.jobsOk}`, `ndr_ai_jobs_failed_total ${metrics.jobsFailed}`, `ndr_ai_validation_failures_total ${metrics.validationFailures}`,
      `ndr_ai_injection_flagged_total ${metrics.injectionFlagged}`, `ndr_ai_timeouts_total ${deps.client.stats.timeouts}`, `ndr_ai_breaker_open ${deps.client.circuit === 'open' ? 1 : 0}`, `ndr_ai_last_success_timestamp ${metrics.lastSuccess}`,
      `ndr_ai_request_duration_ms{quantile="0.5"} ${p(metrics.latencies, 0.5)}`, `ndr_ai_request_duration_ms{quantile="0.95"} ${p(metrics.latencies, 0.95)}`, `ndr_ai_oldest_pending_age_seconds ${q?.oldest_pending_age_sec ?? 'NaN'}`].join('\n') + '\n', 'text/plain; version=0.0.4')
  }
  send(404, {})
}).listen(Number(process.env.AI_HEALTH_PORT ?? 8082), '0.0.0.0')

const guard = async (name: string, fn: () => Promise<unknown>) => { try { await fn(); delete errors[name] } catch (e) { errors[name] = (e as Error).message.slice(0, 300); log(`${name} failed`, { error: errors[name] }) } }
process.on('SIGTERM', () => { stopping = true }); process.on('SIGINT', () => { stopping = true })
while (!stopping) {
  lastTick = Date.now()
  if (Date.now() - lastHealth > 30_000) { lastHealth = Date.now(); await guard('health', () => healthTick(deps)) }
  if (Date.now() - lastScan > 30_000) { lastScan = Date.now(); await guard('scan', () => scanTick(deps)) }
  await guard('run', () => runTick(deps))
  await guard('ti-explain', () => tiAiTick(deps))
  if (Date.now() - lastMirror > 30_000) { lastMirror = Date.now(); await guard('mirror', () => mirrorTick()) }
  for (let w = 0; w < 3000 && !stopping; w += 250) await new Promise((r) => setTimeout(r, 250))
}
// graceful shutdown: let in-flight requests finish (bounded), then put anything still running back in the queue
const deadline = Date.now() + 20_000
while (deps.client.inFlight > 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 250))
await pool.query("UPDATE ml_ai_analyses SET status = 'pending', locked_until = 0, attempts = GREATEST(0, attempts - 1) WHERE status = 'running'").catch(() => undefined)
srv.close(); await pool.end(); log('ai worker stopped')
