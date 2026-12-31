// Ollama client with the failure isolation the platform needs: bounded concurrency, per-request timeout, bounded retry, a circuit breaker, size limits on the reply, and health/model
// checks. It never pulls or changes a model, never calls the management endpoints (pull, delete, create, copy), and sends only what the caller gives it.
import { SYSTEM_PROMPT, userMessage } from './prompt.ts'
import { JSON_SCHEMA } from './schema.ts'
import type { AiConfig } from './config.ts'

export class OllamaError extends Error { kind: 'unavailable' | 'timeout' | 'model_missing' | 'bad_response' | 'circuit_open' | 'too_large'; constructor(kind: OllamaError['kind'], msg: string) { super(msg); this.kind = kind } }
export interface ModelInfo { present: boolean; digest?: string; size?: number; modified?: string; parameter_size?: string; quantization?: string }
export interface ChatResult { content: string; durationMs: number; promptTokens?: number; outputTokens?: number; model: string }

export class OllamaClient {
  private active = 0
  private waiters: Array<() => void> = []
  private fails = 0
  private openUntil = 0
  stats = { requests: 0, ok: 0, failed: 0, timeouts: 0, rejectedByBreaker: 0 }
  private cfg: AiConfig
  private fetchImpl: typeof fetch
  constructor(cfg: AiConfig, fetchImpl: typeof fetch = fetch) { this.cfg = cfg; this.fetchImpl = fetchImpl }

  get circuit(): 'closed' | 'open' | 'half_open' { return Date.now() < this.openUntil ? 'open' : this.fails >= this.cfg.breakerFails ? 'half_open' : 'closed' }
  get queued() { return this.waiters.length }
  get inFlight() { return this.active }
  private async slot<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active >= this.cfg.maxConcurrent) await new Promise<void>((r) => this.waiters.push(r))
    this.active++
    try { return await fn() } finally { this.active--; this.waiters.shift()?.() }
  }
  private ok() { this.fails = 0; this.openUntil = 0 }
  private bad() { this.fails++; if (this.fails >= this.cfg.breakerFails) this.openUntil = Date.now() + this.cfg.breakerCooldownMs }

  private async call(path: string, init: RequestInit, timeoutMs: number): Promise<Response> {
    try { return await this.fetchImpl(`${this.cfg.baseUrl}${path}`, { ...init, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) }) }
    catch (e) {
      const n = (e as Error).name
      if (n === 'TimeoutError' || n === 'AbortError') { this.stats.timeouts++; throw new OllamaError('timeout', `Ollama did not answer within ${Math.round(timeoutMs / 1000)} s`) }
      throw new OllamaError('unavailable', `Ollama is not reachable: ${(e as Error).message.slice(0, 120)}`)
    }
  }

  /** GET /api/tags: reachability, and whether the CONFIGURED model is installed. A missing model is reported, never pulled. */
  async health(): Promise<{ reachable: boolean; model: ModelInfo; error?: string; models?: string[] }> {
    try {
      const r = await this.call('/api/tags', { method: 'GET' }, Math.min(this.cfg.timeoutMs, 8000))
      if (!r.ok) return { reachable: false, model: { present: false }, error: `Ollama answered HTTP ${r.status}` }
      const j: any = await r.json()
      const list: any[] = Array.isArray(j.models) ? j.models : []
      const m = list.find((x) => x.name === this.cfg.model || x.model === this.cfg.model || x.name === `${this.cfg.model}:latest`)
      return { reachable: true, models: list.map((x) => String(x.name)).slice(0, 20), model: m ? { present: true, digest: String(m.digest ?? '').slice(0, 64), size: Number(m.size) || undefined, modified: m.modified_at, parameter_size: m.details?.parameter_size, quantization: m.details?.quantization_level } : { present: false } }
    } catch (e) { return { reachable: false, model: { present: false }, error: (e as Error).message } }
  }

  /** One structured chat completion for an incident. Retries only transport-level failures, bounded by OLLAMA_MAX_RETRIES. The caller validates the content. */
  async chat(evidenceJson: string): Promise<ChatResult> { return this.complete(SYSTEM_PROMPT, userMessage(evidenceJson), JSON_SCHEMA) }

  /** The same guarded call for any trusted system prompt, untrusted user message and JSON schema (used by the CSIRT-Fin module). Same limits, breaker, size caps and retry rules. */
  async complete(system: string, user: string, format: object): Promise<ChatResult> {
    if (this.circuit === 'open') { this.stats.rejectedByBreaker++; throw new OllamaError('circuit_open', 'Ollama is temporarily skipped after repeated failures') }
    return this.slot(async () => {
      let last: OllamaError | null = null
      for (let attempt = 0; attempt <= this.cfg.maxRetries; attempt++) {
        if (this.circuit === 'open') break
        const t0 = Date.now(); this.stats.requests++
        try {
          const r = await this.call('/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
            model: this.cfg.model, stream: false, format, keep_alive: this.cfg.keepAlive,
            options: { temperature: 0, num_ctx: this.cfg.numCtx, num_predict: this.cfg.numPredict },
            messages: [{ role: 'system', content: system }, { role: 'user', content: user }] }) }, this.cfg.timeoutMs)
          if (r.status === 404) { const t = (await r.text().catch(() => '')).slice(0, 200); this.bad(); throw new OllamaError('model_missing', `Ollama does not have model "${this.cfg.model}" (${t.replace(/\s+/g, ' ')})`) }
          if (!r.ok) { this.bad(); throw new OllamaError('unavailable', `Ollama answered HTTP ${r.status}`) }
          const len = Number(r.headers.get('content-length') ?? 0)
          if (len > this.cfg.maxResponseChars * 8) throw new OllamaError('too_large', 'Ollama response is larger than the allowed size')
          const text = await r.text()
          if (text.length > this.cfg.maxResponseChars * 8) throw new OllamaError('too_large', 'Ollama response is larger than the allowed size')
          let j: any; try { j = JSON.parse(text) } catch { this.bad(); throw new OllamaError('bad_response', 'Ollama returned a body that is not JSON') }
          const content = j?.message?.content
          if (typeof content !== 'string') { this.bad(); throw new OllamaError('bad_response', 'Ollama response has no message content') }
          this.ok(); this.stats.ok++
          return { content, durationMs: Date.now() - t0, promptTokens: Number(j.prompt_eval_count) || undefined, outputTokens: Number(j.eval_count) || undefined, model: String(j.model ?? this.cfg.model) }
        } catch (e) {
          const err = e instanceof OllamaError ? e : new OllamaError('unavailable', (e as Error).message)
          if (err.kind === 'timeout' || err.kind === 'unavailable') this.bad()
          this.stats.failed++; last = err
          if (err.kind === 'model_missing' || err.kind === 'too_large' || err.kind === 'bad_response') break      // retrying will not help
        }
      }
      throw last ?? new OllamaError('unavailable', 'Ollama request failed')
    })
  }
}
