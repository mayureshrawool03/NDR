// AI reasoning layer configuration. Everything comes from the environment (ConfigMap / Secret); nothing is hardcoded and no model is assumed to exist.
// Ollama is an OPTIONAL advisory layer: when it is not configured or not reachable, detection, correlation and alerting are unaffected.
import net from 'node:net'
import { isPrivateAddress } from '../notify/channels.ts'

export interface AiConfig {
  enabled: boolean; reason: string
  baseUrl: string; model: string; timeoutMs: number; maxConcurrent: number; maxRetries: number
  maxQueue: number; minSeverity: string; reanalyzeSec: number; maxEvidenceChars: number; maxResponseChars: number; numCtx: number; numPredict: number
  breakerFails: number; breakerCooldownMs: number; followupNotify: boolean; keepAlive: string
}
const SEV = ['informational', 'low', 'medium', 'high', 'critical']
const num = (v: string | undefined, d: number, lo: number, hi: number, what: string) => {
  if (v == null || v === '') return d
  const n = Number(v)
  if (!Number.isFinite(n) || n < lo || n > hi) throw new Error(`${what} must be a number between ${lo} and ${hi}`)
  return n
}

export function loadAiConfig(env: Record<string, string | undefined> = process.env): AiConfig {
  const base: Omit<AiConfig, 'enabled' | 'reason' | 'baseUrl' | 'model'> = {
    timeoutMs: num(env.OLLAMA_TIMEOUT_SECONDS, 30, 3, 600, 'OLLAMA_TIMEOUT_SECONDS') * 1000,
    maxConcurrent: num(env.OLLAMA_MAX_CONCURRENT_REQUESTS, 2, 1, 16, 'OLLAMA_MAX_CONCURRENT_REQUESTS'),
    maxRetries: num(env.OLLAMA_MAX_RETRIES, 1, 0, 5, 'OLLAMA_MAX_RETRIES'),
    maxQueue: num(env.AI_MAX_QUEUE, 200, 1, 10_000, 'AI_MAX_QUEUE'),
    minSeverity: SEV.includes(env.AI_MIN_SEVERITY ?? '') ? env.AI_MIN_SEVERITY! : 'medium',
    reanalyzeSec: num(env.AI_REANALYZE_SEC, 6 * 3600, 60, 30 * 86400, 'AI_REANALYZE_SEC'),
    maxEvidenceChars: num(env.AI_MAX_EVIDENCE_CHARS, 8_000, 2_000, 60_000, 'AI_MAX_EVIDENCE_CHARS'),
    maxResponseChars: num(env.AI_MAX_RESPONSE_CHARS, 8_000, 1_000, 40_000, 'AI_MAX_RESPONSE_CHARS'),
    numCtx: num(env.AI_NUM_CTX, 6144, 2048, 131_072, 'AI_NUM_CTX'),
    numPredict: num(env.AI_NUM_PREDICT, 1400, 128, 8192, 'AI_NUM_PREDICT'),
    breakerFails: num(env.AI_BREAKER_FAILS, 5, 1, 100, 'AI_BREAKER_FAILS'),
    breakerCooldownMs: num(env.AI_BREAKER_COOLDOWN_SEC, 60, 5, 3600, 'AI_BREAKER_COOLDOWN_SEC') * 1000,
    followupNotify: env.AI_FOLLOWUP_NOTIFY !== '0',
    keepAlive: env.OLLAMA_KEEP_ALIVE ?? '10m',
  }
  const url = (env.OLLAMA_BASE_URL ?? '').trim().replace(/\/$/, ''), model = (env.OLLAMA_MODEL ?? '').trim()
  const off = (reason: string): AiConfig => ({ ...base, enabled: false, reason, baseUrl: url, model })
  if (!url || !model) return off('OLLAMA_BASE_URL and OLLAMA_MODEL are not set: the AI explanation layer is off. Detection and alerting are unaffected.')
  let u: URL
  try { u = new URL(url) } catch { return off('OLLAMA_BASE_URL is not a valid URL') }
  if (!['http:', 'https:'].includes(u.protocol)) return off('OLLAMA_BASE_URL must be http or https')
  if (u.username || u.password) return off('OLLAMA_BASE_URL must not embed credentials')
  // inference must stay private: a literal public address is refused unless explicitly allowed (a service DNS name is accepted: it resolves inside the cluster)
  if (net.isIP(u.hostname) && !isPrivateAddress(u.hostname) && env.AI_ALLOW_EXTERNAL !== '1') return off('OLLAMA_BASE_URL points at a public address; Ollama must stay private to the cluster (set AI_ALLOW_EXTERNAL=1 only if you are sure)')
  if (!/^[A-Za-z0-9._:/-]{1,100}$/.test(model)) return off('OLLAMA_MODEL contains unexpected characters')
  return { ...base, enabled: true, reason: 'configured', baseUrl: url, model }
}
export const SEVERITY_ORDER = SEV
export const sevAtLeast = (a: string, min: string) => SEV.indexOf(a) >= SEV.indexOf(min)
