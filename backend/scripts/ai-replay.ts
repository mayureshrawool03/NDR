// Historical replay for the AI layer: take real stored incidents, build their evidence packages, and (if Ollama is configured) ask the model, WITHOUT writing anything.
// It reports evidence size, sanitisation, validation outcome, warnings, disagreements with the deterministic severity, and latency, so a model and prompt can be judged on real
// incidents before they are switched on. Read-only.   node scripts/ai-replay.ts [--days 7] [--limit 20] [--no-model]
import { query } from '../server/ch.ts'
import { config } from '../server/config.ts'
import { loadAiConfig } from '../server/ai/config.ts'
import { buildEvidence } from '../server/ai/evidence.ts'
import { OllamaClient } from '../server/ai/ollama.ts'
import { checkClaims, disagreement, validateAssessment } from '../server/ai/schema.ts'

const arg = (n: string, d: string) => { const i = process.argv.indexOf(`--${n}`); return i > 0 ? process.argv[i + 1] : d }
const days = Number(arg('days', '7')), limit = Number(arg('limit', '20')), useModel = !process.argv.includes('--no-model')
const cfg = loadAiConfig(); const client = new OllamaClient(cfg)
const q = async (_l: string, sql: string, params: Record<string, string | number> = {}) => (await query(sql, params)).rows as any[]
const ids = await q('ids', `SELECT investigation_id AS id, severity, key_value FROM \`${config.database}\`.ndr_ml_investigations FINAL WHERE day >= today() - ${Math.floor(days)} ORDER BY multiIf(severity='critical',4,severity='high',3,severity='medium',2,1) DESC, risk_score DESC LIMIT ${Math.floor(limit)}`)
if (useModel && !cfg.enabled) console.log(`model not used: ${cfg.reason}`)
if (useModel && cfg.enabled) { const h = await client.health(); console.log(`ollama reachable=${h.reachable} model "${cfg.model}" present=${h.model.present}`); if (!h.reachable || !h.model.present) process.exit(2) }
const out = { incidents: 0, evidence_ok: 0, evidence_chars: [] as number[], injection_flagged: 0, analysed: 0, valid: 0, invalid: 0, warnings: 0, disagreements: 0, latency_ms: [] as number[] }
for (const r of ids) {
  out.incidents++
  const e = await buildEvidence(r.id, q, { db: config.database, trafficTable: config.table, maxChars: cfg.maxEvidenceChars })
  if (!e) { console.log(`${r.id.slice(0, 8)} ${r.key_value}: no usable evidence`); continue }
  out.evidence_ok++; out.evidence_chars.push(e.json.length); out.injection_flagged += e.sanitization.flagged
  if (!useModel || !cfg.enabled) continue
  try {
    const c = await client.chat(e.json); out.analysed++; out.latency_ms.push(c.durationMs)
    const v = validateAssessment(c.content, cfg.maxResponseChars)
    if (!v.ok || !v.value) { out.invalid++; console.log(`${r.id.slice(0, 8)} ${r.key_value}: INVALID ${v.errors.join('; ')}`); continue }
    out.valid++
    const w = checkClaims(v.value, e.json); if (w.length) out.warnings++
    const d = disagreement(v.value, e.evidence.incident.computed_severity, e.evidence.incident.original_firewall_severity ?? ''); if (d) out.disagreements++
    console.log(`${r.id.slice(0, 8)} ${r.key_value} [${r.severity}] -> ${v.value.assessment} (${v.value.analysis_confidence}) ${c.durationMs} ms${w.length ? ` WARN ${w.map((x) => x.split(':')[0]).join(',')}` : ''}${d ? ' DISAGREES' : ''}`)
  } catch (err) { console.log(`${r.id.slice(0, 8)} ${r.key_value}: ${(err as Error).message}`) }
}
const p = (xs: number[], f: number) => (xs.length ? [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(f * xs.length))] : null)
console.log(JSON.stringify({ ...out, evidence_chars: { p50: p(out.evidence_chars, 0.5), max: Math.max(0, ...out.evidence_chars) }, latency_ms: { p50: p(out.latency_ms, 0.5), p95: p(out.latency_ms, 0.95) } }, null, 1))
process.exit(0)
