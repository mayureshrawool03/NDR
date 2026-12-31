import { useState } from 'react'
import { Async, Kpi, Panel, Tag } from '@/ui'
import type { Assessment } from '@/lib/incident'
import { useApi } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { useMlPost } from '@/lib/ml'
import { fmtAge, fmtInt, fmtTime } from '@/lib/format'
import { useNowSec } from '@/lib/scope'

interface Brief { summary: string; assessment: string; facts: string[]; supporting: string[]; contradictory: string[]; hypotheses: string[]; benign: string[]; actions: string[]; missing: string[]; confidence: string; model: string; at: number; warnings: string[]; disagrees?: string; outcomeView?: string; confidenceReason?: string; conclusions?: { claim: string; basis: string[] }[] }
interface A {
  enabled: boolean; reason: string | null; status: 'pending' | 'running' | 'completed' | 'failed' | 'unavailable' | 'not_configured'; label: string
  analysis: { id: number; brief: Brief; assessment: any; validation: { warnings: string[] }; disagreement: { note: string } | null; model: string; model_digest: string | null; prompt_version: string; schema_version: string; created_at: number; finished_at: number; duration_ms: number; evidence: any; evidence_hash: string; sanitization: any; trigger: string } | null
  in_progress: { status: string; attempts: number; last_error: string | null } | null; last_failure: { error_kind: string; error: string; validation: any; at: number } | null; history: any[]
}
const STATUS: Record<string, [string, string]> = { completed: ['ok', 'Completed'], pending: ['warn', 'Pending'], running: ['warn', 'Running'], failed: ['bad', 'Failed'], unavailable: ['neutral', 'Unavailable'], not_configured: ['neutral', 'Not configured'] }
const ASSESS: Record<string, string> = { benign_likely: 'Likely benign', suspicious_activity: 'Suspicious activity', attempted_attack: 'Attempted attack', needs_investigation: 'Needs investigation', insufficient_evidence: 'Insufficient evidence' }
const OUTCOME_VIEW: Record<string, string> = { attempt_observed: 'Attempt observed', blocked_or_reset: 'Blocked or reset (firewall report)', possible_exploitation: 'Possible exploitation', inconclusive: 'Inconclusive' }
const WHY: Record<string, string> = { pending: 'Waiting in the analysis queue. The detection and alert above are already complete.', running: 'The local model is analysing the evidence now.', unavailable: 'The local model is not reachable (or the configured model is not installed). The analysis is retried automatically when it returns; detection and alerting are not affected.',
  not_configured: 'AI explanations are not configured (no Ollama endpoint or model). Detection, correlation and alerting work without them.', failed: 'The model did not produce a valid answer. The reason is below; the detection is unaffected.' }
const WARN_TEXT: Record<string, string> = { unsupported_claim: 'States an attack failed or succeeded without evidence', byte_count_inference: 'Reads byte counts as proof', reputation_claim: 'Relies on address reputation (none is available)', duration_mismatch: 'A duration does not match the incident', outcome_differs: 'Outcome view differs from the deterministic outcome', ungrounded_numbers: 'A number is not in the evidence', remediation_text: 'Contains a command', inconsistent: 'Internally inconsistent' }

function List({ title, items, tone }: { title: string; items: string[]; tone?: 'hyp' }) {
  if (!items?.length) return null
  return <div><div className="sec-label">{title}</div><ul style={{ margin: '2px 0 0', paddingLeft: 18, fontStyle: tone === 'hyp' ? 'italic' : undefined }}>{items.map((x, i) => <li key={i}>{x}</li>)}</ul></div>
}

/** The AI assessment of one incident, as a structured report. It is visibly separate from observed evidence (dashed frame, "AI-generated" tag), advisory only, and checked against the deterministic assessment. */
export function AiPanel({ incidentId, deterministic }: { incidentId: string; deterministic?: Assessment }) {
  const { can } = useAuth(); const [showEv, setShowEv] = useState(false); const [msg, setMsg] = useState<string | null>(null)
  const q = useApi<A>('/api/v4/ml/ai/analysis', { id: incidentId }, { refetchMs: 10_000, stale: 5_000 })
  const req = useMlPost('/api/v4/ml/ai/analyze')
  return (
    <Panel title="AI assessment" sub="Local model (Ollama): an advisory reading of the evidence. It is not a finding and cannot change severity, risk or notifications" q={q}
      actions={q.data && can('alert.acknowledge') && q.data.data.enabled ? <button className="btn sm" disabled={req.isPending || ['pending', 'running'].includes(q.data.data.status)} onClick={() => { setMsg(null); req.mutate({ id: incidentId }, { onSuccess: (r: any) => setMsg(r.data.note), onError: (e) => setMsg((e as Error).message) }) }}>{q.data.data.analysis ? 'Re-analyse' : 'Analyse now'}</button> : undefined}>
      <Async q={q} rows={4}>{(d) => {
        const [tone, label] = STATUS[d.status] ?? ['neutral', d.status], a = d.analysis, b = a?.brief
        const v2 = !!b?.conclusions, warns = a?.validation?.warnings ?? []
        return (
          <div className="stack" style={{ gap: 10 }}>
            <div className="row wrap" style={{ gap: 10 }}><span className={`badge ${tone}`}>{label}</span>{d.status !== 'completed' && <span className="dim">{WHY[d.status]}</span>}</div>
            {d.reason && d.status === 'not_configured' && <div className="dim" style={{ fontSize: 12 }}>{d.reason}</div>}
            {msg && <div className="note" role="status">{msg}</div>}
            {d.last_failure && d.status === 'failed' && <div className="note warn">{d.last_failure.error_kind}: {d.last_failure.error}</div>}
            {d.in_progress && d.in_progress.last_error && d.status !== 'completed' && <div className="dim" style={{ fontSize: 12 }}>Last attempt: {d.in_progress.last_error} (attempt {d.in_progress.attempts}). The analysis is retried automatically.</div>}
            {b && a && (
              <section className="ai-frame" aria-label="AI-generated assessment">
                <div className="ai-banner"><Tag kind="inferred">AI-generated</Tag><span>{d.label}</span></div>
                <div className="ai-body">
                  {a.disagreement && <div className="callout warn" role="alert"><span className="t">The model disagrees with the detection.</span>{a.disagreement.note}</div>}
                  {warns.length > 0 && <div className="callout warn" role="alert"><span className="t">Check this analysis.</span>{warns.map((w: string) => { const k = w.split(':')[0]; return <div key={w}><b>{WARN_TEXT[k] ?? k.replace(/_/g, ' ')}.</b> <span className="dim">{w.slice(k.length + 1).trim()}</span></div> })}</div>}
                  {!v2 && <div className="callout">This analysis was produced in an earlier format and has no structured conclusions. {can('alert.acknowledge') ? 'Use Re-analyse to produce the structured report.' : 'An analyst can re-run it.'}</div>}
                  <div><div className="sec-label">Executive summary</div><p style={{ margin: 0, fontSize: 14, lineHeight: 1.5 }}>{b.summary}</p></div>
                  <div className="row wrap" style={{ gap: 8 }}>
                    <span className="pill" title="The model's reading of the activity; it does not change the detection">model view: {ASSESS[b.assessment] ?? b.assessment}</span>
                    {b.outcomeView && <span className={`pill ${deterministic && b.outcomeView !== deterministic.outcome.state ? 'warn' : ''}`} title="The model's reading of the firewall outcome">outcome: {OUTCOME_VIEW[b.outcomeView] ?? b.outcomeView}{deterministic ? (b.outcomeView === deterministic.outcome.state ? ' (matches the deterministic outcome)' : ` (differs; deterministic: ${deterministic.outcome.label}, which stands)`) : ''}</span>}
                    <span className="pill" title="Not a probability">confidence: {b.confidence}</span><span className="pill" title="Advice only">suggested priority: {a.assessment.suggested_priority}</span>
                    {(a.assessment.possible_attack_categories ?? []).map((c: string) => <span key={c} className="tag">{c.replace(/_/g, ' ')}</span>)}
                  </div>
                  {b.confidenceReason && <div className="dim"><b>Why this confidence:</b> {b.confidenceReason}</div>}
                  {b.conclusions && b.conclusions.length > 0 && <div><div className="sec-label">Conclusions and the observations behind each</div>
                    <div className="stack" style={{ gap: 8 }}>{b.conclusions.map((c, k) => <div key={k}><div><b>{k + 1}.</b> {c.claim}</div><div className="dim" style={{ fontSize: 12, paddingLeft: 16 }}>Based on: {c.basis.join(' · ')}</div></div>)}</div></div>}
                  <List title="Facts the model cites (verify on the Evidence tab)" items={b.facts} />
                  <List title="Supporting evidence" items={b.supporting} />
                  <List title="Contradicting evidence" items={b.contradictory} />
                  <List title="Benign explanations to consider" items={b.benign} />
                  <List title="Hypotheses (possibilities, not established)" items={b.hypotheses} tone="hyp" />
                  <List title="Suspicious indicators" items={a.assessment.suspicious_indicators} />
                  <List title="Telemetry the model says is missing" items={b.missing} />
                  <List title="Suggested investigation steps (advisory)" items={b.actions} />
                  <div className="dim" style={{ fontSize: 11.5 }}>Model {a.model}{a.model_digest ? ` (${a.model_digest.slice(0, 19)})` : ''} · prompt {a.prompt_version} · schema {a.schema_version} · {fmtInt(a.duration_ms)} ms · analysed {fmtTime(a.finished_at)} · evidence {a.evidence_hash.slice(0, 10)}{a.sanitization?.flagged ? ` · ${a.sanitization.flagged} instruction-like string(s) removed from the evidence` : ''}</div>
                  <div><button className="btn sm ghost" onClick={() => setShowEv((x) => !x)}>{showEv ? 'Hide' : 'Show'} the evidence sent to the model</button>{showEv && <pre className="mono" style={{ maxHeight: 280, overflow: 'auto', fontSize: 11, background: 'var(--s2)', padding: 8, borderRadius: 4 }}>{JSON.stringify(a.evidence, null, 1)}</pre>}</div>
                </div>
              </section>
            )}
            {d.history.length > 1 && <div className="dim" style={{ fontSize: 11.5 }}>History: {d.history.map((h: any) => `#${h.id} ${h.status}${h.error_kind ? ` (${h.error_kind})` : ''} ${fmtTime(h.created_at)}`).join(' · ')}</div>}
          </div>)
      }}</Async>
    </Panel>
  )
}

interface S { enabled: boolean; reason: string | null; configured_model: string | null; worker_seen: boolean; last_health_check_age_sec: number | null; ollama: { reachable: boolean; model: { present: boolean; digest?: string; parameter_size?: string; quantization?: string }; models_available: string[]; error: string | null; circuit: string; in_flight: number; endpoint_host: string | null; limits: any; request_stats: any } | null; runtime: { last_success: number; p50_ms: number | null; p95_ms: number | null; jobs_ok: number; jobs_failed: number; validation_failures: number; injection_flagged: number } | null; queue: { pending: number; running: number; completed_24h: number; failed_24h: number; oldest_pending_age_sec: number }; versions: { prompt: string; schema: string }; note: string }

/** Model Health: the AI analysis worker and its model. */
export function AiHealth() {
  const now = useNowSec()
  const q = useApi<S>('/api/v4/ml/ai/status', {}, { refetchMs: 15_000 })
  return (
    <Panel title="AI analysis (Ollama)" sub="Optional. Detection and alerting never depend on it" q={q}>
      <Async q={q} rows={3}>{(d) => (
        <div className="stack">
          {!d.enabled && <div className="note">{d.reason}</div>}
          {d.enabled && !d.worker_seen && <div className="note warn">The AI worker has not reported recently. Incidents are analysed when it runs; nothing else is affected.</div>}
          {d.enabled && d.ollama && !d.ollama.reachable && <div className="note warn">Ollama is not reachable{d.ollama.error ? `: ${d.ollama.error}` : ''}. Analyses wait and are retried automatically.</div>}
          {d.enabled && d.ollama?.reachable && !d.ollama.model.present && <div className="note warn">Ollama is reachable but model "{d.configured_model}" is not installed. Nothing is pulled automatically. Installed: {d.ollama.models_available.join(', ') || 'none'}.</div>}
          <div className="grid g-kpi">
            <Kpi label="Active model" value={d.configured_model ?? '—'} sub={<span>{d.ollama?.model.present ? `${d.ollama.model.parameter_size ?? ''} ${d.ollama.model.quantization ?? ''} ${d.ollama.model.digest ? d.ollama.model.digest.slice(0, 14) : ''}` : 'not installed / unknown'}</span>} />
            <Kpi label="Ollama" value={d.ollama ? (d.ollama.reachable ? 'Reachable' : 'Unreachable') : '—'} tone={d.ollama && !d.ollama.reachable ? 'warn' : undefined} sub={<span>circuit {d.ollama?.circuit ?? '—'} · host {d.ollama?.endpoint_host ?? '—'}</span>} />
            <Kpi label="Queue depth" value={fmtInt(d.queue.pending + d.queue.running)} sub={<span>{d.queue.running} running · oldest {d.queue.oldest_pending_age_sec ? `${Math.round(d.queue.oldest_pending_age_sec / 60)} min` : '—'}</span>} />
            <Kpi label="Last successful analysis" value={d.runtime?.last_success ? fmtAge(now - d.runtime.last_success) : 'Never'} sub={<span>{d.runtime?.last_success ? fmtTime(d.runtime.last_success) : 'none yet'}</span>} />
            <Kpi label="Inference latency" value={d.runtime?.p50_ms != null ? `${(d.runtime.p50_ms / 1000).toFixed(1)} s` : '—'} sub={<span>median · p95 {d.runtime?.p95_ms != null ? `${(d.runtime.p95_ms / 1000).toFixed(1)} s` : '—'}</span>} />
            <Kpi label="Errors" value={fmtInt(d.queue.failed_24h)} tone={d.queue.failed_24h ? 'warn' : undefined} sub={<span>24 h · {d.runtime?.validation_failures ?? 0} invalid replies · {d.runtime?.injection_flagged ?? 0} injection strings removed</span>} />
          </div>
          <div className="dim" style={{ fontSize: 11.5 }}>Prompt {d.versions.prompt} · schema {d.versions.schema}{d.ollama?.limits ? ` · timeout ${d.ollama.limits.timeout_s} s · concurrency ${d.ollama.limits.max_concurrent} · queue limit ${d.ollama.limits.max_queue} · analyses incidents at ${d.ollama.limits.min_severity} and above` : ''}. {d.note}</div>
        </div>)}</Async>
    </Panel>
  )
}
