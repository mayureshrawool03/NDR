// SYNTHETIC test fixtures only: a canned ClickHouse and a mock Ollama. Nothing here is read from or written to a real ClickHouse, PostgreSQL or Ollama.
import http from 'node:http'
import type { Q } from './evidence.ts'

export const GOOD = {
  incident_summary: 'Repeated high-severity exploit signatures from one source against several internal destinations, mostly reset by the firewall.', assessment: 'attempted_attack',
  observed_facts: ['28 firewall threat events were recorded', '16 of them were critical severity'], suspicious_indicators: ['Several signatures across 3 attack families from one source'], benign_explanations: ['A vulnerability scanner or research crawler can trip many signatures'],
  supporting_evidence: ['Repeated critical signatures within one hour'], contradictory_evidence: ['Most sessions were reset by the firewall'], hypotheses: ['The source may be probing for exposed routers'], possible_attack_categories: ['exploit_attempt', 'reconnaissance'],
  recommended_actions: ['Check whether the targeted hosts run the affected product and are patched'], missing_telemetry: ['Host telemetry showing whether any exploit executed'], analysis_confidence: 'medium', suggested_priority: 'high',
  outcome_view: 'attempt_observed', confidence_reason: 'Two independent signals support the activity, but no host or application telemetry shows the outcome.',
  conclusions: [{ claim: 'The activity is a repeated exploitation attempt against internal web services.', basis: ['firewall_threat_events.total: 28', 'firewall_threat_events.by_severity.critical: 16'] }, { claim: 'The outcome of the attempts is not established.', basis: ['deterministic_assessment.outcome_state: attempt_observed', 'telemetry_not_available lists host and HTTP evidence'] }],
}

export function fakeQ(over: { threatName?: string; incident?: any; noThreatTable?: boolean; many?: number; badIp?: boolean } = {}): Q {
  const name = over.threatName ?? 'TOTOLINK Command Injection Vulnerability(95097)'
  const inc = { id: 'inc123inc123', key_type: 'src', key_value: over.badIp ? 'x; DROP TABLE' : '45.153.34.18', severity: 'high', original_severity: 'critical', risk_score: 88.5, first_seen: 1_791_000_000, last_seen: 1_791_004_000, detection_ids: ['a', 'b', 'c'], categories: ['critical_exploit_attempt', 'repeated_exploitation'],
    details: JSON.stringify({ stages: [{ stage: 'reconnaissance', start: 1_790_990_000, end: 1_791_000_000, basis: '12 distinct internal targets contacted' }, { stage: 'exploit_signatures', start: 1_791_000_000, end: 1_791_004_000, basis: '28 firewall threat events' }], missing_evidence: ['Whether any exploit succeeded'] }), ...over.incident }
  const many = over.many ?? 0
  const rows: Record<string, any[]> = {
    incident: [inc],
    detections: [{ category: 'critical_exploit_attempt', severity: 'high', original_severity: 'critical', risk_score: 84.5, algorithm: 'rule', rule_id: 'critical_signature', observations: 16, first_seen: 1_791_000_000, last_seen: 1_791_004_000,
      evidence: JSON.stringify(['16 CRITICAL firewall signature match(es) from this source; the firewall reset the connection.']), baseline: JSON.stringify({ out_up: { median: 1000, p95: 2000, n: 40, level: 'entity_hour' } }), observed: JSON.stringify({ peak: { events: 28, signatures: 7 } }),
      score_components: JSON.stringify({ components: { rule: { present: true }, firewall: { present: true }, ml: { present: false } }, severity_reason: 'capped at high' }) },
      ...Array.from({ length: many }, (_, i) => ({ category: `extra_category_${i}`, severity: 'medium', original_severity: '', risk_score: 40, algorithm: 'rule', rule_id: 'r', observations: 1, first_seen: 1_791_000_000, last_seen: 1_791_000_100, evidence: JSON.stringify(['x'.repeat(280)]), baseline: '{}', observed: '{}', score_components: '{}' }))],
    'has threat table': [{ n: over.noThreatTable ? 0 : 1 }],
    'threat totals': [{ severity: 'critical', action: 'reset-server', interpretation: 'connection_reset', n: 16, matched: 16, sessions: 16, first_ts: 1_791_000_000, last_ts: 1_791_004_000 }, { severity: 'high', action: 'alert', interpretation: 'detected_not_blocked', n: 12, matched: 12, sessions: 12, first_ts: 1_791_000_100, last_ts: 1_791_003_000 }],
    'threat signatures': [{ name, family: 'command_injection', severity: 'critical', n: 8, actions: ['reset-server'] }, ...Array.from({ length: many }, (_, i) => ({ name: `Signature number ${i} ${'x'.repeat(90)}`, family: 'rce', severity: 'high', n: 1, actions: ['alert'] }))],
    'threat targets': [{ asset: '10.40.102.104', published_ip: '202.87.45.33', n: 20, ports: [80], apps: ['web-browsing'] }],
    'threat sessions': [{ t: 1_791_000_010, serial_number: 'SN1', session_id: 7, severity: 'critical', action: 'reset-server', traffic_action: 'allow', traffic_bytes_received: 300 }],
    'threat event ids': [{ event_id: 'e1' }, { event_id: 'e2' }],
    'traffic summary': [{ allowed: 60, denied: 10, targets: 12, ports: 3, bytes_up: 10_000, bytes_down: 100_000, first_ts: 1_790_980_000, last_ts: 1_791_020_000, deny_rule: 'Block-Source-to-Example-Permenant-Blocklist-1' }],
    'source history': [{ first_ts: 1_790_980_000, events: 70 }],
    'related incidents': [],
  }
  return async (label) => rows[label] ?? []
}

export interface MockOpts { delayMs?: number; status?: number; body?: unknown; raw?: string; tags?: any[]; chatStatus?: Record<number, number> }
/** A mock Ollama. Records every request so tests can assert exactly what was (and was not) called. */
export async function mockOllama(o: MockOpts = {}) {
  const seen: Array<{ path: string; body: any }> = []
  let active = 0, maxActive = 0, chatCalls = 0
  const state = { ...o }
  const srv = http.createServer((req, res) => {
    let b = ''; req.on('data', (c) => (b += c)); req.on('end', async () => {
      let body: any = null; try { body = b ? JSON.parse(b) : null } catch { /* ignore */ }
      seen.push({ path: req.url ?? '', body })
      if (req.url === '/api/tags') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ models: state.tags ?? [{ name: 'test-model:latest', model: 'test-model:latest', digest: 'sha256:abc123', size: 1_900_000_000, modified_at: '2026-10-01T00:00:00Z', details: { parameter_size: '3B', quantization_level: 'Q4_K_M' } }] })) }
      if (req.url === '/api/chat') {
        chatCalls++; active++; maxActive = Math.max(maxActive, active)
        if (state.delayMs) await new Promise((r) => setTimeout(r, state.delayMs))
        active--
        const code = state.chatStatus?.[chatCalls] ?? state.status ?? 200
        res.writeHead(code, { 'Content-Type': 'application/json' })
        if (code !== 200) return res.end(code === 404 ? '{"error":"model not found"}' : '{"error":"boom"}')
        if (state.raw !== undefined) return res.end(state.raw)
        return res.end(JSON.stringify({ model: 'test-model:latest', message: { role: 'assistant', content: typeof state.body === 'string' ? state.body : JSON.stringify(state.body ?? GOOD) }, prompt_eval_count: 900, eval_count: 300 }))
      }
      res.writeHead(404); res.end('{}')
    })
  })
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r))
  const port = (srv.address() as any).port
  return { url: `http://127.0.0.1:${port}`, seen, state, get maxActive() { return maxActive }, get chatCalls() { return chatCalls }, close: () => { srv.closeAllConnections(); srv.close() } }
}
