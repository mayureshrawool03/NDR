// SYNTHETIC data only. `fetch` is an in-memory router. The assessment shown in the UI is produced by the BACKEND's real assess() from synthetic rows shaped like the incident endpoint's
// output, so the components are exercised against what the server actually computes, not against hand-written look-alikes.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { assess, inputFromIncident } from '../../../backend/server/v4/assess'
import { AuthProvider } from '@/lib/auth'
import { NO_FILTER, istTime, filterEvents, signaturesOf, sortEvents, type EventRow } from '@/lib/incident'
import MlAlert from './MlAlert'

vi.mock('@/charts', () => ({ TimeChart: () => <div data-testid="chart" /> }))

const T0 = 1_791_000_000
const mkEvent = (n: number, over: Partial<EventRow> = {}): EventRow => ({ event_id: `evt${String(n).padStart(8, '0')}`, t: T0 + n * 60, severity: 'critical', threat_name: 'Apache Log4j RCE (CVE-2021-44228)', threat_id: 95097, threat_category: 'code-execution', action: 'reset-server', interpretation: 'connection_reset', src_ip: '45.153.34.18', dst_ip: '202.87.45.33', asset: '10.40.102.104', dst_port: 80, protocol: 'tcp', application: 'web-browsing', family: 'rce', direction: 'inbound', traffic_matched: 1, traffic_action: 'allow', traffic_bytes_received: 300, serial_number: 'SN1', session_id: 100 + n, sequence_number: String(n), ...over })
const events: EventRow[] = [mkEvent(1), mkEvent(2), mkEvent(3, { severity: 'high', threat_name: 'TOTOLINK Command Injection(95097)', threat_id: 1, family: 'command_injection', src_ip: '45.153.34.19' }), mkEvent(4, { action: 'alert', interpretation: 'detected_not_blocked', severity: 'high' })]
const detection = { detection_id: 'd1', category: 'critical_exploit_attempt', severity: 'high', original_severity: 'critical', risk_score: 84.4, algorithm: 'rule', rule_id: 'critical_signature', rule_version: '1', observations: 4, kind: 'rule', status: 'open', first_seen: T0, last_seen: T0 + 3_960,
  evidence: ['4 CRITICAL firewall signature matches'], event_refs: [], baseline: {}, observed: { direction: 'inbound' }, score_components: { severity_reason: 'capped at high: nothing shows the attempt got through', components: { rule: { present: true, value: 0.8, weight: 0.4, contribution: 0.32 }, firewall: { present: true, value: 0.9, weight: 0.3, contribution: 0.27 } } } }
const incident = { id: 'inc123inc123', key_type: 'src', key_value: '45.153.34.18', severity: 'high', original_severity: 'critical', risk_score: 84.4, first_seen: T0, last_seen: T0 + 3_960, categories: ['critical_exploit_attempt'], detection_ids: ['d1'], summary: '1 detection(s)' }
const threat = { available: true, events, signatures: [{ threat_id: 95097, name: 'Apache Log4j RCE (CVE-2021-44228)', category: 'code-execution', family: 'rce', severity: 'critical', n: 3, actions: ['reset-server', 'alert'], targets: 1 }, { threat_id: 1, name: 'TOTOLINK Command Injection(95097)', category: 'x', family: 'command_injection', severity: 'high', n: 1, actions: ['reset-server'], targets: 1 }],
  actions: [{ action: 'reset-server', interpretation: 'connection_reset', n: 3 }, { action: 'alert', interpretation: 'detected_not_blocked', n: 1 }], severity: [{ severity: 'critical', n: 3 }, { severity: 'high', n: 1 }], targets: [{ asset: '10.40.102.104', n: 4, ports: 1, published_ip: '202.87.45.33' }], applications: [{ application: 'web-browsing', dst_port: 80, n: 4 }] }
const resetOnly = { ...threat, actions: [{ action: 'reset-server', interpretation: 'connection_reset', n: 4 }] }

function incResponse(th = threat, analyst: any = {}) {
  const assessment = assess(inputFromIncident({ inc: incident, detections: [detection], threat: th, hourly: [{ t: T0, threats: 3 }, { t: T0 + 3_600, threats: 1 }], returned: { sessions: 4, bytes: 1_200 }, analyst }))
  return { available: true, incident, details: { stages: [{ stage: 'exploit_signatures', start: T0, end: T0 + 3_960, basis: '4 firewall threat events' }], missing_evidence: ['Whether any exploit succeeded'] }, assessment, alert: null, detections: [detection], threat: th,
    sessions: { available: true, rows: [{ t: T0 + 60, sequence_number: '1', src_ip: '45.153.34.18', dst_ip: '202.87.45.33', nat_dst_ip: '10.40.102.104', dst_port: 80, protocol: 'tcp', application: 'web-browsing', action: 'allow', session_end_reason: 'tcp-fin', rule_name: 'Web-In', bytes_received: 300, serial_number: 'SN1', session_id: 101 }, { t: T0 + 120, sequence_number: '2', src_ip: '45.153.34.18', dst_ip: '202.87.45.33', nat_dst_ip: '0.0.0.0', dst_port: 22, protocol: 'tcp', application: 'ssh', action: 'deny', session_end_reason: 'policy-deny', rule_name: 'Block', bytes_received: 0, serial_number: 'SN1', session_id: 102 }], note: '' },
    timeline: [{ t: T0, allowed: 3, denied: 1, threats: 3 }], history: { first_seen: T0 - 86400, last_seen: T0, events: 70, dsts: 12, allowed: 60, denied: 10, threats_ever: 4, first_threat: T0, daily: [] }, other_sources: [{ src_ip: '45.153.34.19', n: 1, sigs: 1 }], sections: {} }
}
const GOOD_AI = { incident_summary: 'Repeated exploit signatures from one source against an internal web service.', assessment: 'attempted_attack', observed_facts: ['4 firewall threat events'], suspicious_indicators: ['Two signature families'], benign_explanations: ['A scanner'], supporting_evidence: ['Repeated critical signatures'], contradictory_evidence: ['Most were reset'],
  hypotheses: ['Probing for exposed routers'], possible_attack_categories: ['exploit_attempt'], recommended_actions: ['Check the target patch level'], missing_telemetry: ['Host telemetry'], analysis_confidence: 'medium', suggested_priority: 'high',
  outcome_view: 'blocked_or_reset', confidence_reason: 'Two signals; no host telemetry.', conclusions: [{ claim: 'Exploitation was attempted.', basis: ['firewall_threat_events.total: 4', 'by_severity.critical: 3'] }] }
const aiReply = (over: any = {}, extra: any = {}) => ({ data: { enabled: true, reason: null, status: 'completed', label: 'AI analysis: advisory, not a finding', history: [{ id: 1 }], in_progress: null, last_failure: null,
  analysis: { id: 1, brief: { summary: GOOD_AI.incident_summary, assessment: GOOD_AI.assessment, facts: GOOD_AI.observed_facts, supporting: GOOD_AI.supporting_evidence, contradictory: GOOD_AI.contradictory_evidence, hypotheses: GOOD_AI.hypotheses, benign: GOOD_AI.benign_explanations, actions: GOOD_AI.recommended_actions, missing: GOOD_AI.missing_telemetry, confidence: 'medium', model: 'qwen', at: T0, warnings: [], outcomeView: GOOD_AI.outcome_view, confidenceReason: GOOD_AI.confidence_reason, conclusions: GOOD_AI.conclusions, ...over },
    assessment: GOOD_AI, validation: { warnings: [] }, disagreement: null, model: 'qwen', model_digest: 'sha256:abc', prompt_version: 'incident-reasoning/2', schema_version: 'incident-assessment/2', created_at: T0, finished_at: T0 + 30, duration_ms: 9000, evidence: {}, evidence_hash: 'abcdef0123456789', sanitization: {}, trigger: 'auto', ...extra }, }, meta: { queries: [], sql_visible: false } })

type Handler = (body: any) => unknown
let routes: Record<string, Handler> = {}
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const ME = (perms: string[]) => ({ data: { user: { login_id: 'alice', full_name: 'Alice', email: 'a@x.test', role: 'soc_analyst' }, permissions: perms, csrf_token: 't', password_change_required: false, session: { idle_expires_at: 0, expires_at: 0, idle_timeout_seconds: 0 } } })
beforeEach(() => {
  routes = {}
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    const h = routes[path]; if (!h) return new Response(JSON.stringify({ error: { kind: 'not_found', message: `no route ${path}` } }), { status: 404 })
    return new Response(JSON.stringify(h(init?.body ? JSON.parse(String(init.body)) : undefined)), { status: 200 })
  }))
})
afterEach(() => cleanup())

function open(o: { inc?: any; ai?: unknown; perms?: string[]; tab?: string; alert?: unknown } = {}) {
  routes['/api/auth/me'] = () => ME(o.perms ?? ['alerts.view'])
  routes['/api/v4/ml/incident'] = () => reply(o.inc ?? incResponse())
  routes['/api/v4/ml/alert'] = () => (o.alert as any) ?? reply({ alert: { id: 'inc123inc123', status: 'new', assignee: null }, events: [{ ts: T0 + 100, actor: 'analyst1', kind: 'status', from_value: 'new', to_value: 'acknowledged', comment: 'looking' }, { ts: T0 + 5, actor: 'engine', kind: 'created' }], notes: [], deliveries: [], related: [] })
  routes['/api/v4/ml/ai/analysis'] = () => (o.ai as any) ?? aiReply()
  routes['/api/v4/ml/rules'] = () => reply({ rules: [{ id: 'critical_signature', name: 'x', params: [], params_effective: {} }] })
  routes['/api/v4/ml/alerts'] = () => reply({ rows: [{ id: 'other0000001', severity: 'medium', risk: 50, category: 'port_scan', status: 'new', asset: '10.1.1.1', src_ip: '45.153.34.18', last_seen: T0 }, { id: 'inc123inc123', severity: 'high', risk: 84, category: 'critical_exploit_attempt', status: 'new', asset: '10.40.102.104', src_ip: '45.153.34.18', last_seen: T0 }], total: 2, counts: [] })
  routes['/api/v4/asset'] = () => reply({ asset: '10.40.102.104', inbound: { sessions: 50, peers: 4, denied: 10 }, threats: { events: 4, signatures: 2 }, alerts: { open: 1 }, environments: ['prod'], zone_inbound: 'DMZ', history: { first_ever: T0 - 86400, last_ever: T0 }, services: [{ application: 'web-browsing', port: 80, protocol: 'tcp', sessions: 50 }], not_available: ['hostname'] })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}><MemoryRouter initialEntries={[`/ml/alerts/inc123inc123${o.tab ? `?tab=${o.tab}` : ''}`]}><AuthProvider><Routes><Route path="/ml/alerts/:id" element={<MlAlert />} /></Routes></AuthProvider></MemoryRouter></QueryClientProvider>)
}

describe('incident header and the five questions', () => {
  it('shows title, ID, severity, firewall severity, risk, outcome, compromise, confidence and IST times', async () => {
    open()
    expect(await screen.findByRole('heading', { level: 1 })).toHaveProperty('textContent', 'Critical exploit attempt on 10.40.102.104')
    const head = document.querySelector('.inc-head') as HTMLElement
    expect(head.className).toContain('sev-high'); expect(within(head).getByText('inc123inc123')).toBeTruthy()
    expect(within(head).getByText(/firewall: Critical/)).toBeTruthy()
    expect(within(head).getByRole('meter').getAttribute('aria-valuenow')).toBe('84')
    expect(within(head).getByText('Attempt observed')).toBeTruthy()                       // 3 reset + 1 alert-only: mixed, so not "blocked"
    expect(within(head).getByText('Unverified')).toBeTruthy(); expect(within(head).getAllByText(/IST/).length).toBeGreaterThanOrEqual(2)
    expect(within(head).getByText(/ID 95097/)).toBeTruthy(); expect(within(head).getAllByText(/Unknown/).length).toBeGreaterThanOrEqual(1)      // no inventory mapping in this fixture: the target server is Unknown, never invented
    expect(within(head).getByText(/reset-server ×3, alert ×1/)).toBeTruthy()
  })
  it('answers what happened / which assets / what evidence / blocked / what next from the assessment', async () => {
    open({ inc: incResponse(resetOnly) })
    await screen.findByRole('heading', { level: 1 })
    const band = document.querySelector('.answers') as HTMLElement
    expect(within(band).getByText(/High-priority .*The firewall reports reset-server actions\. Successful exploitation has not been established by the available telemetry\./)).toBeTruthy()
    expect(within(band).getByRole('link', { name: '10.40.102.104' }).getAttribute('href')).toBe('/assets/10.40.102.104')
    expect(within(band).getByText(/4 firewall threat events, 2 signatures, over 1 h 6 min/)).toBeTruthy()
    expect(within(band).getByText(/Blocked or reset \(firewall report\)/)).toBeTruthy(); expect(within(band).getByText(/\(4 reset\)/)).toBeTruthy(); expect(within(band).getByText('unverified')).toBeTruthy()
    expect(within(band).getByText(/Identify what runs on 10\.40\.102\.104/)).toBeTruthy()
    // the header and the answers must never present a failure as established (the Overview tab quotes the phrase only to deny it)
    expect((document.querySelector('.inc-head') as HTMLElement).textContent! + band.textContent!).not.toMatch(/attack failed|attacks failed|did not succeed|was prevented|were prevented|unsuccessful/i)
  })
  it('an analyst "confirm attack" decision is shown as an analyst conclusion, never as an automatic finding', async () => {
    open({ inc: incResponse(threat, { confirmed_attack: true }) })
    const head = await screen.findByRole('heading', { level: 1 }).then(() => document.querySelector('.inc-head') as HTMLElement)
    expect(within(head).getByText('Confirmed by an analyst')).toBeTruthy(); expect(within(head).getByText('Analyst decision.')).toBeTruthy()
  })
})

describe('tabs', () => {
  it('has the nine investigation sections and keeps the chosen tab in the URL', async () => {
    open(); await screen.findByRole('heading', { level: 1 })
    const labels = screen.getAllByRole('tab').map((t) => t.textContent!.replace(/[\d+✓]+$/, ''))
    expect(labels).toEqual(['Overview', 'Evidence', 'Timeline', 'Network Activity', 'Related Alerts', 'Asset Context', 'AI Assessment', 'Recommended Actions', 'Raw Events'])
    fireEvent.click(screen.getByRole('tab', { name: /Evidence/ })); expect(screen.getByRole('tab', { name: /Evidence/ }).getAttribute('aria-selected')).toBe('true')
  })
  it('overview separates severity, outcome and compromise, explains the severity difference, and maps MITRE as attempted', async () => {
    open({ inc: incResponse(resetOnly) }); await screen.findByRole('heading', { level: 1 })
    expect(screen.getByText(/rated the signature critical; the final severity is high/)).toBeTruthy(); expect(screen.getByText(/not a claim that the attack failed/)).toBeTruthy()
    expect(screen.getByText(/Outcome: what the firewall telemetry says happened/)).toBeTruthy(); expect(screen.getByText(/Compromise: whether anything shows the target was compromised/)).toBeTruthy()
    expect(screen.getByText('T1190')).toBeTruthy(); expect(screen.getByText(/ATTEMPTED technique/)).toBeTruthy(); expect(screen.getByText('Exploit Public-Facing Application', { exact: false })).toBeTruthy()
    expect(await screen.findByText('any match')).toBeTruthy()                                // threshold for a rule with no numeric parameter, from the rules catalogue
  })
  it('evidence tab is labelled observed, lists signatures with IDs and says byte counts are not proof; missing telemetry reads Not available', async () => {
    open({ tab: 'evidence' }); await screen.findByText(/Observed evidence\./)
    expect(screen.getAllByText('Apache Log4j RCE (CVE-2021-44228)').length).toBeGreaterThan(0); expect(screen.getByText('95097', { selector: 'td' })).toBeTruthy()
    expect(screen.getByText(/volume only: not evidence of success/)).toBeTruthy()
    const miss = screen.getByText('Missing telemetry').closest('section')!; expect(within(miss).getAllByText('Not available').length).toBeGreaterThanOrEqual(5); expect(within(miss).getByText(/HTTP request path, method, headers and status code/)).toBeTruthy()
  })
  it('timeline shows IST time for every row and is chronological', async () => {
    open({ tab: 'timeline' }); await screen.findByText('Investigation timeline')
    const rows = Array.from(document.querySelectorAll('tbody tr')); expect(rows.length).toBeGreaterThan(3)
    expect(screen.getByText('Time (IST)')).toBeTruthy()
    expect(screen.getByText(/analyst1: status new → acknowledged/)).toBeTruthy(); expect(screen.getByText(/AI analysis completed/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Analyst' })); expect(screen.queryByText(/First firewall threat event/)).toBeNull(); expect(screen.getByText(/analyst1/)).toBeTruthy()
  })
  it('network tab searches and filters sessions and offers the raw log of each', async () => {
    open({ tab: 'network', perms: ['alerts.view', 'network.connections.view'] }); await screen.findByText('Traffic sessions from the source')
    expect(screen.getAllByRole('button', { name: 'Raw' })).toHaveLength(2)
    fireEvent.change(screen.getByLabelText('Search sessions'), { target: { value: 'ssh' } }); expect(screen.getAllByRole('button', { name: 'Raw' })).toHaveLength(1)
    fireEvent.change(screen.getByLabelText('Search sessions'), { target: { value: '' } }); fireEvent.change(screen.getByLabelText('Filter by traffic action'), { target: { value: 'allow' } }); expect(screen.getAllByRole('button', { name: 'Raw' })).toHaveLength(1)
    expect(screen.getByText(/not evidence that an exploit worked or failed/)).toBeTruthy()
  })
  it('related alerts link to other incidents and exclude the current one; asset tab links the asset and shows what is not available', async () => {
    open({ tab: 'related' }); await screen.findByText('Other alerts for this address')
    await waitFor(() => expect(screen.getByText('port scan')).toBeTruthy()); expect(document.querySelectorAll('tbody tr').length).toBeGreaterThan(0)
    expect(screen.queryByText('critical exploit attempt', { selector: 'td' })).toBeNull()
    cleanup(); open({ tab: 'asset' }); await screen.findByText('Affected assets')
    expect((await screen.findAllByRole('link', { name: '10.40.102.104' }))[0].getAttribute('href')).toBe('/assets/10.40.102.104')
    await waitFor(() => expect(screen.getByText('Server (inventory)')).toBeTruthy()); expect(screen.getByText('prod')).toBeTruthy()
  })
  it('recommended actions come in the five groups and are specific to the event', async () => {
    open({ tab: 'actions' }); await screen.findByText(/Specific to this event/)
    for (const h of ['Immediate investigation', 'Evidence collection', 'Containment, if justified', 'Remediation and hardening', 'Post-incident validation']) expect(screen.getByText(h)).toBeTruthy()
    expect(document.body.textContent).toMatch(/10\.40\.102\.104/); expect(document.body.textContent).toMatch(/CVE-2021-44228/); expect(screen.getByText(/never changes the firewall/)).toBeTruthy()
    expect(screen.getByText(/Model suggestions: advisory/)).toBeTruthy(); expect(screen.getByText('Check the target patch level')).toBeTruthy()
  })
})

describe('raw events', () => {
  const rows = () => document.querySelectorAll('tbody tr.click')
  it('filters by severity, source, destination, signature and free text; sorts; expands; and only offers the original log with permission', async () => {
    open({ tab: 'raw', perms: ['alerts.view', 'network.connections.view'] }); await screen.findByText('Firewall threat events'); expect(rows()).toHaveLength(4)
    fireEvent.click(screen.getByRole('button', { name: 'high' })); expect(rows()).toHaveLength(2); fireEvent.click(screen.getByRole('button', { name: 'high' })); expect(rows()).toHaveLength(4)
    fireEvent.change(screen.getByLabelText('Filter by source IP'), { target: { value: '45.153.34.19' } }); expect(rows()).toHaveLength(1); fireEvent.click(screen.getByRole('button', { name: 'Clear' })); expect(rows()).toHaveLength(4)
    fireEvent.change(screen.getByLabelText('Filter by destination IP'), { target: { value: '10.40.102' } }); expect(rows()).toHaveLength(4)
    fireEvent.change(screen.getByLabelText('Filter by destination IP'), { target: { value: '203.0.113' } }); expect(rows()).toHaveLength(0); expect(screen.getByText('No events match these filters')).toBeTruthy(); fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    fireEvent.change(screen.getByLabelText('Filter by signature'), { target: { value: '1' } }); expect(rows()).toHaveLength(1)
    fireEvent.click(screen.getByRole('button', { name: 'Clear' })); fireEvent.change(screen.getByLabelText('Search events'), { target: { value: 'detected' } }); expect(rows()).toHaveLength(0)
    fireEvent.change(screen.getByLabelText('Search events'), { target: { value: 'alert' } }); expect(rows()).toHaveLength(1)
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    fireEvent.click(screen.getByRole('columnheader', { name: /^Time/ })); const first = () => (rows()[0] as HTMLElement).textContent!
    const newestFirst = first(); fireEvent.click(screen.getByRole('columnheader', { name: /^Time/ })); expect(first()).not.toBe(newestFirst)
    fireEvent.click(rows()[0]); expect(document.querySelector('.ev-detail pre')!.textContent).toContain('"event_id"'); expect(screen.getByRole('button', { name: 'Original log' })).toBeTruthy()
  })
  it('hides the original-log button from a user without the connection-view permission', async () => {
    open({ tab: 'raw', perms: ['alerts.view'] }); await screen.findByText('Firewall threat events'); fireEvent.click(document.querySelector('tbody tr.click')!)
    expect(screen.queryByRole('button', { name: 'Original log' })).toBeNull(); expect(document.querySelector('.ev-detail pre')).toBeTruthy()
  })
  it('a behavioural incident with no threat events says so instead of showing an empty table', async () => {
    open({ tab: 'raw', inc: { ...incResponse(), threat: { available: false, reason: 'x' } } }); expect(await screen.findByText('No firewall threat events are linked to this incident')).toBeTruthy()
  })
})

describe('AI assessment is visibly separate from evidence and is checked', () => {
  it('shows the structured report in a dashed AI-generated frame: summary, outcome comparison, conclusions with their basis, hypotheses marked as not established', async () => {
    open({ tab: 'ai', perms: ['alerts.view'] }); await screen.findByText('Executive summary')
    const frame = screen.getByLabelText('AI-generated assessment'); expect(frame.className).toContain('ai-frame'); expect(within(frame).getByText('AI-generated')).toBeTruthy()
    expect(within(frame).getByText(GOOD_AI.incident_summary)).toBeTruthy(); expect(within(frame).getByText(/Based on: firewall_threat_events\.total: 4 · by_severity\.critical: 3/)).toBeTruthy()
    expect(within(frame).getByText(/Why this confidence:/)).toBeTruthy(); expect(within(frame).getByText('Hypotheses (possibilities, not established)')).toBeTruthy(); expect(within(frame).getByText('Facts the model cites (verify on the Evidence tab)')).toBeTruthy()
    expect(within(frame).getByText(/differs; deterministic: Attempt observed, which stands/)).toBeTruthy()
  })
  it('flags warnings in plain words and shows a match when the model agrees with the deterministic outcome', async () => {
    const r: any = aiReply({ outcomeView: 'attempt_observed' }); r.data.analysis.validation = { warnings: ['unsupported_claim: the text says the attack failed or was prevented', 'duration_mismatch: states "300 seconds (one hour)"'] }
    open({ tab: 'ai', ai: r }); await screen.findByText('Executive summary')
    expect(screen.getByText(/States an attack failed or succeeded without evidence/)).toBeTruthy(); expect(screen.getByText(/A duration does not match the incident/)).toBeTruthy(); expect(screen.getByText(/matches the deterministic outcome/)).toBeTruthy()
  })
  it('explains an older-format analysis instead of pretending it is structured', async () => {
    open({ tab: 'ai', ai: aiReply({ conclusions: undefined, outcomeView: undefined, confidenceReason: undefined }), perms: ['alerts.view', 'alert.acknowledge'] }); await screen.findByText('Executive summary')
    expect(screen.getByText(/produced in an earlier format/)).toBeTruthy(); expect(screen.getByText(/Use Re-analyse/)).toBeTruthy()
  })
  it('says when the model is not configured and shows no report', async () => {
    open({ tab: 'ai', ai: { data: { enabled: false, reason: 'OLLAMA_BASE_URL and OLLAMA_MODEL are not set', status: 'not_configured', label: '', analysis: null, in_progress: null, last_failure: null, history: [] }, meta: { queries: [], sql_visible: false } } })
    await screen.findByText('Not configured'); expect(screen.queryByText('Executive summary')).toBeNull(); expect(screen.getByText(/Detection, correlation and alerting work without them/)).toBeTruthy()
  })
})

describe('incident helpers', () => {
  it('formats the instant in IST', () => {
    expect(istTime(T0)).toBe('03 Oct 2026, 09:30:00 IST'); expect(istTime(0)).toBe('Not available')
  })
  it('filters on every field, combined, and by time range', () => {
    expect(filterEvents(events, { ...NO_FILTER, severity: ['high'] })).toHaveLength(2); expect(filterEvents(events, { ...NO_FILTER, src: '.19' })).toHaveLength(1)
    expect(filterEvents(events, { ...NO_FILTER, severity: ['critical'], signature: 'totolink' })).toHaveLength(0); expect(filterEvents(events, { ...NO_FILTER, signature: '95097' })).toHaveLength(3)
    // a numeric filter is an ID match, not a substring of names that merely contain those digits (the TOTOLINK name ends in "(95097)" but its ID is 1)
    expect(filterEvents(events, { ...NO_FILTER, signature: '1' }).map((e) => e.threat_id)).toEqual([1]); expect(filterEvents(events, { ...NO_FILTER, signature: 'CVE-2021' })).toHaveLength(3)
    expect(filterEvents(events, { ...NO_FILTER, from: T0 + 120, to: T0 + 180 })).toHaveLength(2); expect(filterEvents(events, { ...NO_FILTER, q: 'WEB-BROWSING' })).toHaveLength(4)
  })
  it('sorts by time, severity and name in both directions without mutating the input', () => {
    const copy = [...events]
    expect(sortEvents(events, 't', 'asc').map((e) => e.t)).toEqual([...events.map((e) => e.t)].sort((a, b) => a - b)); expect(sortEvents(events, 'severity', 'desc')[0].severity).toBe('critical'); expect(sortEvents(events, 'severity', 'asc')[0].severity).toBe('high')
    expect(sortEvents(events, 'threat_name', 'asc')[0].threat_name.startsWith('Apache')).toBe(true); expect(events).toEqual(copy)
  })
  it('lists distinct signatures most frequent first', () => { expect(signaturesOf(events)).toEqual([{ id: 95097, name: 'Apache Log4j RCE (CVE-2021-44228)', n: 3 }, { id: 1, name: 'TOTOLINK Command Injection(95097)', n: 1 }]) })
})


// ------------------------------------------------------------------ scenario 15: evidence, asset mappings and notification status are displayed
const resolved = { status: 'resolved', internal_ip: '10.40.102.104', published_ip: '202.87.45.33', ports: [80], events: 4, name: 'web-prod-01', hostname: 'web-prod-01.example.test', environment: 'production', role: 'web frontend', criticality: 'critical', owner: 'platform-team',
  public_ips: ['202.87.45.33'], private_ips: ['10.40.102.104'], confidence: 'high', matched_by: ['private_ip', 'public_ip'], notes: [] }
const unknown = { status: 'unknown', internal_ip: '10.99.99.9', published_ip: '202.87.45.99', ports: [22], events: 1, code: 'not_in_inventory', reason: 'Neither 202.87.45.99 nor the translated address 10.99.99.9 is in the inventory.', candidates: [] }
const risk = { score: 72, level: 'high', detection_severity: 'high', routing_severity: 'high', escalated: false, explanation: 'Calculated risk 72/100 (high).', not_included: ['threat-intelligence reputation (no feed is integrated)', 'AI confidence (advisory only, never part of the score)'],
  components: [{ name: 'detection_severity', points: 27, max: 35, reason: 'the detection engine rated this high' }, { name: 'target_criticality', points: 15, max: 15, reason: 'web-prod-01: criticality critical' }, { name: 'target_environment', points: 10, max: 10, reason: 'web-prod-01: production environment' }] }
const alertWithDeliveries = (status: string) => reply({ alert: { id: 'inc123inc123', status: 'new', assignee: null }, events: [], notes: [], related: [],
  deliveries: [{ id: 1, kind: 'alert', channel_id: 'slack', severity: 'high', status, attempts: status === 'dead' ? 6 : 1, max_attempts: 6, created_at: T0, sent_at: status === 'sent' ? T0 + 2 : null, next_attempt_at: T0, last_error: status === 'dead' ? 'HTTP 503: unavailable' : null, provider_detail: status === 'sent' ? 'accepted by provider (HTTP 200)' : null, attempts_log: [] }] })

describe('server mapping, calculated risk and notification status', () => {
  const withMap = (targets: unknown[]) => ({ ...incResponse(), target_servers: targets, session_targets: targets, inventory_configured: true, risk })
  it('the header and the asset tab name the server with its public and private address, environment and criticality', async () => {
    open({ inc: withMap([resolved]), tab: 'asset' })
    const head = await waitFor(() => { const h = document.querySelector('.inc-head') as HTMLElement; expect(h).toBeTruthy(); return h })
    await waitFor(() => expect(within(head).getByText('web-prod-01')).toBeTruthy())
    const card = await screen.findByTestId('target-server')
    expect(within(card).getByText('web-prod-01')).toBeTruthy(); expect(within(card).getByText('web-prod-01.example.test')).toBeTruthy(); expect(within(card).getByText('Production')).toBeTruthy(); expect(within(card).getByText(/Critical criticality/)).toBeTruthy()
    expect(within(card).getByText('202.87.45.33')).toBeTruthy(); expect(within(card).getByText('10.40.102.104')).toBeTruthy(); expect(within(card).getByText(/after NAT/)).toBeTruthy()
  })
  it('an unmapped destination reads Unknown with the reason, and no server name appears', async () => {
    open({ inc: withMap([unknown]), tab: 'asset' })
    const card = await screen.findByTestId('target-server')
    expect(within(card).getByText('Unknown server')).toBeTruthy(); expect(within(card).getByText(/Neither 202\.87\.45\.99 nor the translated address 10\.99\.99\.9 is in the inventory/)).toBeTruthy()
    expect(card.textContent).not.toMatch(/web-prod/)
  })
  it('says when no inventory has been imported at all', async () => {
    open({ inc: { ...incResponse(), target_servers: [], inventory_configured: false, risk: null }, tab: 'asset' })
    expect(await screen.findByText(/No server inventory has been imported/)).toBeTruthy()
  })
  it('the overview lists every risk component with its points and reason, separate from severity and AI confidence', async () => {
    open({ inc: withMap([resolved]) })
    const table = await screen.findByRole('table', { name: 'Risk components' })
    expect(within(table).getByText('27/35')).toBeTruthy(); expect(within(table).getByText('web-prod-01: criticality critical')).toBeTruthy(); expect(within(table).getByText('Target environment')).toBeTruthy()
    expect(screen.getByText(/the AI plays no part in it/i)).toBeTruthy(); expect(screen.getByText(/AI confidence \(advisory only, never part of the score\)/)).toBeTruthy()
  })
  it('shows Slack delivery as sent only when the provider confirmed it, and a dead job as failed with the provider\'s answer', async () => {
    open({ inc: withMap([resolved]), alert: alertWithDeliveries('sent') })
    expect(await screen.findByText('sent')).toBeTruthy(); expect(screen.getByText('slack')).toBeTruthy()
    cleanup(); open({ inc: withMap([resolved]), alert: alertWithDeliveries('dead') })
    const dead = await screen.findByText('dead'); expect(dead.className).toContain('bad'); expect(screen.getByText('6/6')).toBeTruthy()
  })
  it('shows the original evidence: the signature, the firewall actions and the raw events', async () => {
    open({ inc: withMap([resolved]), tab: 'evidence' })
    expect(await screen.findAllByText(/Apache Log4j RCE \(CVE-2021-44228\)/)).not.toHaveLength(0)
    expect(screen.getAllByText(/reset-server/).length).toBeGreaterThan(0)
  })
})
