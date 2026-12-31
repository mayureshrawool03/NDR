// SYNTHETIC data only: `fetch` is an in-memory router and the pages render exactly as in the console.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthProvider } from '@/lib/auth'
import Intel from './Intel'
import Findings from './Findings'
import Hunt from './Hunt'
import Safety from './Safety'
import { HostThreatPanel } from './Hosts'

vi.mock('@/charts', () => ({ TimeChart: () => <div data-testid="chart" /> }))
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const ME = (perms: string[]) => ({ data: { user: { login_id: 'alice', full_name: 'Alice', email: 'a@x.test', role: 'soc_analyst' }, permissions: perms, csrf_token: 't', password_change_required: false, session: { idle_expires_at: 0, expires_at: 0, idle_timeout_minutes: 30 } } })
let routes: Record<string, (b: any) => unknown> = {}, calls: { path: string; body: any }[] = []
beforeEach(() => {
  routes = {}; calls = []
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    const body = init?.body ? JSON.parse(String(init.body)) : undefined; calls.push({ path, body })
    const h = routes[path]; if (!h) return new Response(JSON.stringify({ error: { kind: 'not_found', message: `no route ${path}` } }), { status: 404 })
    return new Response(JSON.stringify(h(body)), { status: 200 })
  }))
})
afterEach(() => cleanup())
const ALL = ['threat_intel.view', 'threat_intel.manage', 'investigation.view', 'hunt.run', 'response.contain', 'settings.edit', 'alert.acknowledge', 'incident.update', 'incident.comment']
function mount(el: JSX.Element, perms = ALL, path = '/') {
  routes['/api/auth/me'] = () => ME(perms)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}><MemoryRouter initialEntries={[path]}><AuthProvider><Routes><Route path="*" element={el} /></Routes></AuthProvider></MemoryRouter></QueryClientProvider>)
}
const overview = (enabled: boolean) => reply({ indicators: { counts: { total: 691, active: 691, revoked: 0, pending_review: 690, needs_attention: 0, false_positive: 0, expiring_14d: 0, with_detections: 3 }, by_type: [{ type: 'ip', label: 'IP address', matchable: true, total: 562, active: 562 }, { type: 'ja3s', label: 'JA3S fingerprint', matchable: false, total: 2, active: 2 }], sources: [{ id: 'CSIRT-FIN-261830103401', title: 'Unauthorized Fund Transfers', reference: 'CSIRT-Fin Advisory 261830103401', issued: '2026-10-01', tlp: 'AMBER', indicators: 251, last_import: 1_791_000_000 }], last_import: null },
  detections: { open: 4, high_open: 2, recent: 4, affected_hosts: 3, by_category: [], by_severity: [] }, telemetry: { fresh: true, span_hours: 70, note: '', traffic_age_sec: 30 }, scan: { finished: Math.floor(Date.now() / 1000) - 60, running: false, rules: [] }, scan_enabled: true, scan_interval_sec: 300,
  enforcement: { enabled, mode: enabled ? 'manual_change' : 'alert_only', note: '' }, rules: { total: 12, enabled: 12 }, unsupported: 15, safety_principles: [] })

describe('Threat Intelligence page', () => {
  it('shows counts, marks unmatchable types, and says an import never blocks anything', async () => {
    routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/iocs'] = () => reply({ total: 0, rows: [] }); routes['/api/v4/ti/imports'] = () => reply({ rows: [] })
    mount(<Intel />)
    await screen.findByText('Active indicators'); expect(screen.getAllByText('691').length).toBeGreaterThan(0)
    expect(screen.getByText(/never blocks anything/)).toBeTruthy(); expect(screen.getAllByText(/Alert-only mode/).length).toBeGreaterThan(0)
    expect(screen.getByText('Needs other telemetry')).toBeTruthy()
  })
  it('a validation preview lists rejected tokens and what cannot be matched; nothing is stored until Apply', async () => {
    routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/iocs'] = () => reply({ total: 0, rows: [] }); routes['/api/v4/ti/imports'] = () => reply({ rows: [] })
    routes['/api/v4/ti/ioc/import'] = (b) => reply({ applied: false, import_id: null, report: { total_entries: 413, entries_with_rejections: 1, entries_expanded: 18, indicators: { valid: 681, unique: 666, new: 666, already_stored: 0, cross_source: 0, duplicates_in_file: 15 }, by_type: { ip: { unique: 562, new: 562 } }, rejected: [{ row: 146, token: '.131-.36', code: 'ambiguous_range', message: 'range end 36 is below its start 131; likely a typo in the source', original: '', source_id: '', section: '' }], rejected_total: 1, warnings: [], unsupported_matching: [{ type: 'ja3s', label: 'JA3S fingerprint', count: 2, needs: 'TLS handshake metadata' }], sources: [], notes: [] } })
    mount(<Intel />)
    await screen.findByText('Import indicators'); fireEvent.click(screen.getByText('Validate (preview)'))
    await screen.findByText('.131-.36'); expect(screen.getByText(/likely a typo/)).toBeTruthy(); expect(screen.getByText(/will NOT|not used for detection/i)).toBeTruthy()
    expect(screen.getByText(/cannot be matched with the current telemetry/)).toBeTruthy()
    expect(calls.find((c) => c.path === '/api/v4/ti/ioc/import')!.body.dry_run).toBe(true)
    expect((screen.getByText('Apply') as HTMLButtonElement).disabled).toBe(false)
  })
  it('without threat_intel.manage the import panel is not offered', async () => {
    routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/iocs'] = () => reply({ total: 0, rows: [] }); routes['/api/v4/ti/imports'] = () => reply({ rows: [] })
    mount(<Intel />, ['threat_intel.view']); await screen.findByText('Active indicators'); expect(screen.queryByText('Import indicators')).toBeNull(); expect(screen.getByText(/needs the threat_intel.manage permission/)).toBeTruthy()
  })
})

describe('findings pages', () => {
  it('an empty list never claims the network is clean', async () => {
    routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/coverage'] = () => reply({ rules: [], unsupported: [] }); routes['/api/v4/ti/detections'] = () => reply({ total: 0, rows: [] })
    mount(<Findings page="matches" />); await screen.findByText(/No indicator match/); expect(screen.getByText(/does not mean the network is clean/)).toBeTruthy()
  })
  it('the C2 page lists detections the advisories ask for but the telemetry cannot support', async () => {
    routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/detections'] = () => reply({ total: 0, rows: [] })
    routes['/api/v4/ti/coverage'] = () => reply({ rules: [], unsupported: [{ id: 'csb1', detection: 'CSB1 raw-TCP protocol marker', advisory: 'Addendum 1.2', requires: 'Packet payload inspection (IDS)', today: 'No payload is captured.' }, { id: 'ja3s', detection: 'JA3S TLS server fingerprints', advisory: 'Addendum 1.1', requires: 'TLS handshake metadata', today: 'Not collected.' }] })
    mount(<Findings page="c2" />); await screen.findByText('CSB1 raw-TCP protocol marker'); expect(screen.getByText('JA3S TLS server fingerprints')).toBeTruthy(); expect(screen.getByText(/NOT simulated/)).toBeTruthy()
  })
})

describe('Historical hunting', () => {
  it('a 90-day request over 3 days of data says so before and after the search', async () => {
    routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/hunts'] = () => reply({ rows: [] })
    routes['/api/v4/ti/hunt/meta'] = () => reply({ max_days: 90, available: { oldest: 1_790_700_000, newest: 1_790_960_000 }, available_days: 3, kinds: [{ kind: 'ioc_ip', label: 'Listed IP addresses', telemetry: 'traffic_logs', note: 'x' }], recommended_days: 90, indicators: { active: 691 } })
    routes['/api/v4/ti/hunt/run'] = () => reply({ id: 7, status: 'completed', duration_ms: 900, events: 0, hosts: [], first_seen: null, last_seen: null, related_incidents: [], params: {}, indicators: { ips: 562, cidrs: 0, domains: 10, files: 58 }, telemetry_gaps: ['DNS queries and TLS server names'],
      coverage: { requested_days: 90, searched_from: 1_790_700_000, searched_to: 1_790_960_000, searched_days: 3, complete: false, message: '90 days were requested but ClickHouse holds only 3 days of traffic. Only that range was searched: "no matches" applies to it alone, not to the 90 days requested.' },
      kinds: [{ kind: 'ioc_ip', label: 'Listed IP addresses', status: 'completed', events: 0, hosts: 0, first_seen: null, last_seen: null, groups: [], truncated: false, note: '' }] })
    mount(<Hunt />)
    await screen.findByText(/will cover/); expect(screen.getByText(/only 3 day\(s\)/)).toBeTruthy()
    fireEvent.click(screen.getByText('Run search')); await screen.findByText(/Time range actually searched/)
    expect(screen.getByText(/not to the 90 days requested/)).toBeTruthy(); expect(screen.getByText(/applies only to the 3 day\(s\) searched/)).toBeTruthy()
  })
})

const assessment = (verdict: string) => ({ verdict, verdict_text: verdict === 'prohibited' ? 'PROHIBITED: policy forbids this block regardless of the threat evidence.' : 'REVIEW REQUIRED', summary: 'Do not block 13.229.236.43', target: { text: '13.229.236.43' }, blockers: [], needs_review: [], unknown: ['Known application dependencies: UNKNOWN'],
  impact: { level: 'unknown', summary: 'UNKNOWN: no protected services are configured, so reliance of the website on this address cannot be assessed.', numbers: {} },
  factors: [{ id: 'scope', label: 'Rule scope', status: 'pass', blocking: false, detail: 'A single address.' }, { id: 'shared_infrastructure', label: 'Shared infrastructure', status: 'unknown', blocking: false, detail: 'Not found in the loaded ranges. UNKNOWN.' }, { id: 'dependencies', label: 'Known application dependencies', status: 'unknown', blocking: false, detail: 'UNKNOWN' }],
  rollback: { ready: false, expires_in_hours: 24, steps: ['Remove the firewall rule.'], checks: [] } })
describe('Block Safety page', () => {
  const cfg = (enabled: boolean) => reply({ enforcement: { enabled, mode: enabled ? 'manual_change' : 'alert_only', require_second_approver: true, min_block_hours: 1, max_block_hours: 72 }, protected: [], health_targets: [], provider_ranges: { loaded: 22, operator_ranges: 0, file: null, error: null, providers: ['Cloudflare (cdn)'] }, policy: ['A block target is one address.'] })
  it('unknown ownership and unknown dependencies are shown as UNKNOWN, and a prohibited target cannot be saved', async () => {
    routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/safety/config'] = () => cfg(false); routes['/api/v4/ti/enforce/requests'] = () => reply({ total: 0, rows: [] }); routes['/api/v4/ti/health/targets'] = () => reply({ targets: [], recent: [] })
    routes['/api/v4/ti/safety/assess'] = () => reply(assessment('prohibited'))
    mount(<Safety />)
    await screen.findByText('Assess a target'); fireEvent.change(screen.getByLabelText('Target'), { target: { value: '13.229.236.43' } }); fireEvent.click(screen.getByText('Assess'))
    await screen.findByText('PROHIBITED'); expect(screen.getAllByText('UNKNOWN').length).toBeGreaterThanOrEqual(2); expect(screen.getByText(/regardless of the threat evidence/)).toBeTruthy()
    fireEvent.change(screen.getAllByLabelText('Reason')[0], { target: { value: 'allowed outbound sessions from the payment server' } })
    expect((screen.getByText('Save recommendation') as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getAllByText(/Alert-only mode/).length).toBeGreaterThan(0)
  })
  it('the policy text and the "never blocks automatically" statement are on the page', async () => {
    routes['/api/v4/ti/overview'] = () => overview(true); routes['/api/v4/ti/safety/config'] = () => cfg(true); routes['/api/v4/ti/enforce/requests'] = () => reply({ total: 0, rows: [] }); routes['/api/v4/ti/health/targets'] = () => reply({ targets: [], recent: [] })
    mount(<Safety />); await screen.findByText('Policy enforced by the software'); expect(screen.getByText(/nothing here ever blocks automatically/)).toBeTruthy(); expect(screen.getAllByText(/never writes to it/).length).toBeGreaterThan(0)
    await waitFor(() => expect(screen.getByText(/No health check configured/)).toBeTruthy())
  })
})

describe('Host investigation panel', () => {
  const host = (level: string, extra: object = {}) => reply({ ip: '10.1.1.10', range: { from: 1, to: 2 }, bucket_sec: 3600, inventory: { name: null, environment: null, criticality: null, resolution: { status: 'unknown', reason: '' } },
    classification: { level, label: level === 'HIGH_RISK' ? 'High risk' : level === 'UNKNOWN' ? 'Unknown' : 'Confirmed compromise', meaning: level === 'UNKNOWN' ? "Insufficient telemetry to determine the host's status." : 'Multiple indicators suggest a possible compromise.', evidence: ['Why: 1 critical finding(s).'], caveats: ["Firewall logs show network sessions only: the host's processes, files, users, cron jobs and persistence are NOT visible here."], counted: [], analyst: null },
    telemetry: { feed: {}, events: level === 'UNKNOWN' ? 0 : 24, sessions: 24, first_seen: 1_790_000_000, last_seen: 1_790_000_900, bytes_sent: 28_000, bytes_received: 79_000 },
    activity: { by_direction: [], outbound_peers: [], inbound_peers: [], ports: [], timeline: [], threat_events: [] }, findings: [], volume_anomalies: [], incidents: [], workflow: { status: 'new', assignee: null, verdict: 'none', verdict_by: null, verdict_at: null, verdict_basis: null }, notes: [], timeline_events: [], not_available: ['Local processes, files, users, cron jobs and persistence mechanisms (no endpoint telemetry).'], ...extra })
  it('shows the classification, its evidence and what the firewall cannot know', async () => {
    routes['/api/v4/ti/host'] = () => host('HIGH_RISK'); routes['/api/v4/ti/overview'] = () => overview(false); routes['/api/v4/ti/ai/get'] = () => reply({ status: 'not_configured', ai_enabled: false, observed: null, note: 'The AI layer (Ollama) is not configured.', warnings: [] })
    mount(<HostThreatPanel ip="10.1.1.10" />); await screen.findByText('HIGH RISK'); expect(screen.getByText('Why: 1 critical finding(s).')).toBeTruthy(); expect(screen.getAllByText(/cron jobs/).length).toBeGreaterThan(0)
    expect(screen.getByText(/Recording a verdict needs the response.contain permission|Record a verdict/)).toBeTruthy()
  })
  it('an address with no telemetry is UNKNOWN, with the meaning spelled out', async () => {
    routes['/api/v4/ti/host'] = () => host('UNKNOWN'); routes['/api/v4/ti/ai/get'] = () => reply({ status: 'none', ai_enabled: true, observed: null, warnings: [] })
    mount(<HostThreatPanel ip="10.1.1.10" />); await screen.findByText('UNKNOWN'); expect(screen.getByText(/Insufficient telemetry/)).toBeTruthy()
  })
  it('the verdict form needs response.contain; without it the page says so', async () => {
    routes['/api/v4/ti/host'] = () => host('HIGH_RISK'); routes['/api/v4/ti/ai/get'] = () => reply({ status: 'none', ai_enabled: false, observed: null, note: '', warnings: [] })
    mount(<HostThreatPanel ip="10.1.1.10" />, ['threat_intel.view', 'investigation.view']); await screen.findByText('HIGH RISK'); expect(screen.getByText(/needs the response.contain permission/)).toBeTruthy(); expect(screen.queryByText('Record verdict')).toBeNull()
  })
  it('AI text is labelled as unverified hypotheses, apart from the observed evidence', async () => {
    routes['/api/v4/ti/host'] = () => host('HIGH_RISK')
    routes['/api/v4/ti/ai/get'] = () => reply({ status: 'completed', ai_enabled: true, label: 'AI-generated hypotheses: advisory text, not evidence.', observed: null, model: 'llama3.1:8b', at: 1_790_000_000, warnings: [], overclaim_blocked: false,
      analysis: { summary: 'Repeated allowed sessions to a listed address.', hypotheses: [{ statement: 'Possible automated callbacks.', based_on: ['E2'], confidence: 'medium' }], recommended_checks: ['Ask the owner.'], suggested_hunts: [{ kind: 'beaconing', days: 7, why: 'See if it started earlier.' }], gaps: ['No DNS data.'] } })
    mount(<HostThreatPanel ip="10.1.1.10" />); await screen.findByText(/AI-generated hypotheses/); expect(screen.getAllByText('AI hypothesis').length).toBeGreaterThan(0); expect(screen.getByText('Unverified')).toBeTruthy(); expect(screen.getByText(/nothing runs until you choose/)).toBeTruthy()
  })
})
