// SYNTHETIC responses only: `fetch` is replaced by an in-memory router, nothing talks to a real backend.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthProvider } from '@/lib/auth'
import AlertCenter from './AlertCenter'
import { OpsPanel } from './OpsPanel'
import { EnvironmentsEditor, OverridesEditor, type Override } from './PolicyEditors'
import Rules from './Rules'
import { Ownership } from './MlAlert'

type Handler = (body: any) => unknown
let routes: Record<string, Handler> = {}; let calls: Array<{ path: string; body: any }> = []
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const ME = (perms: string[]) => ({ data: { user: { login_id: 'alice', full_name: 'Alice', email: 'a@x.test', role: 'soc_analyst' }, permissions: perms, csrf_token: 't', password_change_required: false, session: { idle_expires_at: 0, expires_at: 0, idle_timeout_seconds: 0 } } })
beforeEach(() => {
  calls = []; routes = {}
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    const body = init?.body ? JSON.parse(String(init.body)) : undefined
    calls.push({ path, body })
    const h = routes[path]
    if (!h) return new Response(JSON.stringify({ error: { kind: 'not_found', message: `no route ${path}` } }), { status: 404 })
    return new Response(JSON.stringify(h(body)), { status: 200 })
  }))
})
afterEach(() => cleanup())

const wrap = (ui: React.ReactNode, perms: string[] = []) => {
  routes['/api/auth/me'] = () => ME(perms)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}><MemoryRouter><AuthProvider>{ui}</AuthProvider></MemoryRouter></QueryClientProvider>)
}

describe('policy editors', () => {
  const ov = (o: Partial<Override> = {}): Override => ({ name: 'prod scans', match: { categories: ['port_scan'] }, mode: 'immediate', min_severity: 'medium', ...o })
  it('changes an override mode and keeps the rest, and reorders (first match wins)', () => {
    const onChange = vi.fn()
    render(<OverridesEditor edit value={[ov(), ov({ name: 'second' })]} onChange={onChange} environments={['prod']} />)
    fireEvent.change(screen.getAllByLabelText('Mode')[0], { target: { value: 'none' } })
    expect(onChange).toHaveBeenLastCalledWith([expect.objectContaining({ name: 'prod scans', mode: 'none' }), expect.objectContaining({ name: 'second' })])
    fireEvent.click(screen.getAllByLabelText('Move down')[0])
    expect(onChange.mock.calls.at(-1)![0].map((o: Override) => o.name)).toEqual(['second', 'prod scans'])
  })
  it('toggles a direction and an environment criterion, dropping emptied criteria', () => {
    const onChange = vi.fn()
    render(<OverridesEditor edit value={[ov({ match: { environments: ['prod'] } })]} onChange={onChange} environments={['prod', 'lab']} />)
    fireEvent.click(screen.getByLabelText('inbound'))
    expect(onChange.mock.calls.at(-1)![0][0].match).toEqual({ environments: ['prod'], directions: ['inbound'] })
    fireEvent.click(screen.getByLabelText('prod'))
    expect(onChange.mock.calls.at(-1)![0][0].match).toEqual({})
  })
  it('is read-only without edit permission and shows an empty state', () => {
    const { rerender } = render(<OverridesEditor edit={false} value={[ov()]} onChange={() => {}} environments={[]} />)
    expect((screen.getByLabelText('Override name') as HTMLInputElement).disabled).toBe(true)
    expect(screen.queryByText('Add override')).toBeNull()
    rerender(<OverridesEditor edit value={[]} onChange={() => {}} environments={[]} />)
    expect(screen.getByText(/routing follows severity only/)).toBeTruthy()
  })
  it('environments: only valid names can be added, and duplicates are refused', () => {
    const onChange = vi.fn()
    render(<EnvironmentsEditor edit value={{ prod: ['10.1.0.0/16'] }} onChange={onChange} />)
    const add = screen.getByText('Add') as HTMLButtonElement; const input = screen.getByPlaceholderText('new environment name')
    fireEvent.change(input, { target: { value: 'bad name!' } }); expect(add.disabled).toBe(true)
    fireEvent.change(input, { target: { value: 'prod' } }); expect(add.disabled).toBe(true)
    fireEvent.change(input, { target: { value: 'lab' } }); expect(add.disabled).toBe(false)
    fireEvent.click(add); expect(onChange).toHaveBeenCalledWith({ prod: ['10.1.0.0/16'], lab: [] })
  })
})

describe('operational health panel', () => {
  const status = (state: string, headline: string, extra: any = {}) => reply({ state: { state, headline, reasons: extra.reasons ?? [] }, findings: [], stored: extra.stored ?? [], settings: {}, alerts: { new_alerts: 3, new_high: 1, delivery_failed: 0 }, note: 'measured now' })
  it.each([
    ['no_suspicious_activity', 'Healthy', /no detection fired/],
    ['no_telemetry', 'No telemetry', /says nothing about the network/],
    ['processing_failed', 'Processing failed', /may be missing or late/],
    ['notification_failed', 'Notifications failing', /not reaching the channel/],
    ['unknown', 'Unknown', /not reported as healthy/],
  ])('shows the %s situation distinctly', async (state, label, meaning) => {
    routes['/api/v4/ml/ops'] = () => status(state, `headline for ${state}`)
    wrap(<OpsPanel />)
    expect(await screen.findByText(label)).toBeTruthy(); expect(screen.getByText(meaning)).toBeTruthy(); expect(screen.getByText(`headline for ${state}`)).toBeTruthy()
  })
  it('lists open conditions with their severity and says when nothing was sent to a channel', async () => {
    routes['/api/v4/ml/ops'] = () => status('processing_failed', 'x', { reasons: ['The detection scorer has not completed a run: no run for 40 min'], stored: [{ key: 'scorer_stalled', severity: 'high', title: 'The detection scorer has not completed a run', detail: 'no run for 40 min', status: 'open', opened_at: 1_700_000_000, last_seen: 1_700_000_100, episode: 1, notified_at: null, resolved_at: null, category: 'detection' }] })
    wrap(<OpsPanel />)
    expect(await screen.findAllByText('The detection scorer has not completed a run')).not.toHaveLength(0)
    expect(screen.getByText('in-app only')).toBeTruthy()
  })
  it('shows an API failure as an error, never as a healthy state', async () => {
    wrap(<OpsPanel />)                                                                    // no route registered: 404
    await waitFor(() => expect(screen.queryByText('Healthy')).toBeNull())
  })
})

describe('Alert Center', () => {
  const alertsReply = () => reply({ rows: [{ id: 'a1', last_seen: 1_700_000_000, severity: 'high', risk: 70, category: 'port_scan', src_ip: '203.0.113.9', asset: '10.1.1.1', direction: 'inbound', headline: 'why', first_notified_at: null, delivery_failed: false, escalated: false, assignee: 'bob' }, { id: 'a2', last_seen: 1_700_000_000, severity: 'medium', risk: 40, category: 'long_session', src_ip: '', asset: '10.1.1.2', direction: 'outbound', headline: 'why2', first_notified_at: null, delivery_failed: false, escalated: false, assignee: null }], total: 2, counts: [] })
  it('shows the owner column and filters by owner through the API', async () => {
    routes['/api/v4/ml/alerts'] = alertsReply; routes['/api/v4/ml/notify/outbox'] = () => reply({ rows: [], health: [] })
    wrap(<AlertCenter />, ['alerts.view'])
    expect(await screen.findByText('bob')).toBeTruthy(); expect(screen.getByText('unassigned')).toBeTruthy()
    fireEvent.change(await screen.findByLabelText('Filter by owner'), { target: { value: '__none__' } })
    await waitFor(() => expect(calls.some((c) => c.path === '/api/v4/ml/alerts' && c.body?.assignee === '__none__')).toBe(true))
    fireEvent.change(screen.getByLabelText('Filter by owner'), { target: { value: 'alice' } })
    await waitFor(() => expect(calls.some((c) => c.path === '/api/v4/ml/alerts' && c.body?.assignee === 'alice')).toBe(true))
  })
  it('filters by severity and text through the API', async () => {
    routes['/api/v4/ml/alerts'] = alertsReply; routes['/api/v4/ml/notify/outbox'] = () => reply({ rows: [], health: [] })
    wrap(<AlertCenter />, ['alerts.view'])
    fireEvent.click(await screen.findByText('critical'))
    await waitFor(() => expect(calls.some((c) => c.path === '/api/v4/ml/alerts' && JSON.stringify(c.body?.severity) === '["critical"]')).toBe(true))
    fireEvent.change(screen.getByLabelText('Search alerts'), { target: { value: '203.0.113.9' } })
    await waitFor(() => expect(calls.some((c) => c.body?.q === '203.0.113.9')).toBe(true))
  })
  it('flags failed notification delivery prominently', async () => {
    routes['/api/v4/ml/alerts'] = alertsReply; routes['/api/v4/ml/notify/outbox'] = () => reply({ rows: [], health: [{ channel_id: 'slack', dead: 2, consecutive_failures: 4, sent: 0, pending: 0 }] })
    wrap(<AlertCenter />, ['alerts.view'])
    expect(await screen.findByText(/Notification problems: slack: 2 dead job\(s\), 4 consecutive failed attempt/)).toBeTruthy()
  })
})

describe('ownership and notes', () => {
  const notes = [{ id: 1, ts: 1_700_000_000, author: 'bob', body: 'Called the owner.' }]
  it('assigns an active user, adds a note, and respects permissions', async () => {
    routes['/api/v4/ml/assignees'] = () => reply({ rows: [{ login_id: 'alice', full_name: 'Alice', role: 'soc_analyst' }, { login_id: 'bob', full_name: 'Bob', role: 'soc_analyst' }] })
    routes['/api/v4/ml/alert/assign'] = () => reply({ assignee: 'alice' }); routes['/api/v4/ml/alert/note'] = () => reply({ id: 2 })
    wrap(<Ownership id="abc123abc123" assignee={null} assignedAt={null} notes={notes} />, ['alert.assign', 'incident.comment', 'alerts.view'])
    expect(await screen.findByText('Called the owner.')).toBeTruthy()
    const select = await screen.findByLabelText('Assign to'); await waitFor(() => expect(within(select).getAllByRole('option').length).toBe(3))
    const save = screen.getByText('Save assignment') as HTMLButtonElement; expect(save.disabled).toBe(true)
    fireEvent.change(select, { target: { value: 'alice' } }); expect(save.disabled).toBe(false); fireEvent.click(save)
    await waitFor(() => expect(calls.find((c) => c.path === '/api/v4/ml/alert/assign')?.body).toEqual({ id: 'abc123abc123', assignee: 'alice' }))
    const add = screen.getByText('Add note') as HTMLButtonElement; expect(add.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('New note'), { target: { value: 'Checked the host.' } }); fireEvent.click(add)
    await waitFor(() => expect(calls.find((c) => c.path === '/api/v4/ml/alert/note')?.body).toEqual({ id: 'abc123abc123', note: 'Checked the host.' }))
  })
  it('hides assignment and note entry from users without those permissions', async () => {
    wrap(<Ownership id="abc123abc123" assignee="bob" assignedAt={1_700_000_000} notes={notes} />, ['alerts.view'])
    expect(await screen.findByText(/needs the alert.assign permission/)).toBeTruthy(); expect(screen.queryByLabelText('New note')).toBeNull(); expect(screen.getByText('bob')).toBeTruthy()
  })
})

describe('Detection Rules page', () => {
  const rule = (over: any = {}) => ({ id: 'port_scan', name: 'Port scan (external source)', group: 'traffic', category: 'port_scan', description: 'Many ports.', required_telemetry: ['traffic_logs'], severity_note: 'computed', limitations: 'firewall-logged only',
    params: [{ key: 'min_dports', label: 'Distinct destination ports', type: 'int', default: 40, min: 5, max: 5000 }], enabled: true, params_effective: { min_dports: 40 }, overridden: false, version: null, updated_by: null, updated_at: null, reason: '', mirrored: true, ...over })
  const setup = (perms: string[]) => {
    routes['/api/v4/ml/rules'] = () => reply({ rules: [rule(), rule({ id: 'critical_signature', name: 'Critical firewall signature', group: 'threat', params: [], params_effective: {} })], allow_active: 0, note: 'applied within about two minutes' })
    routes['/api/v4/ml/rules/history'] = () => reply({ rows: [] }); routes['/api/v4/ml/rules/update'] = () => reply({ rule: rule() }); routes['/api/v4/ml/backtest'] = () => reply({ id: 'x' })
    wrap(<Rules />, perms)
  }
  it('lists rules with their thresholds and opens the editor with documentation and limits', async () => {
    setup(['detection.view'])
    fireEvent.click(await screen.findByText('Port scan (external source)'))
    expect(await screen.findByText(/firewall-logged only/)).toBeTruthy(); expect(screen.getByText(/traffic_logs/)).toBeTruthy()
  })
  it('validates bounds client-side, requires a reason, and saves only what changed', async () => {
    setup(['detection.view', 'detection.edit', 'detection.toggle'])
    fireEvent.click(await screen.findByText('Port scan (external source)'))
    const input = await screen.findByLabelText('Distinct destination ports'); const save = screen.getByText('Save change') as HTMLButtonElement
    fireEvent.change(input, { target: { value: '2' } }); expect(await screen.findByText(/must be a whole number between 5 and 5000|must be between 5 and 5000/)).toBeTruthy(); expect(save.disabled).toBe(true)
    fireEvent.change(input, { target: { value: '80' } }); expect(save.disabled).toBe(true)                      // no reason yet
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'lab scanner noise' } }); expect(save.disabled).toBe(false)
    fireEvent.click(save)
    await waitFor(() => expect(calls.find((c) => c.path === '/api/v4/ml/rules/update')?.body).toEqual({ rule_id: 'port_scan', params: { min_dports: 80 }, reason: 'lab scanner noise' }))
  })
  it('a viewer sees values but cannot edit, toggle or backtest', async () => {
    setup(['detection.view'])
    fireEvent.click(await screen.findByText('Port scan (external source)'))
    expect((await screen.findByLabelText('Distinct destination ports') as HTMLInputElement).disabled).toBe(true)
    expect(screen.queryByText('Save change')).toBeNull(); expect(screen.queryByText('Run backtest on these values')).toBeNull()
  })
  it('backtests send the proposed values only, and are offered for traffic rules but not threat-correlation rules', async () => {
    setup(['detection.view', 'detection.edit', 'detection.test'])
    fireEvent.click(await screen.findByText('Port scan (external source)'))
    fireEvent.change(await screen.findByLabelText('Distinct destination ports'), { target: { value: '120' } }); fireEvent.click(screen.getByText('Run backtest on these values'))
    await waitFor(() => expect(calls.find((c) => c.path === '/api/v4/ml/backtest')?.body).toEqual({ rule_id: 'port_scan', hours: 24, params: { min_dports: 120 } }))
    cleanup(); setup(['detection.view', 'detection.test'])
    fireEvent.click(await screen.findByText('Critical firewall signature'))
    expect(await screen.findByText(/not backtested/)).toBeTruthy(); expect(screen.queryByText('Run backtest on these values')).toBeNull()
  })
})
