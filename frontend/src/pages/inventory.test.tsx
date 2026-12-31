// SYNTHETIC data only. `fetch` is an in-memory router; the pages are rendered exactly as in the console.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthProvider } from '@/lib/auth'
import Servers from './Servers'
import Attacker from './Attacker'
import AttackOverview from './AttackOverview'

vi.mock('@/charts', () => ({ TimeChart: () => <div data-testid="chart" /> }))
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const ME = (perms: string[]) => ({ data: { user: { login_id: 'alice', full_name: 'Alice', email: 'a@x.test', role: 'security_admin' }, permissions: perms, csrf_token: 't', password_change_required: false, session: { idle_expires_at: 0, expires_at: 0, idle_timeout_minutes: 30 } } })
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
function mount(el: JSX.Element, path: string, route: string, perms = ['assets.view', 'assets.manage', 'alerts.view', 'investigation.view']) {
  routes['/api/auth/me'] = () => ME(perms)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}><MemoryRouter initialEntries={[path]}><AuthProvider><Routes><Route path={route} element={el} /></Routes></AuthProvider></MemoryRouter></QueryClientProvider>)
}
const asset = (n: string, env: string, crit: string, ips: [string, string][]) => ({ id: 1, name: n, hostname: `${n}.example.test`, environment: env, role: 'web', criticality: crit, owner: 'platform', ips: ips.map(([ip, scope]) => ({ ip, scope, kind: 'host' })), services: [{ port: 443, protocol: 'tcp', name: 'https' }], k8s: null, notes: '', updated_at: 1_791_000_000, updated_by: 'alice' })
const listReply = (rows: any[]) => reply({ rows, total: rows.length, counts: { servers: rows.length, addresses: rows.length * 2, by_environment: { production: rows.length }, by_criticality: { critical: rows.length } }, last_import: null, integrity: [], limits: { max_assets: 5000, max_bytes: 900_000 } })

describe('Servers page', () => {
  it('lists servers with environment, criticality and both addresses, and filters server-side', async () => {
    routes['/api/v4/inventory'] = () => listReply([asset('web-prod-01', 'production', 'critical', [['198.18.0.10', 'public'], ['10.20.0.11', 'private']])])
    routes['/api/v4/inventory/unresolved'] = () => reply({ unresolved: [], mapped_destinations: 3, destinations_checked: 3, note: 'n' })
    mount(<Servers />, '/servers', '/servers')
    expect(await screen.findByText('web-prod-01')).toBeTruthy(); expect(screen.getByText('198.18.0.10')).toBeTruthy(); expect(screen.getByText('10.20.0.11')).toBeTruthy(); expect(screen.getAllByText('Critical').length).toBeGreaterThan(0)
    fireEvent.change(screen.getByLabelText('Environment'), { target: { value: 'staging' } })
    await waitFor(() => expect(calls.some((c) => c.path === '/api/v4/inventory' && c.body.environment === 'staging')).toBe(true))
  })
  it('says so when there is no inventory, and lists destinations that could not be mapped with the reason', async () => {
    routes['/api/v4/inventory'] = () => reply({ rows: [], total: 0, counts: { servers: 0, addresses: 0, by_environment: {}, by_criticality: {} }, last_import: null, integrity: [], limits: { max_assets: 5000, max_bytes: 900_000 } })
    routes['/api/v4/inventory/unresolved'] = () => reply({ unresolved: [{ published_ip: '198.18.9.9', internal_ip: '10.9.9.9', sessions: 120, denied: 100, sources: 4, ports: [443], last_seen: 1_791_000_000, reason: 'No server inventory has been imported, so the destination cannot be named.', reason_code: 'no_inventory', candidates: [] }], mapped_destinations: 0, destinations_checked: 1, note: 'n' })
    mount(<Servers />, '/servers', '/servers')
    expect((await screen.findAllByText(/No server inventory has been imported/)).length).toBeGreaterThanOrEqual(2)
    expect(await screen.findByText('198.18.9.9')).toBeTruthy()
  })
  it('import: validate first, errors block Apply, nothing is sent as an apply until the preview is clean', async () => {
    routes['/api/v4/inventory'] = () => listReply([])
    routes['/api/v4/inventory/unresolved'] = () => reply({ unresolved: [], mapped_destinations: 0, destinations_checked: 0, note: 'n' })
    let dry = true
    routes['/api/v4/inventory/import'] = (b) => { dry = b.dry_run; return reply(b.content.includes('bad') ? { ok: false, applied: false, mode: 'merge', format: 'csv', total_rows: 2, added: [], updated: [], unchanged: [], removed: [], errors: [{ row: 3, field: 'public_ip', message: '"not-an-ip" is not a valid IP address' }], warnings: [{ row: 2, field: 'criticality', message: 'criticality is empty' }] }
      : { ok: true, applied: !b.dry_run, mode: 'merge', format: 'csv', total_rows: 1, added: ['web-prod-01'], updated: [], unchanged: [], removed: [], errors: [], warnings: [] }) }
    mount(<Servers />, '/servers', '/servers')
    const area = await screen.findByLabelText('Inventory content')
    const apply = screen.getByRole('button', { name: 'Apply' }) as HTMLButtonElement
    expect(apply.disabled).toBe(true)
    fireEvent.change(area, { target: { value: 'name,environment\nbad' } }); fireEvent.click(screen.getByRole('button', { name: 'Validate (preview)' }))
    const rep = await screen.findByTestId('import-report'); expect(within(rep).getByText(/Refused: nothing was stored/)).toBeTruthy(); expect(within(rep).getByText(/not-an-ip/)).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Apply' }) as HTMLButtonElement).disabled).toBe(true); expect(dry).toBe(true)
    fireEvent.change(area, { target: { value: 'name,environment\nweb,production' } }); fireEvent.click(screen.getByRole('button', { name: 'Validate (preview)' }))
    await waitFor(() => expect(screen.getByText(/Valid: nothing has been stored yet/)).toBeTruthy())
    expect(calls.filter((c) => c.path === '/api/v4/inventory/import').every((c) => c.body.dry_run === true)).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(calls.some((c) => c.path === '/api/v4/inventory/import' && c.body.dry_run === false)).toBe(true))
  })
  it('replace mode needs an explicit confirmation before Apply is enabled', async () => {
    routes['/api/v4/inventory'] = () => listReply([]); routes['/api/v4/inventory/unresolved'] = () => reply({ unresolved: [], mapped_destinations: 0, destinations_checked: 0, note: 'n' })
    routes['/api/v4/inventory/import'] = (b) => reply({ ok: true, applied: !b.dry_run, mode: 'replace', format: 'csv', total_rows: 1, added: ['a'], updated: [], unchanged: [], removed: ['old-1', 'old-2'], errors: [], warnings: [] })
    mount(<Servers />, '/servers', '/servers')
    fireEvent.change(await screen.findByLabelText('Mode'), { target: { value: 'replace' } }); fireEvent.change(screen.getByLabelText('Inventory content'), { target: { value: 'name,environment\na,production' } })
    fireEvent.click(screen.getByRole('button', { name: 'Validate (preview)' })); await screen.findByText(/Would remove: old-1, old-2/)
    expect((screen.getByRole('button', { name: 'Apply' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByLabelText(/servers not in the file will be removed/)); expect((screen.getByRole('button', { name: 'Apply' }) as HTMLButtonElement).disabled).toBe(false)
  })
  it('a read-only user sees the inventory but no import form', async () => {
    routes['/api/v4/inventory'] = () => listReply([asset('web-prod-01', 'production', 'critical', [['10.20.0.11', 'private']])]); routes['/api/v4/inventory/unresolved'] = () => reply({ unresolved: [], mapped_destinations: 0, destinations_checked: 0, note: 'n' })
    mount(<Servers />, '/servers', '/servers', ['assets.view'])
    await screen.findByText('web-prod-01'); expect(screen.queryByLabelText('Inventory content')).toBeNull(); expect(screen.getByText(/needs the assets.manage permission/)).toBeTruthy()
  })
})

const target = (name: string | null, pub: string, priv: string, extra: any = {}) => ({ status: name ? 'resolved' : 'unknown', internal_ip: priv, published_ip: pub, ports: [80], events: 5, name: name ?? undefined, hostname: name ? `${name}.example.test` : undefined, environment: name ? 'production' : undefined, criticality: name ? 'critical' : undefined, reason: name ? undefined : 'Neither is in the inventory.',
  sessions: 40, allowed: 10, denied: 30, protocols: ['tcp'], actions: ['allow', 'deny'], applications: ['web-browsing'], first_seen: 1_791_000_000, last_seen: 1_791_003_000, threat: null, ...extra })
describe('Attacker investigation', () => {
  it('lists every server the source reached in order, unknown ones with the reason, correlated incidents and the AI analysis with hypotheses marked as not established', async () => {
    routes['/api/v4/attacker'] = () => reply({ ip: '45.153.34.18', totals: { sessions: 90, allowed: 20, denied: 70, ports: 4, first_seen: 1_791_000_000, last_seen: 1_791_003_000 }, inventory_configured: true, threat_events_available: true,
      targets: [target('web-prod-01', '198.18.0.10', '10.20.0.11'), target('db-prod-01', '', '10.20.1.21', { first_seen: 1_791_000_500 }), target(null, '198.18.0.99', '10.99.0.9', { first_seen: 1_791_001_000 })],
      summary: { destinations: 3, servers_named: 2, unresolved_destinations: 1, first_target: { name: 'web-prod-01', published_ip: '198.18.0.10', internal_ip: '10.20.0.11', first_seen: 1_791_000_000 }, production_servers: 2, multi_server: true },
      incidents: [{ id: 'inc123inc123', severity: 'high', original_severity: 'critical', risk_score: 80, first_seen: 1_791_000_000, last_seen: 1_791_003_000, detections: 2, categories: ['critical_exploit_attempt'], alert: { status: 'new', risk: { score: 82 } } }],
      ai: [{ incident_id: 'inc123inc123', model: 'llama3.1:8b', finished_at: 1_791_004_000, assessment: { incident_summary: 'Repeated exploit attempts against web services.', observed_facts: ['28 firewall events'], hypotheses: ['May be probing for exposed Log4j'] }, warnings: [], disagreement: null }], note: 'n' })
    mount(<Attacker />, '/attackers/45.153.34.18', '/attackers/:ip')
    expect(await screen.findByText(/This source reached 2 different servers, 2 of them in production/)).toBeTruthy()
    const rows = (await screen.findAllByRole('row')).map((r) => r.textContent ?? '')
    expect(rows.findIndex((r) => r.includes('web-prod-01'))).toBeLessThan(rows.findIndex((r) => r.includes('db-prod-01'))); expect(rows.some((r) => r.includes('Unknown') && r.includes('10.99.0.9'))).toBe(true)
    expect(screen.getByText('Hypotheses (not established)')).toBeTruthy(); expect(screen.getByText('May be probing for exposed Log4j')).toBeTruthy(); expect(screen.getByText('Observed facts')).toBeTruthy()
    expect(screen.getByText(/neither shows that an attack succeeded or failed/i) ?? screen.getByText(/Allowed and denied are firewall outcomes/)).toBeTruthy()
  })
  it('an invalid or empty source asks for an address instead of querying', async () => {
    mount(<Attacker />, '/attackers', '/attackers'); expect(await screen.findByText('Enter a source IP address')).toBeTruthy(); expect(calls.some((c) => c.path === '/api/v4/attacker')).toBe(false)
  })
})

describe('Attack overview', () => {
  it('shows priority counts, attacking sources, targeted servers (unmapped ones flagged) and blocked vs allowed', async () => {
    routes['/api/v4/attacks/overview'] = () => reply({ incidents: 12, open: 9, truncated: false, by_level: { critical: 1, high: 4, medium: 5, low: 2, informational: 0 }, outcomes: { blocked_or_reset: 7, attempt_observed: 4, possible_exploitation: 1, inconclusive: 0, unknown: 0 }, unique_sources: 6, affected_servers: 3, unmapped_target_entries: 2, incidents_with_unmapped_targets: 2, delivery_failed: 1,
      top_sources: [{ ip: '45.153.34.18', incidents: 3, max_risk: 82, servers: 2, last_seen: 1_791_000_000, level: 'critical' }], top_servers: [{ name: 'web-prod-01', address: '10.20.0.11', environment: 'production', criticality: 'critical', incidents: 4, sources: 3, level: 'high', last_seen: 1_791_000_000 }, { name: null, address: '10.99.0.9', environment: null, criticality: null, incidents: 1, sources: 1, level: 'medium', last_seen: 1_791_000_000 }],
      categories: [{ category: 'critical_exploit_attempt', n: 6 }], note: 'n' })
    mount(<AttackOverview />, '/attacks', '/attacks')
    expect(await screen.findByText('45.153.34.18')).toBeTruthy(); expect(screen.getByText('web-prod-01')).toBeTruthy(); expect(screen.getByText(/10\.99\.0\.9 \(unmapped\)/)).toBeTruthy()
    expect(screen.getByText('7 / 5')).toBeTruthy(); expect(screen.getByText(/2 incident\(s\) target addresses that are not in the server inventory/)).toBeTruthy(); expect(screen.getByText('1 / 4')).toBeTruthy()
  })
})
