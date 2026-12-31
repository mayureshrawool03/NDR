// SYNTHETIC data only. `fetch` is an in-memory router; the panel is rendered as in the console. Covers how every lookup state is displayed.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ReputationPanel } from './Reputation'
import { ageText, repSummary, scoreTone, statusTone } from '@/lib/intel'

const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const DATA = { ip: '8.8.8.8', ip_version: 4, is_public: true, abuse_confidence_score: 87, total_reports: 42, num_distinct_users: 19, last_reported_at: '2026-10-12T10:00:00.000Z', country_code: 'NL', country_name: 'Netherlands', isp: 'Example Hosting', domain: 'example.test', usage_type: 'Data Center/Web Hosting/Transit', hostnames: ['h.example.test'], is_tor: false, is_whitelisted: false }
const rep = (o: Record<string, unknown> = {}) => ({ provider: 'abuseipdb', ip: '8.8.8.8', classification: { family: 4, scope: 'public', lookup_eligible: true, reason: 'Globally routable unicast address.' }, status: 'ok', data: DATA, looked_up_at: 1_800_000_000, age_sec: 600, fresh: true, max_age_days: 30, cache_ttl_sec: 86_400, last_error: null, note: '', source: 'cache', ...o })
const NDR = { basis: 'b', incidents: [], as_source: 0, as_destination: 0, max_risk: null, open: 0, truncated: false }
let intel: any, calls: any[] = []
beforeEach(() => {
  calls = []; intel = { ip: '8.8.8.8', reputation: rep(), history: [], ndr: NDR, refresh_min_age_sec: 300 }
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => { const body = init?.body ? JSON.parse(String(init.body)) : undefined; calls.push({ path, body }); return new Response(JSON.stringify(reply(intel)), { status: 200 }) }))
})
afterEach(() => cleanup())
const mount = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })}><MemoryRouter><ReputationPanel ip="8.8.8.8" /></MemoryRouter></QueryClientProvider>)

describe('Reputation panel', () => {
  it('shows the AbuseIPDB score and the NDR risk as two separate, labelled measures', async () => {
    intel.ndr = { ...NDR, max_risk: 71, as_source: 2, open: 1 }
    mount()
    expect((await screen.findByTestId('abuse-score')).textContent).toBe('87'); expect(screen.getByTestId('ndr-risk').textContent).toBe('71')
    expect(screen.getByLabelText('AbuseIPDB reputation')).toBeTruthy(); expect(screen.getByLabelText('NDR risk')).toBeTruthy()
    expect(screen.getByText(/does not mean safe/)).toBeTruthy(); expect(screen.getByText(/It is not a reputation/)).toBeTruthy()
    expect(screen.getByText('Netherlands')).toBeTruthy(); expect(screen.getByText('Example Hosting')).toBeTruthy(); expect(screen.getByText(/AbuseIPDB \(abuseipdb.com\)/)).toBeTruthy()
  })
  it('shows only fields the provider returned; the rest read Unknown, and ASN is stated as not provided', async () => {
    intel.reputation = rep({ data: { ...DATA, isp: null, domain: null, usage_type: null, hostnames: [], country_code: null, country_name: null, is_tor: null, num_distinct_users: null } })
    mount(); await screen.findByTestId('abuse-score')
    expect(screen.getAllByText('Unknown').length).toBeGreaterThanOrEqual(5); expect(screen.getByText(/not in AbuseIPDB's answer/)).toBeTruthy()
  })
  it('a score of zero is shown as a score with the "not safe" caveat, never as "clean"', async () => {
    intel.reputation = rep({ data: { ...DATA, abuse_confidence_score: 0, total_reports: 0, last_reported_at: null } })
    mount(); expect((await screen.findByTestId('abuse-score')).textContent).toBe('0')
    expect(screen.getByText('No reports in the window')).toBeTruthy(); expect(screen.getByText(/does not mean safe/)).toBeTruthy(); expect(screen.queryByText(/\bclean\b/i)).toBeNull()
  })
  it('displays STALE reputation with its age and the cache lifetime', async () => {
    intel.reputation = rep({ status: 'stale', fresh: false, age_sec: 3 * 86_400 })
    mount(); const n = await screen.findByTestId('stale-note')
    expect(n.textContent).toMatch(/Stale: last checked 3 days ago/); expect(n.textContent).toMatch(/1 d cache lifetime/); expect(screen.getByTestId('lookup-status').textContent).toBe('Stale')
  })
  it('displays a FAILED lookup as failed, with no score, and says it is not a clean result', async () => {
    intel.reputation = rep({ status: 'lookup_failed', data: null, looked_up_at: null, age_sec: null, fresh: false, note: 'The last lookup failed. This says nothing about the address: a failed lookup is not a clean result.', last_error: { kind: 'timeout', message: 'The AbuseIPDB request timed out.', at: 1_800_000_000 } })
    mount(); expect((await screen.findByTestId('abuse-none')).textContent).toBe('Lookup failed')
    expect(screen.queryByTestId('abuse-score')).toBeNull(); expect(screen.getByText(/not a clean result/)).toBeTruthy(); expect(screen.getByText(/timed out/)).toBeTruthy(); expect(screen.getByTestId('lookup-status').textContent).toBe('Lookup failed')
  })
  it('displays a stale reputation whose refresh failed: old data stays, the failure is shown', async () => {
    intel.reputation = rep({ status: 'stale', fresh: false, age_sec: 200_000, last_error: { kind: 'server', message: 'AbuseIPDB reported a server error.', at: 1_800_000_000 } })
    mount(); await screen.findByTestId('abuse-score'); expect(screen.getByText(/Refresh failed: AbuseIPDB reported a server error/)).toBeTruthy()
  })
  it('displays Not checked (disabled), Lookup paused, and Not applicable (private address) each as itself', async () => {
    intel.reputation = rep({ status: 'disabled', data: null, looked_up_at: null, age_sec: null, fresh: false, note: 'ABUSEIPDB_ENABLED is not set: no external lookups are made.' })
    mount(); expect((await screen.findByTestId('abuse-none')).textContent).toBe('Not checked'); expect(screen.getByText(/ABUSEIPDB_ENABLED/)).toBeTruthy(); expect((screen.getByText('Refresh').closest('button') as HTMLButtonElement).disabled).toBe(true)
    cleanup(); intel.reputation = rep({ status: 'rate_limited', data: null, fresh: false, looked_up_at: null, age_sec: null }); mount(); expect((await screen.findByTestId('abuse-none')).textContent).toBe('Lookup paused')
    cleanup(); intel.reputation = rep({ status: 'not_applicable', data: null, fresh: false, looked_up_at: null, age_sec: null, classification: { family: 4, scope: 'private', lookup_eligible: false, reason: 'Private address space: never sent to a public service.' } })
    mount(); expect((await screen.findByTestId('abuse-none')).textContent).toBe('Not applicable'); expect(screen.getByText(/never sent to a public service/)).toBeTruthy()
  })
  it('says "No NDR incident" without implying safety', async () => {
    mount(); expect((await screen.findByTestId('ndr-none')).textContent).toMatch(/No NDR incident/); expect(screen.getByText(/not the same as safe/)).toBeTruthy()
  })
  it('refresh asks the backend to refresh and shows the new answer', async () => {
    mount(); await screen.findByTestId('abuse-score')
    intel = { ...intel, reputation: rep({ data: { ...DATA, abuse_confidence_score: 95 }, source: 'live' }) }
    fireEvent.click(screen.getByText('Refresh'))
    await waitFor(() => expect(calls.some((c) => c.body?.refresh === true)).toBe(true)); await waitFor(() => expect(screen.getByTestId('abuse-score').textContent).toBe('95'))
  })
  it('a load failure says nothing about the address', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: { kind: 'internal', message: 'boom' } }), { status: 500 })))
    mount(); expect(await screen.findByRole('alert')).toBeTruthy(); expect(screen.getByText(/says nothing about the address/)).toBeTruthy()
  })
})

describe('helpers', () => {
  it('lookup state tones: only ok is good; failures warn; none says safe', () => { expect(statusTone('ok')).toBe('ok'); expect(statusTone('lookup_failed')).toBe('bad'); expect(statusTone('stale')).toBe('warn'); expect(statusTone('not_checked')).toBe('neutral') })
  it('score tone draws attention only for high scores', () => { expect(scoreTone(0)).toBe('neutral'); expect(scoreTone(30)).toBe('warn'); expect(scoreTone(90)).toBe('bad') })
  it('age text', () => { expect(ageText(30)).toBe('just now'); expect(ageText(600)).toBe('10 min ago'); expect(ageText(7200)).toBe('2 h ago'); expect(ageText(3 * 86_400)).toBe('3 days ago'); expect(ageText(null)).toBe('Unknown') })
  it('compact summary never reads as clean', () => { expect(repSummary(null)).toBe('Not checked'); expect(repSummary({ status: 'lookup_failed', data: null })).toBe('Lookup failed'); expect(repSummary({ status: 'stale', data: DATA as any })).toBe('AbuseIPDB 87/100 (stale)') })
})
