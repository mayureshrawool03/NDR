// SYNTHETIC responses only: `fetch` is replaced by an in-memory router, nothing talks to a real backend.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthProvider } from '@/lib/auth'
import MlModels from './MlModels'

let routes: Record<string, (b: any) => unknown> = {}; let calls: Array<{ path: string; body: any }> = []
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const ME = (perms: string[]) => ({ data: { user: { login_id: 'alice', full_name: 'Alice', email: 'a@x.test', role: 'admin' }, permissions: perms, csrf_token: 't', password_change_required: false } })
const HEALTH = (extra: object = {}) => reply({ available: true, tables_present: [], traffic_latest: 1_700_000_000, watermark: 1_700_000_000, processing_lag_sec: 60, last_successful_scoring: 1_700_000_000, last_baseline: null, last_training: null, history_from: null,
  recent_runs: [], recent_failures: 0, detections_per_day: [], feedback_30d: [], models: [], drift: null, degraded: null, supervised: { last_attempt: null, last_success: null }, rollbacks: [], ...extra })
const MODELS = reply({ available: true, rows: [{ model_name: 'attack_classifier', version: '20261018T101010Z-0123abcd', status: 'active', n_samples: 200, trained_from: 1, trained_to: 2, metrics: {}, reason: '' }] })
beforeEach(() => {
  calls = []; routes = {}
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    const body = init?.body ? JSON.parse(String(init.body)) : undefined
    calls.push({ path, body })
    const h = routes[path]
    return h ? new Response(JSON.stringify(h(body)), { status: 200 }) : new Response(JSON.stringify({ error: { kind: 'not_found', message: `no route ${path}` } }), { status: 404 })
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })
const show = (perms: string[]) => {
  routes['/api/auth/me'] = () => ME(perms)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}><MemoryRouter><AuthProvider><MlModels /></AuthProvider></MemoryRouter></QueryClientProvider>)
}

describe('model health: supervised classifier and rollback', () => {
  it('says plainly that no supervised classifier exists before the first attempt', async () => {
    routes['/api/v4/ml/health'] = () => HEALTH(); routes['/api/v4/ml/models'] = () => MODELS
    show(['detection.view'])
    expect(await screen.findByText(/No training attempt has run yet/)).toBeTruthy()
  })
  it('shows the refusal reason when there are too few labels', async () => {
    routes['/api/v4/ml/health'] = () => HEALTH({ supervised: { last_success: null, last_attempt: { at: 1_700_000_000, status: 'insufficient_labels', reason: '12 reviewed labels, need 120; no supervised model is trained' } } }); routes['/api/v4/ml/models'] = () => MODELS
    show(['detection.view'])
    expect(await screen.findByText(/12 reviewed labels, need 120/)).toBeTruthy()
  })
  it('offers rollback only with settings.edit, requires a reason, and posts the model', async () => {
    routes['/api/v4/ml/health'] = () => HEALTH(); routes['/api/v4/ml/models'] = () => MODELS; routes['/api/v4/ml/rollback'] = () => reply({ requested: true })
    const { unmount } = show(['detection.view'])
    await screen.findByText(/No training attempt/)
    expect(screen.queryByText('Roll back')).toBeNull()
    unmount()
    const p = vi.spyOn(window, 'prompt').mockReturnValueOnce('x').mockReturnValueOnce('classifier regressed after retrain')
    show(['detection.view', 'settings.edit'])
    const b = await screen.findByText('Roll back')
    fireEvent.click(b)
    expect(calls.some((c) => c.path === '/api/v4/ml/rollback')).toBe(false)           // reason too short: nothing sent
    fireEvent.click(b)
    await waitFor(() => expect(calls.find((c) => c.path === '/api/v4/ml/rollback')?.body).toEqual({ model: 'attack_classifier', reason: 'classifier regressed after retrain' }))
    p.mockRestore()
  })
  it('lists rollback outcomes, including refusals', async () => {
    routes['/api/v4/ml/health'] = () => HEALTH({ rollbacks: [{ at: 1_700_000_100, status: 'refused', model: 'asset_out', reason: 'no verified retired model to roll back to for asset_out', actor: 'alice' }] }); routes['/api/v4/ml/models'] = () => MODELS
    show(['detection.view'])
    expect(await screen.findByText(/no verified retired model/)).toBeTruthy()
  })
})

describe('model health: telemetry sources', () => {
  it('shows which application-layer sources are ingested and why one is not usable', async () => {
    routes['/api/v4/ml/health'] = () => HEALTH({ telemetry: { http: { status: 'enabled', table: 'http_logs', missing: [] }, dns: { status: 'not_configured', table: '', missing: [] }, auth: { status: 'missing_columns', table: 'auth_logs', missing: ['outcome'] } } }); routes['/api/v4/ml/models'] = () => MODELS
    show(['detection.view'])
    expect(await screen.findByText('enabled')).toBeTruthy()
    expect(screen.getByText('not ingested')).toBeTruthy()
    expect(screen.getByText('missing columns').getAttribute('title')).toContain('outcome')
  })
  it('says "not reported yet" instead of implying coverage when the worker has not reported', async () => {
    routes['/api/v4/ml/health'] = () => HEALTH(); routes['/api/v4/ml/models'] = () => MODELS
    show(['detection.view'])
    expect((await screen.findAllByText('not reported yet')).length).toBe(3)
  })
})
