import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, beforeEach, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (these tests TRUNCATE the notification tables). Set NDR_TEST_PG=1 plus PGHOST/PGPORT/PGUSER/PGDATABASE.
// SYNTHETIC data only: alerts and jobs here are fixtures, never read from or written to ClickHouse.
if (process.env.NDR_TEST_PG !== '1') { console.log('notify pg tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

const { init, pool, run, get, all } = await import('../auth/db.ts')
const store = await import('./store.ts')
const svc = await import('./service.ts')
const api = await import('./api.ts')
const { buildPayload } = await import('./payload.ts')
const { DEFAULT_SETTINGS } = await import('./policy.ts')
const { resetLimits } = await import('../auth/rateLimit.ts')

const sum = (id: string, over: Record<string, unknown> = {}) => ({
  detection_id: id, category: 'outbound_volume_anomaly', severity: 'high', risk_score: 70, direction: 'outbound', src_ip: '10.1.2.3', dst_ip: '', asset: '10.1.2.3', first_seen: Math.floor(Date.now() / 1000) - 60,
  last_seen: Math.floor(Date.now() / 1000), observations: 1, observed: { out_up: 9e8 }, baseline: {}, evidence: ['synthetic test evidence'], severity_reason: 'test', model: null, algorithms: ['rule'], rule_id: 'r', investigation_id: 'inv-test-1', related_count: 0, ...over,
}) as any
const ctxAdmin = { user: 'admin', permissions: new Set(['alerts.view', 'alert.acknowledge', 'alert.false_positive', 'alert.escalate', 'settings.view', 'settings.edit']) }
const ctxViewer = { user: 'viewer', permissions: new Set(['alerts.view']) }

let srv: http.Server, port = 0, mode = 'ok'; const received: string[] = []
before(async () => {
  await init(); await store.initNotify()
  process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'
  srv = http.createServer((req, res) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { received.push(b); res.writeHead(mode === 'ok' ? 200 : 503); res.end(mode === 'ok' ? '{}' : 'down') }) })
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r)); port = (srv.address() as any).port
  process.env.NOTIFY_WEBHOOK_URL = `http://127.0.0.1:${port}/hook`; process.env.NOTIFY_SLACK_WEBHOOK_URL = `http://127.0.0.1:${port}/slack`
})
after(async () => { srv.close(); await pool.end() })
beforeEach(async () => {
  await run('TRUNCATE ml_alerts, ml_alert_events, notif_outbox, notif_attempts, ml_feedback_queue, ml_command_queue, ml_sync RESTART IDENTITY CASCADE')
  await run("UPDATE notif_channels SET enabled = FALSE, min_severity = 'high'"); await store.saveSettings(structuredClone(DEFAULT_SETTINGS), 'test')
  received.length = 0; mode = 'ok'; resetLimits()
})
const enableWebhook = () => run("UPDATE notif_channels SET enabled = TRUE WHERE id = 'webhook'")

describe('alerts', () => {
  it('creates once, updates on repeats, flags severity increases, and reopens a resolved alert that recurs', async () => {
    const a = await store.upsertAlert(sum('alert-aaaa1'), false); assert.equal(a.created, true); assert.equal(a.row.status, 'new')
    const b = await store.upsertAlert(sum('alert-aaaa1', { observations: 3 }), false); assert.equal(b.created, false); assert.equal(b.row.observations, 3); assert.equal(b.severityUp, false)
    const c = await store.upsertAlert(sum('alert-aaaa1', { severity: 'critical' }), false); assert.equal(c.severityUp, true)
    assert.equal((await get<{ n: number }>('SELECT count(*) AS n FROM ml_alerts'))!.n, 1)
    await store.setStatus('alert-aaaa1', 'resolved', 'analyst', 'handled')
    await new Promise((r) => setTimeout(r, 1100))
    const d = await store.upsertAlert(sum('alert-aaaa1', { last_seen: Math.floor(Date.now() / 1000) + 5 }), false); assert.equal(d.reopened, true); assert.equal(d.row.status, 'new')
  })
  it('a false positive is not reopened by the engine', async () => {
    await store.upsertAlert(sum('alert-fp-001'), false); await store.setStatus('alert-fp-001', 'false_positive', 'analyst', 'known scanner')
    await new Promise((r) => setTimeout(r, 1100))
    const r = await store.upsertAlert(sum('alert-fp-001', { last_seen: Math.floor(Date.now() / 1000) + 5 }), false); assert.equal(r.row.status, 'false_positive')
  })
})

describe('outbox', () => {
  const job = (k: string) => ({ dedupe: k, kind: 'alert' as const, alertId: 'alert-aaaa1', channel: 'webhook', severity: 'high', payload: buildPayload(sum('alert-aaaa1'), 'https://x.test') })
  it('the same dedupe key can be enqueued only once', async () => {
    assert.equal(await store.enqueue([job('k1'), job('k1'), job('k2')], 6), 2)
    assert.equal(await store.enqueue([job('k1')], 6), 0)
  })
  it('two workers claiming concurrently never receive the same job; an expired lease is claimed again', async () => {
    await store.enqueue(Array.from({ length: 10 }, (_, i) => job(`c${i}`)), 6)
    const [a, b] = await Promise.all([store.claim(6, 60), store.claim(6, 60)])
    const ids = [...a, ...b].map((j) => j.id)
    assert.equal(ids.length, 10); assert.equal(new Set(ids).size, 10)
    assert.equal((await store.claim(5, 60)).length, 0)                                    // all leased
    await run("UPDATE notif_outbox SET locked_until = 0 WHERE id = ?", ids[0])            // a worker died mid-send
    const again = await store.claim(5, 60); assert.deepEqual(again.map((j) => j.id), [ids[0]]); assert.equal(again[0].attempts, 2)
  })
  it('failures back off, then become dead after the last attempt', async () => {
    await store.enqueue([{ ...job('f1') }], 2)
    const [j1] = await store.claim(1, 60)
    assert.equal(await store.markFailed(j1, 'boom', DEFAULT_SETTINGS.delivery), 'retry')
    const row = (await get<any>('SELECT status, next_attempt_at FROM notif_outbox WHERE id = ?', j1.id))!; assert.equal(row.status, 'pending'); assert.ok(row.next_attempt_at > Math.floor(Date.now() / 1000))
    await run('UPDATE notif_outbox SET next_attempt_at = 0'); const [j2] = await store.claim(1, 60)
    assert.equal(await store.markFailed(j2, 'boom2', DEFAULT_SETTINGS.delivery), 'dead')
    assert.equal(await store.requeueDead(j2.id), true); assert.equal((await get<any>('SELECT status, attempts FROM notif_outbox WHERE id = ?', j2.id))!.status, 'pending')
  })
  it('acknowledging an alert cancels its pending notifications', async () => {
    await store.upsertAlert(sum('alert-aaaa1'), false); await store.enqueue([job('x1')], 6)
    await store.setStatus('alert-aaaa1', 'acknowledged', 'analyst', '')
    assert.equal((await get<any>("SELECT status FROM notif_outbox WHERE dedupe_key = 'x1'"))!.status, 'cancelled')
  })
})

describe('delivery worker', () => {
  const queue = async (id = 'alert-dlv-01', sev = 'high') => {
    const s = sum(id, { severity: sev }); const { row } = await store.upsertAlert(s, false)
    await store.enqueue([{ dedupe: `a:${id}:webhook:${sev}`, kind: 'alert', alertId: id, channel: 'webhook', severity: sev, payload: buildPayload(s, 'https://ndr.test') }], 3)
    return row
  }
  it('marks a job sent only after the provider confirms, and records the attempt', async () => {
    await enableWebhook(); await queue()
    assert.equal(await svc.deliveryTick(), 1)
    const o = (await get<any>('SELECT status, attempts, sent_at FROM notif_outbox'))!; assert.equal(o.status, 'sent'); assert.ok(o.sent_at)
    assert.equal(JSON.parse(received[0]).alert_id, 'alert-dlv-01')
    assert.equal((await all<any>('SELECT ok FROM notif_attempts')).length, 1)
  })
  it('never reports success when the provider fails: retries, then dead, flags the alert, and falls back to another channel once', async () => {
    await enableWebhook(); await run("UPDATE notif_channels SET enabled = TRUE WHERE id = 'slack'")
    await queue()
    for (let i = 0; i < 3; i++) { await run("UPDATE notif_outbox SET next_attempt_at = 0 WHERE status = 'pending' AND channel_id = 'webhook'"); mode = 'down'; await svc.deliveryTick() }
    const o = (await get<any>("SELECT status, attempts, last_error FROM notif_outbox WHERE channel_id = 'webhook'"))!
    assert.equal(o.status, 'dead'); assert.equal(o.attempts, 3); assert.match(o.last_error, /503/)
    assert.equal((await get<any>('SELECT delivery_failed FROM ml_alerts'))!.delivery_failed, true)
    const fb = await all<any>("SELECT channel_id, kind FROM notif_outbox WHERE dedupe_key LIKE 'fb:%'"); assert.deepEqual(fb.map((r: any) => r.channel_id), ['slack'])
    assert.equal((await all<any>('SELECT ok FROM notif_attempts WHERE ok')).length, 0)
  })
  it('cancels a job whose alert was acknowledged or whose channel was disabled before sending', async () => {
    await enableWebhook(); await queue('alert-ack-01'); await run("UPDATE ml_alerts SET status = 'acknowledged'")
    await svc.deliveryTick(); assert.equal((await get<any>('SELECT status FROM notif_outbox'))!.status, 'cancelled'); assert.equal(received.length, 0)
    await run('TRUNCATE ml_alerts, notif_outbox CASCADE'); await queue('alert-dis-01'); await run("UPDATE notif_channels SET enabled = FALSE WHERE id = 'webhook'")
    await svc.deliveryTick(); assert.equal((await get<any>('SELECT status FROM notif_outbox'))!.status, 'cancelled')
  })
  it('escalates an unacknowledged critical alert once, and not at all after acknowledgement', async () => {
    await enableWebhook(); const row = await queue('alert-esc-01', 'critical')
    await run('UPDATE ml_alerts SET first_notified_at = ? WHERE id = ?', Math.floor(Date.now() / 1000) - 16 * 60, row.id)
    await svc.escalationTick(); await svc.escalationTick()
    assert.equal((await all<any>("SELECT 1 FROM notif_outbox WHERE kind = 'escalation'")).length, 1)
    await store.setStatus('alert-esc-01', 'acknowledged', 'a', ''); await run("UPDATE ml_alerts SET escalated = FALSE WHERE id = 'alert-esc-01'")
    await svc.escalationTick(); assert.equal((await all<any>("SELECT 1 FROM notif_outbox WHERE kind = 'escalation'")).length, 1)
  })
  it('a digest groups medium alerts into one job per channel and is not repeated', async () => {
    await enableWebhook()
    for (const i of [1, 2, 3]) await store.upsertAlert(sum(`alert-dig-0${i}`, { severity: 'medium' }), false)
    await run("UPDATE notif_channels SET min_severity = 'medium'")
    await store.setSync('digest:webhook', String(Math.floor(Date.now() / 1000) - 3 * 3600))
    await svc.digestTick(); await svc.digestTick()
    const jobs = await all<any>("SELECT payload FROM notif_outbox WHERE kind = 'digest'"); assert.equal(jobs.length, 1); assert.equal(jobs[0].payload.total, 3)
  })
  it('summaryOf maps a stored detection row without inventing fields', () => {
    const s = svc.summaryOf({ detection_id: 'd1', category: 'port_scan', severity: 'high', risk_score: 66.6, src_ip: '203.0.113.9', dst_ip: '', asset: '', first_seen: '2026-10-11 10:00:00.000', last_seen: '2026-10-11 10:05:00.000', observations: 2,
      observed: JSON.stringify({ direction: 'inbound', peak: { src_dports: 120 } }), baseline: '{}', evidence: JSON.stringify(['a']), score_components: JSON.stringify({ severity_reason: 'r', algorithms: ['rule'] }), model_name: '', model_version: '', algorithm: 'rule', rule_id: 'port_scan', investigation_id: 'i' }, 4)
    assert.equal(s.direction, 'inbound'); assert.equal(s.first_seen, Date.parse('2026-10-11T10:00:00Z') / 1000); assert.equal(s.model, null); assert.equal(s.related_count, 4); assert.equal(s.hostname, undefined)
  })
})

describe('API handlers', () => {
  it('enforces permissions, requires a reason for a false positive, and queues scoped feedback', async () => {
    await store.upsertAlert(sum('alert-api-01'), false)
    await assert.rejects(api.alertAct({ id: 'alert-api-01', action: 'acknowledge' }, ctxViewer as any), /permission/)
    await assert.rejects(api.alertAct({ id: 'alert-api-01', action: 'false_positive' }, ctxAdmin as any), /reason/)
    await assert.rejects(api.alertAct({ id: 'alert-api-01', action: 'nope' }, ctxAdmin as any), /unknown action/)
    await api.alertAct({ id: 'alert-api-01', action: 'false_positive', comment: 'known vulnerability scanner', expires_days: 7 }, ctxAdmin as any)
    const fb = (await get<any>('SELECT * FROM ml_feedback_queue'))!
    assert.equal(fb.action, 'false_positive'); assert.equal(fb.scope.category, 'outbound_volume_anomaly'); assert.equal(fb.scope.entity, '10.1.2.3'); assert.equal(fb.scope.expires_days, 7); assert.ok(fb.expires_at > Math.floor(Date.now() / 1000))
    assert.equal((await get<any>('SELECT status FROM ml_alerts'))!.status, 'false_positive')
    assert.ok(Number((await get<any>("SELECT count(*) AS n FROM audit_events WHERE event_type = 'ML_ALERT_STATUS'"))!.n) >= 1)
  })
  it('settings: viewers cannot edit, unconfigured channels cannot be enabled, secrets are never returned', async () => {
    await assert.rejects(api.notifySettingsUpdate({ channels: [] }, ctxViewer as any), /permission/)
    delete process.env.NOTIFY_TEAMS_WEBHOOK_URL
    await assert.rejects(api.notifySettingsUpdate({ channels: [{ id: 'teams', enabled: true }] }, ctxAdmin as any), /secret is not configured/)
    const r: any = await api.notifySettings({}, ctxAdmin as any)
    const text = JSON.stringify(r.data); assert.ok(!text.includes(String(port) + '/hook') && !text.includes('127.0.0.1')); assert.equal(r.data.channels.find((c: any) => c.id === 'webhook').configured, true)
    await api.notifySettingsUpdate({ channels: [{ id: 'webhook', enabled: true, min_severity: 'critical' }], settings: { ...DEFAULT_SETTINGS, throttle: { max_immediate_per_channel_per_hour: 5 } } }, ctxAdmin as any)
    assert.equal((await get<any>("SELECT enabled, min_severity FROM notif_channels WHERE id = 'webhook'"))!.min_severity, 'critical'); assert.equal((await store.getSettings()).throttle.max_immediate_per_channel_per_hour, 5)
    await assert.rejects(api.notifySettingsUpdate({ settings: { routing: { high: { mode: 'bogus', channels: [] } } } }, ctxAdmin as any), /mode|missing/)
  })
  it('test messages are admin-only, rate limited, labelled as tests, and queued rather than reported delivered', async () => {
    await assert.rejects(api.notifyTest({ channel: 'webhook' }, ctxViewer as any), /permission/)
    const r: any = await api.notifyTest({ channel: 'webhook' }, ctxAdmin as any); assert.equal(r.data.queued, true)
    assert.equal((await get<any>("SELECT payload->>'test' AS t FROM notif_outbox"))!.t, 'true')
    await api.notifyTest({ channel: 'webhook' }, ctxAdmin as any); await api.notifyTest({ channel: 'webhook' }, ctxAdmin as any)
    await assert.rejects(api.notifyTest({ channel: 'webhook' }, ctxAdmin as any), /Too many/)
    await run("UPDATE notif_channels SET enabled = FALSE WHERE id = 'webhook'")            // a test is sent even to a disabled channel, by explicit request
    assert.equal(await svc.deliveryTick(), 3); assert.ok(received.length >= 1 && JSON.parse(received[0]).test === true)
  })
  it('alert list and detail validate input and return lifecycle, events and deliveries', async () => {
    await store.upsertAlert(sum('alert-lst-01'), false); await store.upsertAlert(sum('alert-lst-02', { severity: 'low', risk_score: 20 }), false)
    const l: any = await api.alertsList({ status: ['new'], severity: ['high'] }, ctxViewer as any); assert.equal(l.data.total, 1); assert.equal(l.data.rows[0].id, 'alert-lst-01')
    await assert.rejects(api.alertsList({ status: ['bogus'] }, ctxViewer as any), /invalid status/)
    await assert.rejects(api.alertGet({ id: "x'; drop" }, ctxViewer as any), /invalid id/)
    const g: any = await api.alertGet({ id: 'alert-lst-01' }, ctxViewer as any); assert.equal(g.data.alert.id, 'alert-lst-01'); assert.ok(g.data.events.length >= 1)
  })
  it('retrain requests are admin-only and rate limited', async () => {
    await assert.rejects(api.mlRetrain({}, ctxViewer as any), /permission/)
    await api.mlRetrain({}, ctxAdmin as any); assert.equal((await all<any>('SELECT 1 FROM ml_command_queue')).length, 1)
    await assert.rejects(api.mlRetrain({}, ctxAdmin as any), /recently/)
  })
  it('rollback requests are admin-only, validated, audited, queued (never executed by the API) and rate limited', async () => {
    const ok = { model: 'attack_classifier', version: '20261018T101010Z-0123abcd', reason: 'false positives after retrain' }
    await assert.rejects(api.mlRollback(ok, ctxViewer as any), /permission/)
    for (const bad of [{ ...ok, model: "asset_out'; DROP" }, { ...ok, model: 'unknown' }, { ...ok, version: '../../etc' }, { ...ok, reason: 'x' }]) await assert.rejects(api.mlRollback(bad, ctxAdmin as any), /invalid|reason/)
    await run('DELETE FROM ml_command_queue')
    const r: any = await api.mlRollback(ok, ctxAdmin as any); assert.equal(r.data.requested, true)
    const q = await all<any>("SELECT command, params FROM ml_command_queue WHERE command = 'rollback'")
    assert.equal(q.length, 1); assert.deepEqual(q[0].params, { model: 'attack_classifier', version: '20261018T101010Z-0123abcd', reason: 'false positives after retrain' })
    await api.mlRollback({ model: 'asset_out_cluster', reason: 'cluster model noisy' }, ctxAdmin as any)
    await api.mlRollback({ model: 'asset_out', reason: 'third request here' }, ctxAdmin as any)           // 3 per 10 minutes are allowed
    await assert.rejects(api.mlRollback({ model: 'asset_in', reason: 'fourth request here' }, ctxAdmin as any), /Too many/)
  })
})
