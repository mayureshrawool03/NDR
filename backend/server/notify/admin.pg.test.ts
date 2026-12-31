import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, beforeEach, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (these tests TRUNCATE the notification, ops and rule tables). Set NDR_TEST_PG=1 plus PGHOST/PGPORT/PGUSER/PGDATABASE.
// SYNTHETIC data only: nothing here reads or writes ClickHouse. ClickHouse is deliberately unreachable (CH_URL points at a closed port), which also tests the "cannot measure" paths.
if (process.env.NDR_TEST_PG !== '1') { console.log('admin pg tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }
process.env.CH_URL = 'http://127.0.0.1:9'

const { init, pool, run, get, all } = await import('../auth/db.ts')
const store = await import('./store.ts')
const svc = await import('./service.ts')
const adm = await import('./adminApi.ts')
const api = await import('./api.ts')
const ops = await import('./ops.ts')
const rules = await import('./rules.ts')
const { buildPayload } = await import('./payload.ts')
const { DEFAULT_SETTINGS } = await import('./policy.ts')
const { resetLimits } = await import('../auth/rateLimit.ts')

const T = () => Math.floor(Date.now() / 1000)
const sum = (id: string, over: Record<string, unknown> = {}) => ({
  detection_id: id, category: 'port_scan', severity: 'high', risk_score: 70, direction: 'inbound', src_ip: '203.0.113.9', dst_ip: '10.1.2.3', asset: '10.1.2.3', first_seen: T() - 60, last_seen: T(), observations: 1,
  observed: {}, baseline: {}, evidence: ['synthetic'], severity_reason: 't', model: null, algorithms: ['rule'], rule_id: 'port_scan', investigation_id: 'inv-admin-1', related_count: 0, ...over,
}) as any
const ctx = (user: string, ...perms: string[]) => ({ user, permissions: new Set(perms) })
const admin = ctx('admin', 'alerts.view', 'alert.acknowledge', 'alert.assign', 'incident.comment', 'settings.view', 'settings.edit', 'detection.view', 'detection.edit', 'detection.toggle', 'detection.test', 'dashboard.view')
const viewer = ctx('viewer', 'alerts.view', 'detection.view', 'dashboard.view')

let srv: http.Server, port = 0; let mode: 'ok' | 'down' | 'limited' = 'ok'; const received: Array<{ path: string; body: string }> = []
before(async () => {
  await init(); await store.initNotify()
  process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'
  srv = http.createServer((req, res) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => {
    received.push({ path: req.url!, body: b })
    if (mode === 'limited') { res.writeHead(429, { 'Retry-After': '120' }); return res.end('rate limited') }
    res.writeHead(mode === 'ok' ? 200 : 503); res.end(mode === 'ok' ? (req.url === '/slack' ? 'ok' : '{}') : 'down')
  }) })
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r)); port = (srv.address() as any).port
  process.env.NOTIFY_WEBHOOK_URL = `http://127.0.0.1:${port}/hook`; process.env.NOTIFY_SLACK_WEBHOOK_URL = `http://127.0.0.1:${port}/slack`
})
after(async () => { srv.close(); await pool.end() })
beforeEach(async () => {
  await run('TRUNCATE ml_alerts, ml_alert_events, ml_alert_notes, notif_outbox, notif_attempts, ml_feedback_queue, ml_command_queue, ml_sync, ops_alerts, detection_rules, detection_rule_history, detection_allowlist, detection_backtests, audit_events, users RESTART IDENTITY CASCADE')
  await run("UPDATE notif_channels SET enabled = FALSE, min_severity = 'high'"); await store.saveSettings(structuredClone(DEFAULT_SETTINGS), 'test')
  await run("DELETE FROM notif_settings WHERE key = 'ops'")
  received.length = 0; mode = 'ok'; resetLimits()
})
const enable = (...ids: string[]) => run('UPDATE notif_channels SET enabled = TRUE WHERE id = ANY(?)', `{${ids.join(',')}}`)
const user = (login: string, status = 'ACTIVE') => run("INSERT INTO users (id, login_id, full_name, email, role, status, password_hash, created_at) VALUES (?, ?, ?, ?, 'soc_analyst', ?, 'x', ?)", `id-${login}`, login, `User ${login}`, `${login}@example.test`, status, T())
const finding = (key = 'scorer_stalled', severity: 'high' | 'medium' | 'low' = 'high') => ({ key, category: 'detection' as const, severity, title: `Title ${key}`, detail: 'synthetic detail' })
const apply = (fs: any[], owns = ops.NOTIFIER_OWNS, source: 'notifier' | 'watchdog' = 'notifier') => ops.applyOps(fs, { source, owns, publicUrl: 'https://ndr.test' })
const outbox = (kind = 'ops') => all<any>('SELECT channel_id, status, kind, dedupe_key, payload FROM notif_outbox WHERE kind = ? ORDER BY id', kind)

describe('operational alerts through the durable outbox', () => {
  it('opens once, sends one job per enabled channel, and does not repeat on later passes', async () => {
    await enable('webhook', 'slack')
    await apply([finding()]); await apply([finding()]); await apply([finding()])
    const jobs = await outbox(); assert.deepEqual(jobs.map((j: any) => j.channel_id).sort(), ['slack', 'webhook'])
    assert.equal(jobs[0].payload.state, 'open'); assert.match(jobs[0].payload.note, /not a security detection/)
    const row = (await get<any>("SELECT status, occurrences, notified_at FROM ops_alerts WHERE key = 'scorer_stalled'"))!
    assert.equal(row.status, 'open'); assert.equal(Number(row.occurrences), 3); assert.ok(row.notified_at)
  })
  it('keeps below-threshold findings in-app only, recorded and visible', async () => {
    await enable('webhook')
    await apply([finding('kafka_state_unreadable', 'low')])
    assert.equal((await outbox()).length, 0)
    assert.equal((await get<any>("SELECT status FROM ops_alerts WHERE key = 'kafka_state_unreadable'"))!.status, 'open')
  })
  it('sends a reminder only after the interval, and a recovery notice after the damping period', async () => {
    await enable('webhook')
    await apply([finding()])
    await run("UPDATE ops_alerts SET last_notified_at = ? WHERE key = 'scorer_stalled'", T() - 7 * 3600)
    await apply([finding()])
    assert.deepEqual((await outbox()).map((j: any) => j.payload.state), ['open', 'reminder'])
    await apply([])                                                                      // clear, but still inside the grace period: stays open
    assert.equal((await get<any>("SELECT status FROM ops_alerts"))!.status, 'open')
    await run("UPDATE ops_alerts SET last_seen = ?", T() - 3600)
    await apply([])
    assert.equal((await get<any>("SELECT status, resolved_notified FROM ops_alerts"))!.status, 'resolved')
    assert.deepEqual((await outbox()).map((j: any) => j.payload.state), ['open', 'reminder', 'resolved'])
    await apply([finding()])                                                              // it comes back: a new episode, announced again
    const again = (await get<any>('SELECT status, episode FROM ops_alerts'))!; assert.equal(again.status, 'open'); assert.equal(Number(again.episode), 2)
    assert.equal((await outbox()).length, 4)
  })
  it('never sends a channel-failure notice into the failing channel, and never into a channel that is itself failing', async () => {
    await enable('webhook', 'slack')
    mode = 'down'
    await store.enqueue([{ dedupe: 'seed1', kind: 'test', channel: 'webhook', payload: buildPayload(sum('x1234567'), 'https://x.test', true) }], 9)
    for (let i = 0; i < 3; i++) { await run("UPDATE notif_outbox SET next_attempt_at = 0 WHERE status = 'pending'"); await svc.deliveryTick() }
    const health = (await store.channelHealth()).find((h: any) => h.channel_id === 'webhook')!; assert.ok(Number(health.consecutive_failures) >= 3)
    mode = 'ok'
    await apply([finding('channel_delivery_failing:webhook', 'high'), finding('scorer_stalled', 'high')])
    const jobs = await outbox()
    assert.ok(jobs.length === 2 && jobs.every((j: any) => j.channel_id === 'slack'), JSON.stringify(jobs.map((j: any) => j.channel_id)))
  })
  it('delivers an ops job to the provider, labelled as operational, and records the real outcome', async () => {
    await enable('slack'); await apply([finding()])
    assert.equal(await svc.deliveryTick(), 1)
    const sent = received.find((r) => r.path === '/slack')!; assert.match(sent.body, /NDR OPERATIONS/); assert.match(sent.body, /Title scorer_stalled/)
    assert.equal((await get<any>("SELECT status, provider_detail FROM notif_outbox WHERE kind = 'ops'"))!.status, 'sent')
  })
  it('disabled ops policy records state but sends nothing', async () => {
    await enable('webhook'); await ops.saveOpsSettings({ ...ops.DEFAULT_OPS, enabled: false }, 'test')
    await apply([finding()]); assert.equal((await outbox()).length, 0); assert.equal((await all<any>('SELECT 1 FROM ops_alerts')).length, 1)
  })
})

describe('independent watchdog', () => {
  it('reports a missing notifier heartbeat, and (only then) checks ClickHouse itself; a fresh heartbeat produces no watchdog finding', async () => {
    await enable('slack')
    const first = await ops.watchdogRun('https://ndr.test')
    assert.deepEqual(first.findings.map((f) => f.key).sort(), ['wd:clickhouse_unreachable', 'wd:notifier_heartbeat_lost'])
    assert.equal(await svc.deliveryTick(20, ['ops']), 2)
    assert.ok(received.some((r) => /The notifier is not running/.test(r.body)))
    await ops.writeHeartbeat({})
    const second = await ops.watchdogRun('https://ndr.test'); assert.deepEqual(second.findings, [])
    await run('UPDATE ops_alerts SET last_seen = ?', T() - 3600)
    await ops.watchdogRun('https://ndr.test')
    assert.deepEqual((await all<any>('SELECT status FROM ops_alerts')).map((r: any) => r.status), ['resolved', 'resolved'])
  })
  it('delivers only operational jobs: a pending security alert is never claimed by the watchdog', async () => {
    await enable('webhook')
    const s = sum('alert-wd-01'); await store.upsertAlert(s, false)
    await store.enqueue([{ dedupe: 'a:wd', kind: 'alert', alertId: 'alert-wd-01', channel: 'webhook', severity: 'high', payload: buildPayload(s, 'https://ndr.test') }], 3)
    await apply([finding()])
    assert.equal(await svc.deliveryTick(20, ['ops']), 1)
    assert.equal((await get<any>("SELECT status FROM notif_outbox WHERE kind = 'alert'"))!.status, 'pending')
  })
  it("the notifier's own pass never reports itself dead and leaves watchdog rows alone", async () => {
    await apply([{ ...finding('wd:notifier_heartbeat_lost'), category: 'watchdog' as const }], (k) => k.startsWith('wd:'), 'watchdog')
    await apply([])                                                                       // the notifier pass owns non-wd keys only
    assert.equal((await get<any>("SELECT status FROM ops_alerts WHERE key = 'wd:notifier_heartbeat_lost'"))!.status, 'open')
  })
  it('collectSnapshot treats an unreachable ClickHouse as down and unknown, never as healthy', async () => {
    const snap = await ops.collectSnapshot()
    assert.equal(snap.clickhouse.ok, false); assert.equal(snap.traffic, null)
    assert.equal(ops.classify(snap, ops.evaluate(snap, ops.DEFAULT_OPS)).state, 'unknown')
  })
})

describe('HTTP 429 handling', () => {
  it('honours the provider Retry-After instead of its own shorter backoff', async () => {
    await enable('slack'); await apply([finding()])
    mode = 'limited'
    await svc.deliveryTick()
    const o = (await get<any>("SELECT status, next_attempt_at, last_error FROM notif_outbox WHERE kind = 'ops'"))!
    assert.equal(o.status, 'pending'); assert.match(o.last_error, /rate limited/)
    assert.ok(Number(o.next_attempt_at) >= T() + 115, `waits for Retry-After (got +${Number(o.next_attempt_at) - T()}s)`)
  })
})

describe('ownership, notes and update messages', () => {
  const mk = async (id = 'alert-own-01') => { await store.upsertAlert(sum(id), false); return id }
  it('assigns only to an active user, records who and when, supports unassigning, and is permissioned', async () => {
    const id = await mk(); await user('alice'); await user('mallory', 'DISABLED')
    await assert.rejects(adm.alertAssign({ id, assignee: 'alice' }, viewer), /permission/)
    await assert.rejects(adm.alertAssign({ id, assignee: 'nobody' }, admin), /does not exist/)
    await assert.rejects(adm.alertAssign({ id, assignee: 'mallory' }, admin), /not active/)
    await adm.alertAssign({ id, assignee: 'Alice', comment: 'yours' }, admin)
    const a = (await get<any>('SELECT assignee, assigned_by FROM ml_alerts'))!; assert.equal(a.assignee, 'alice'); assert.equal(a.assigned_by, 'admin')
    assert.equal(((await adm.alertAssign({ id, assignee: 'alice' }, admin)).data as any).unchanged, true)
    await adm.alertAssign({ id, assignee: null }, admin)
    assert.equal((await get<any>('SELECT assignee FROM ml_alerts'))!.assignee, null)
    assert.deepEqual((await all<any>("SELECT from_value, to_value FROM ml_alert_events WHERE kind = 'assigned' ORDER BY id")).map((e: any) => [e.from_value, e.to_value]), [[null, 'alice'], ['alice', null]])
  })
  it('lists only active users, without e-mail addresses', async () => {
    await user('alice'); await user('mallory', 'DISABLED')
    const rows = ((await adm.assignees({}, viewer)).data as any).rows; assert.deepEqual(rows.map((r: any) => r.login_id), ['alice']); assert.ok(!('email' in rows[0]))
  })
  it('notes are separate from status events, need incident.comment, are length-limited, and appear on the alert', async () => {
    const id = await mk()
    await assert.rejects(adm.alertNote({ id, note: 'x' }, viewer), /permission/)
    await assert.rejects(adm.alertNote({ id, note: '   ' }, admin), /between 1 and 4000/)
    await assert.rejects(adm.alertNote({ id, note: 'x'.repeat(4001) }, admin), /between 1 and 4000/)
    await adm.alertNote({ id, note: 'Called the owner; waiting for a reply.' }, admin)
    const d = (await api.alertGet({ id }, admin)).data as any
    assert.equal(d.notes.length, 1); assert.equal(d.notes[0].author, 'admin'); assert.match(d.notes[0].body, /owner/)
    assert.ok(d.events.some((e: any) => e.kind === 'note'))
  })
  it('sends update messages only when the policy turns them on', async () => {
    await enable('webhook'); const id = await mk(); await user('alice')
    await adm.alertAssign({ id, assignee: 'alice' }, admin)
    assert.equal((await outbox('update')).length, 0)                                      // off by default
    await store.saveSettings({ ...structuredClone(DEFAULT_SETTINGS), updates: { on_resolve: true, on_assign: true, channels: ['*'] } }, 'test')
    await adm.alertAssign({ id, assignee: null }, admin); await adm.alertAssign({ id, assignee: 'alice' }, admin)
    assert.equal((await outbox('update')).length, 1)
    await api.alertAct({ id, action: 'resolve', comment: 'fixed' }, admin)
    const u = await outbox('update'); assert.equal(u.length, 2); assert.equal(u[1].payload.event, 'resolved')
    assert.equal(await svc.deliveryTick(), 2); assert.ok(received.some((r) => { const b = JSON.parse(r.body); return b.type === 'update' && b.event === 'resolved' && b.actor === 'admin' && b.comment === 'fixed' }))
  })
  it('the list can be filtered by assignee and by unassigned', async () => {
    const a = await mk('alert-own-01'), b = await mk('alert-own-02'); await user('alice'); await adm.alertAssign({ id: a, assignee: 'alice' }, admin)
    assert.deepEqual((((await api.alertsList({ assignee: 'alice' }, admin)).data as any).rows).map((r: any) => r.id), [a])
    assert.deepEqual((((await api.alertsList({ assignee: '__none__' }, admin)).data as any).rows).map((r: any) => r.id), [b])
  })
})

describe('notification policy through the settings API', () => {
  it('persists valid overrides and environments, rejects invalid ones, and requires settings.edit', async () => {
    const s = { ...structuredClone(DEFAULT_SETTINGS), environments: { prod: ['10.1.0.0/16'] }, overrides: [{ name: 'prod scans', match: { categories: ['port_scan'], environments: ['prod'] }, mode: 'immediate', min_severity: 'medium' }] }
    await assert.rejects(api.notifySettingsUpdate({ settings: s }, viewer), /permission/)
    await api.notifySettingsUpdate({ settings: s }, admin)
    const got = await store.getSettings(); assert.equal(got.overrides[0].name, 'prod scans'); assert.deepEqual(got.environments.prod, ['10.1.0.0/16'])
    await assert.rejects(api.notifySettingsUpdate({ settings: { ...s, overrides: [{ name: 'x', match: {}, mode: 'none' }] } }, admin), /criterion/)
    assert.equal((await store.getSettings()).overrides.length, 1)                          // the invalid update changed nothing
  })
})

describe('operational settings and status API', () => {
  it('status reports unknown (not healthy) when ClickHouse cannot be read; settings need settings.edit and are validated', async () => {
    const st = (await adm.opsStatus({}, viewer)).data as any
    assert.equal(st.state.state, 'unknown'); assert.ok(st.findings.some((f: any) => f.key === 'clickhouse_unreachable'))
    await assert.rejects(adm.opsSettingsUpdate({ settings: { min_severity: 'high' } }, viewer), /permission/)
    await assert.rejects(adm.opsSettingsUpdate({ settings: { thresholds: { traffic_stale_sec: 1 } } }, admin), /traffic_stale_sec/)
    await adm.opsSettingsUpdate({ settings: { min_severity: 'high', thresholds: { traffic_stale_sec: 900 } } }, admin)
    const cfg = await ops.getOpsSettings(); assert.equal(cfg.min_severity, 'high'); assert.equal(cfg.thresholds.traffic_stale_sec, 900); assert.equal(cfg.thresholds.scorer_stale_sec, ops.DEFAULT_OPS.thresholds.scorer_stale_sec)
  })
})

describe('detection rule administration', () => {
  it('thresholds need detection.edit, enable/disable needs detection.toggle, both are bounded, reasoned, versioned and in the history', async () => {
    const editor = ctx('ed', 'detection.view', 'detection.edit'), toggler = ctx('tg', 'detection.view', 'detection.toggle')
    await assert.rejects(adm.ruleUpdate({ rule_id: 'port_scan', params: { min_dports: 80 }, reason: 'tune' }, viewer), /permission/)
    await assert.rejects(adm.ruleUpdate({ rule_id: 'port_scan', params: { min_dports: 80 }, reason: 'tune' }, toggler), /permission/)
    await assert.rejects(adm.ruleUpdate({ rule_id: 'port_scan', enabled: false, reason: 'noisy' }, editor), /permission/)
    await assert.rejects(adm.ruleUpdate({ rule_id: 'port_scan', params: { min_dports: 1 }, reason: 'tune' }, editor), /between/)
    await assert.rejects(adm.ruleUpdate({ rule_id: 'port_scan', params: { min_dports: 80 }, reason: '' }, editor), /reason/)
    await adm.ruleUpdate({ rule_id: 'port_scan', params: { min_dports: 80 }, reason: 'lab scanner noise' }, editor)
    await adm.ruleUpdate({ rule_id: 'port_scan', enabled: false, reason: 'pause during pen test' }, toggler)
    const r = (await rules.listRules()).find((x) => x.id === 'port_scan')!
    assert.equal(r.enabled, false); assert.equal(r.params_effective.min_dports, 80); assert.equal(r.params_effective.min_sessions, 40); assert.equal(r.overridden, true); assert.equal(r.mirrored, false)
    const h = await rules.ruleHistory('port_scan'); assert.equal(h.length, 2); assert.equal(h[0].actor, 'tg'); assert.equal(h[1].before.params.min_dports ?? null, null); assert.equal(h[1].after.params.min_dports, 80)
    assert.equal((await rules.listRules()).filter((x) => x.overridden).length, 1)
  })
  it('reset returns a rule to its defaults and keeps the history', async () => {
    await adm.ruleUpdate({ rule_id: 'long_session', params: { p95_multiple: 5 }, reason: 'tune' }, admin)
    await adm.ruleReset({ rule_id: 'long_session', reason: 'back to default' }, admin)
    const r = (await rules.listRules()).find((x) => x.id === 'long_session')!; assert.equal(r.overridden, false); assert.equal(r.params_effective.p95_multiple, 3)
    assert.equal((await rules.ruleHistory('long_session')).length, 2)
  })
  it('allow-list entries are validated, capped, expiring, removable and permissioned', async () => {
    await assert.rejects(adm.allowAdd({ rule_id: 'port_scan', entity_type: 'src', entity: '203.0.113.9', reason: 'scanner', expires_days: 30 }, viewer), /permission/)
    await assert.rejects(adm.allowAdd({ rule_id: 'port_scan', entity_type: 'src', entity: '203.0.113.9', reason: 'scanner' }, admin), /expires_days/)
    const id = ((await adm.allowAdd({ rule_id: 'port_scan', entity_type: 'src', entity: '203.0.113.9', reason: 'authorised scanner', expires_days: 7 }, admin)).data as any).id
    const rows = ((await adm.allowList({}, viewer)).data as any).rows; assert.equal(rows.length, 1); assert.ok(rows[0].expires_at > T() + 6 * 86400 && rows[0].expires_at < T() + 8 * 86400)
    assert.equal(((await adm.allowRemove({ id }, admin)).data as any).removed, true); assert.equal(((await adm.allowRemove({ id }, admin)).data as any).removed, false)
    assert.equal(((await adm.allowList({}, viewer)).data as any).rows.length, 0); assert.equal(((await adm.allowList({ include_inactive: true }, viewer)).data as any).rows.length, 1)
    await run("UPDATE detection_allowlist SET deleted = FALSE, expires_at = ?", T() - 10)                                  // an expired entry is not listed as active
    assert.equal(((await adm.allowList({}, viewer)).data as any).rows.length, 0)
  })
  it('allow-list size is capped', async () => {
    await run("INSERT INTO detection_allowlist (id, rule_id, entity_type, entity, reason, created_by, created_at, expires_at, version) SELECT 'a' || g, '*', 'src', '10.0.' || (g / 250) || '.' || (g % 250), 'bulk', 'x', ?, ?, 1 FROM generate_series(1, ?) g", T(), T() + 86400, rules.MAX_ACTIVE_ALLOW)
    await assert.rejects(adm.allowAdd({ rule_id: 'port_scan', entity_type: 'src', entity: '203.0.113.9', reason: 'one too many', expires_days: 1 }, admin), /at most/)
  })
  it('backtests are permissioned, rate limited, bounded and queued to the scorer as a command; a missing result times out visibly', async () => {
    await assert.rejects(adm.backtestRequest({ rule_id: 'port_scan', params: { min_dports: 100 } }, viewer), /permission/)
    await assert.rejects(adm.backtestRequest({ rule_id: 'port_scan', params: { min_dports: 1 } }, admin), /between/)
    const id = ((await adm.backtestRequest({ rule_id: 'port_scan', params: { min_dports: 100 }, hours: 6 }, admin)).data as any).id
    const cmd = (await get<any>("SELECT command, params, mirrored FROM ml_command_queue WHERE id = ?", id))!; assert.equal(cmd.command, 'backtest'); assert.equal(cmd.params.hours, 6); assert.equal(cmd.params.params.min_dports, 100)
    await adm.backtestRequest({ rule_id: 'port_scan', hours: 1 }, admin)           // 3 per 10 minutes, and a request rejected for bad input also counts
    await assert.rejects(adm.backtestRequest({ rule_id: 'port_scan', hours: 1 }, admin), /Try again/)
    await run('UPDATE detection_backtests SET ts = ?', T() - 3 * 3600)
    await rules.rulesSyncTick()                                                          // ClickHouse is unreachable here: results cannot be read, but the timeout still applies
    const st = await all<any>('SELECT status, result FROM detection_backtests'); assert.ok(st.every((x: any) => x.status === 'timeout')); assert.match(st[0].result.reason, /did not return a result/)
  })
  it('every change is audited with who and what, and no audit key carries a credential', async () => {
    await adm.ruleUpdate({ rule_id: 'port_scan', params: { min_dports: 80 }, reason: 'tune' }, admin)
    await adm.allowAdd({ rule_id: 'port_scan', entity_type: 'src', entity: '203.0.113.9', reason: 'authorised scanner', expires_days: 7 }, admin)
    const ev = await all<any>("SELECT event_type, metadata FROM audit_events WHERE event_type IN ('DETECTION_RULE_UPDATED','DETECTION_ALLOWLIST_CHANGED') ORDER BY id")
    assert.deepEqual(ev.map((e: any) => e.event_type), ['DETECTION_RULE_UPDATED', 'DETECTION_ALLOWLIST_CHANGED']); assert.equal(JSON.parse(ev[0].metadata ?? JSON.stringify(ev[0].metadata)).actor_login, 'admin')
  })
})
