import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, beforeEach, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (TRUNCATEs the notification tables): NDR_TEST_PG=1 plus the PG* variables. ClickHouse is a LOCAL FAKE that answers the fixed queries with SYNTHETIC rows;
// nothing here reads or writes a real ClickHouse. It checks the alert fingerprinting: repeats are not re-sent, a new detection category on an open incident is, a new episode from the
// same source is its own alert.
if (process.env.NDR_TEST_PG !== '1') { console.log('sync pg tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

type Row = Record<string, any>
const state = { incidents: [] as Row[], dets: [] as Row[], actions: [] as Row[], queries: [] as string[], failThreat: false }
const fake = http.createServer((req, res) => {
  let sql = ''; req.on('data', (c) => (sql += c)); req.on('end', () => {
    state.queries.push(sql)
    const out = (data: Row[]) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ data })) }
    if (sql.includes('ndr_ml_investigations')) return out(state.incidents)
    if (sql.includes('ndr_ml_detections')) return out(state.dets)
    if (sql.includes('ndr_ml_threat_events')) {
      if (state.failThreat) { res.writeHead(500); return res.end('Code: 999. DB::Exception: synthetic failure') }
      if (sql.includes('GROUP BY action, interpretation')) return out(state.actions)
      if (sql.includes('GROUP BY threat_id')) return out([{ threat_id: 95097, name: 'Apache Log4j RCE (CVE-2021-44228)', family: 'rce', severity: 'critical', n: 28, actions: ['reset-server'] }])
      if (sql.includes('GROUP BY asset')) return out([{ asset: '10.40.102.104', n: 28 }])
      if (sql.includes('GROUP BY application, dst_port')) return out([{ application: 'web-browsing', dst_port: 80, n: 28 }])
      if (sql.includes('uniqExact(session_id)')) return out([{ sessions: 28, bytes: 300 }])
    }
    return out([])
  })
})
await new Promise<void>((r) => fake.listen(0, '127.0.0.1', r))
process.env.CH_URL = `http://127.0.0.1:${(fake.address() as any).port}`

const { init, pool, run, get, all } = await import('../auth/db.ts')
const store = await import('./store.ts')
const svc = await import('./service.ts')
const { DEFAULT_SETTINGS } = await import('./policy.ts')
const { resetLimits } = await import('../auth/rateLimit.ts')

const T = () => Math.floor(Date.now() / 1000)
const chTime = (t: number) => new Date(t * 1000).toISOString().replace('T', ' ').replace('Z', '')
let tick = 0
const incident = (over: Row = {}): Row => ({ investigation_id: 'incAAAAAAAA', key_type: 'src', key_value: '45.153.34.18', severity: 'high', original_severity: 'critical', risk_score: 84, first_seen: chTime(T() - 3_000), last_seen: chTime(T() - 60),
  detection_ids: ['d1'], categories: ['critical_exploit_attempt'], updated_at: chTime(T() + ++tick), ...over })
const det = (over: Row = {}): Row => ({ detection_id: 'd1', category: 'critical_exploit_attempt', severity: 'high', original_severity: 'critical', risk_score: 84, algorithm: 'rule', src_ip: '45.153.34.18', dst_ip: '202.87.45.33', asset: '10.40.102.104', status: 'open',
  evidence: JSON.stringify(['28 CRITICAL firewall signature matches']), baseline: '{}', model_name: '', model_version: '', rule_id: 'critical_signature', observations: 28,
  score_components: JSON.stringify({ algorithms: ['rule'], severity_reason: 'capped at high', components: { rule: { present: true }, firewall: { present: true } } }),
  observed: JSON.stringify({ direction: 'inbound', peak: { events: 28 }, fw: { severity: 'critical', interpretation: 'connection_reset' }, threat: { names: ['Apache Log4j RCE (CVE-2021-44228)'], families: ['rce'], actions: ['reset-server'], dst_ports: [80] } }), ...over })

before(async () => {
  await init(); await store.initNotify()
  process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'; process.env.NOTIFY_SLACK_WEBHOOK_URL = 'http://127.0.0.1:9/slack'; process.env.PUBLIC_URL = 'https://ndr.example.test'
})
after(async () => { fake.close(); await pool.end() })
beforeEach(async () => {
  await run('TRUNCATE ml_alerts, ml_alert_events, notif_outbox, notif_attempts, ml_sync RESTART IDENTITY CASCADE')
  await run("UPDATE notif_channels SET enabled = (id = 'slack'), min_severity = 'high'"); await store.saveSettings({ ...structuredClone(DEFAULT_SETTINGS), max_age_min: 1440 }, 'test')
  state.incidents = [incident()]; state.dets = [det()]; state.actions = [{ action: 'reset-server', interpretation: 'connection_reset', n: 28 }]; state.queries = []; state.failThreat = false
  await store.setSync('detections_cursor', '2000-01-01 00:00:00.000'); resetLimits()
})
const jobs = () => all<any>("SELECT dedupe_key, payload, kind, status FROM notif_outbox WHERE kind = 'alert' ORDER BY id")
const resync = async () => { state.incidents = state.incidents.map((i) => ({ ...i, updated_at: chTime(T() + ++tick) })); await store.setSync('detections_cursor', '2000-01-01 00:00:00.000'); return svc.syncDetections() }

describe('notification content comes from real aggregates', () => {
  it('queues one Slack job whose payload carries outcome, compromise status, signature id, counts and a next action', async () => {
    await svc.syncDetections()
    const [j] = await jobs(); assert.equal((await jobs()).length, 1)
    const p = j.payload
    assert.equal(p.alert_id, 'incAAAAAAAA'); assert.equal(p.severity, 'high'); assert.equal(p.original_firewall_severity, 'critical'); assert.equal(p.link, 'https://ndr.example.test/ml/alerts/incAAAAAAAA')
    assert.equal(p.outcome.state, 'blocked_or_reset'); assert.equal(p.compromise.status, 'unverified'); assert.equal(p.event_count, 28); assert.equal(p.signatures[0].id, 95097); assert.equal(p.destination_port, 80)
    assert.match(p.headline, /^High-priority .* detected against 10\.40\.102\.104 from 45\.153\.34\.18/); assert.match(p.headline, /The firewall reports reset-server actions\. Successful exploitation has not been established/)
    assert.match(p.next_action, /10\.40\.102\.104/); assert.equal(p.mitre[0].id, 'T1190'); assert.equal(p.new_activity, null)
    assert.ok(state.queries.some((q) => q.includes('GROUP BY action, interpretation')), 'the brief is computed from exact ClickHouse aggregates')
  })
  it('does not recompute the brief on every sync of an unchanged incident', async () => {
    await svc.syncDetections(); const n = state.queries.filter((q) => q.includes('GROUP BY action, interpretation')).length
    await resync(); assert.equal(state.queries.filter((q) => q.includes('GROUP BY action, interpretation')).length, n)
  })
  it('with no firewall threat events the outcome says so instead of guessing', async () => {
    state.actions = []
    await svc.syncDetections(); const [j] = await jobs(); assert.equal(j.payload.outcome.state, 'attempt_observed'); assert.match(j.payload.outcome.statement, /No firewall threat signature matched/)
  })
  it('still notifies, with the facts it has, when ClickHouse errors on the aggregates (no brief is invented)', async () => {
    state.failThreat = true
    await svc.syncDetections(); const js = await jobs(); assert.equal(js.length, 1)
    assert.equal(js[0].payload.outcome, null); assert.equal(js[0].payload.headline, null); assert.equal(js[0].payload.compromise, null); assert.equal(js[0].payload.severity, 'high'); assert.ok(js[0].payload.explanation.length > 10)
  })
})

describe('fingerprinting and deduplication', () => {
  it('a repeat of the same incident is not sent again, but its counts and last-seen are updated', async () => {
    await svc.syncDetections(); await resync(); await resync()
    assert.equal((await jobs()).length, 1)
    state.incidents = [incident({ detection_ids: ['d1', 'd2'], last_seen: chTime(T()) })]; await resync()
    assert.equal((await jobs()).length, 1); const a = await get<any>('SELECT observations, last_seen FROM ml_alerts WHERE id = ?', 'incAAAAAAAA'); assert.ok(Number(a.last_seen) >= T() - 5)
  })
  it('a genuinely new detection category on an open, already-notified incident is sent once, marked as new activity', async () => {
    await svc.syncDetections()
    state.incidents = [incident({ detection_ids: ['d1', 'd2'], categories: ['critical_exploit_attempt', 'persistent_probing'] })]; await resync()
    const js = await jobs(); assert.equal(js.length, 2)
    const upd = js[1].payload; assert.deepEqual(upd.new_activity, { categories: ['persistent_probing'], targets: [] }); assert.match(js[1].dedupe_key, /:c:[0-9a-f]{12}$/)
    assert.ok((await all<any>("SELECT 1 FROM ml_alert_events WHERE alert_id = 'incAAAAAAAA' AND kind = 'new_activity'")).length === 1)
    await resync(); await resync(); assert.equal((await jobs()).length, 2, 'the same category set must never be sent twice')
  })
  it('new categories inside the cooldown are shown in the console but do not page again; after the cooldown they do', async () => {
    await svc.syncDetections()
    state.incidents = [incident({ categories: ['critical_exploit_attempt', 'persistent_probing'] })]; await resync()
    state.incidents = [incident({ categories: ['critical_exploit_attempt', 'persistent_probing', 'port_scan'] })]; await resync()
    assert.equal((await jobs()).length, 2, 'cooldown: the second new category is not sent immediately')
    await run("UPDATE ml_alert_events SET ts = ts - 7200 WHERE kind = 'new_activity'")
    state.incidents = [incident({ categories: ['critical_exploit_attempt', 'persistent_probing', 'port_scan', 'slow_horizontal_scan'] })]; await resync()
    assert.equal((await jobs()).length, 3)
  })
  it('new activity is not sent for an alert an analyst already acknowledged', async () => {
    await svc.syncDetections(); await store.setStatus('incAAAAAAAA', 'acknowledged', 'analyst', '')
    state.incidents = [incident({ categories: ['critical_exploit_attempt', 'persistent_probing'] })]; await resync()
    assert.equal((await jobs()).length, 1, 'no new job was created after the acknowledgement')
    assert.equal((await jobs()).filter((j: any) => j.payload.new_activity).length, 0)
    assert.equal((await all<any>("SELECT 1 FROM ml_alert_events WHERE kind = 'new_activity'")).length, 0)
  })
  it('a severity increase is a new notification with its own key', async () => {
    await svc.syncDetections(); state.incidents = [incident({ severity: 'critical' })]; await resync()
    const js = await jobs(); assert.equal(js.length, 2); assert.match(js[0].dedupe_key, /:high$/); assert.match(js[1].dedupe_key, /:critical$/)
  })
  it('a new episode from the same source address is its own alert and is not suppressed because the IP was seen before', async () => {
    await svc.syncDetections()
    state.incidents = [incident({ investigation_id: 'incBBBBBBBB', detection_ids: ['d9'], first_seen: chTime(T() - 600) })]; state.dets = [det({ detection_id: 'd9' })]; await resync()
    const js = await jobs(); assert.equal(js.length, 2); assert.deepEqual(new Set(js.map((j: any) => j.payload.alert_id)), new Set(['incAAAAAAAA', 'incBBBBBBBB']))
  })
})
