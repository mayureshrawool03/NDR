import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, describe, it } from 'node:test'

// CONTROLLED END-TO-END TEST. Not part of `npm test`: it needs a LOCAL THROWAWAY ClickHouse that already holds detections written by the real scorer from SYNTHETIC traffic,
// plus a disposable PostgreSQL. Run it through `ml/tests/integration/run_local.sh` with NDR_E2E_NODE=1 (see docs/DETECTION_COVERAGE.md). Slack is replaced by a local mock that answers
// the way Slack does ("ok"), so a real workspace is never contacted. It refuses to run against anything that is not local.
if (process.env.NDR_E2E !== '1' || process.env.NDR_TEST_PG !== '1') { console.log('e2e test skipped: set NDR_E2E=1, NDR_TEST_PG=1, CH_URL (local) and the PG* variables'); process.exit(0) }
const host = new URL(process.env.CH_URL ?? 'http://x').hostname
if (!['127.0.0.1', 'localhost'].includes(host)) throw new Error('refusing to run the end-to-end test against a non-local ClickHouse')

const { init, pool, run, get, all } = await import('../auth/db.ts')
const { query } = await import('../ch.ts')
const { config } = await import('../config.ts')
const store = await import('./store.ts')
const svc = await import('./service.ts')
const api = await import('./api.ts')
const { DEFAULT_SETTINGS } = await import('./policy.ts')
const { resetLimits } = await import('../auth/rateLimit.ts')

const admin = { user: 'admin', permissions: new Set(['alerts.view', 'alert.acknowledge', 'settings.view', 'settings.edit']) }
const posts: Array<{ path: string; body: any }> = []
let srv: http.Server

before(async () => {
  await init(); await store.initNotify()
  await run('TRUNCATE ml_alerts, ml_alert_events, notif_outbox, notif_attempts, ml_sync RESTART IDENTITY CASCADE')
  srv = http.createServer((req, res) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { posts.push({ path: req.url!, body: JSON.parse(b) }); res.writeHead(200); res.end('ok') }) })
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r))
  process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'
  process.env.NOTIFY_SLACK_WEBHOOK_URL = `http://127.0.0.1:${(srv.address() as any).port}/slack`
  process.env.PUBLIC_URL = 'https://ndr.example.test'
  await run("UPDATE notif_channels SET enabled = (id = 'slack'), min_severity = 'high'")
  await store.saveSettings({ ...structuredClone(DEFAULT_SETTINGS), max_age_min: 1440 }, 'e2e')      // the synthetic anomalies are minutes to hours old
  resetLimits()
})
after(async () => { srv.close(); await pool.end() })

describe('real scorer output -> alerts -> Slack -> recorded delivery -> API', () => {
  let incidents: any[] = []
  it('starts from detections the real scorer wrote to ClickHouse (nothing is hand-made here)', async () => {
    incidents = (await query(`SELECT investigation_id, severity, key_type, key_value, categories FROM \`${config.database}\`.ndr_ml_investigations FINAL WHERE day >= today() - 7`)).rows
    assert.ok(incidents.length >= 1, 'run the scorer first: no incidents exist in ClickHouse')
    assert.ok((await query(`SELECT count() AS n FROM \`${config.database}\`.ndr_ml_detections FINAL`)).rows[0].n > 0)
  })
  it('syncs every incident into a persisted alert with evidence, and never invents one', async () => {
    await store.setSync('detections_cursor', '2000-01-01 00:00:00.000')          // explicit replay of the stored history for this test only
    const n = await svc.syncDetections()
    assert.ok(n >= 1)
    const alerts = await all<any>('SELECT id, severity, risk, status, summary FROM ml_alerts')
    assert.deepEqual(new Set(alerts.map((a: any) => a.id)), new Set(incidents.map((i: any) => i.investigation_id)), 'alerts must correspond one-to-one to real ClickHouse incidents')
    for (const a of alerts) { assert.ok(a.summary.evidence.length >= 1 && a.summary.evidence[0].length > 10, a.id); assert.equal(a.status, 'new') }
  })
  it('queues immediate Slack jobs only for critical/high alerts, and records why the others were not sent', async () => {
    const alerts = await all<any>('SELECT id, severity FROM ml_alerts')
    const jobs = await all<any>("SELECT alert_id, channel_id, status FROM notif_outbox WHERE kind = 'alert'")
    const urgent = alerts.filter((a: any) => ['critical', 'high'].includes(a.severity))
    assert.ok(urgent.length >= 1, 'the synthetic incident replica should produce at least one high-severity alert')
    assert.deepEqual(new Set(jobs.map((j: any) => j.alert_id)), new Set(urgent.map((a: any) => a.id)))
    assert.ok(jobs.every((j: any) => j.channel_id === 'slack' && j.status === 'pending'))
    for (const a of alerts.filter((x: any) => !['critical', 'high'].includes(x.severity))) {
      const e = await get<any>("SELECT comment FROM ml_alert_events WHERE alert_id = ? AND kind = 'not_notified'", a.id)
      assert.ok(e && e.comment.length > 5, `no recorded reason for ${a.id} (${a.severity})`)
    }
  })
  it('sends real event details to Slack and records the provider-confirmed result', async () => {
    const queued = (await all<any>("SELECT count(*) AS n FROM notif_outbox WHERE kind = 'alert'"))[0].n
    await svc.deliveryTick(50)
    assert.equal(posts.length, Number(queued))
    for (const p of posts) {
      const text = JSON.stringify(p.body)
      assert.match(p.body.text, /^\[(CRITICAL|HIGH)\]/)
      assert.match(text, /Open incident in NDR/); assert.match(text, /https:\/\/ndr\.example\.test\/ml\/alerts\/[A-Za-z0-9]/)
      // the brief is computed from the real ClickHouse aggregates: outcome and compromise status are always stated, and compromise is never claimed
      assert.match(text, /Attack success assessment/); assert.match(text, /\*(Attempted|Possible|Unknown)\*/); assert.match(text, /Recommended investigation/); assert.match(text, /Incident ID/); assert.match(text, /TARGET SERVER/)
      assert.doesNotMatch(text.replace(/does not show the target was compromised|not a claim that the attack failed/g, ''), /confirmed compromise|was compromised|attack failed|did not succeed/i)   // the fixed footer denies compromise; it is the only allowed mention
      assert.ok(!/hunter2|password|token=/i.test(text))
    }
    const sent = await all<any>("SELECT status, attempts, provider_detail FROM notif_outbox WHERE kind = 'alert'")
    assert.ok(sent.every((o: any) => o.status === 'sent' && Number(o.attempts) === 1 && /accepted by provider/.test(o.provider_detail)))
    assert.equal((await all<any>('SELECT 1 FROM notif_attempts WHERE ok')).length, posts.length)
  })
  it('shows the alert, its evidence and the delivery result through the API the UI uses', async () => {
    const id = (await get<any>("SELECT alert_id FROM notif_outbox WHERE kind = 'alert' LIMIT 1"))!.alert_id
    const d = (await api.alertGet({ id }, admin)).data as any
    assert.ok(d.alert.summary.evidence.length >= 1); assert.equal(d.deliveries[0].status, 'sent'); assert.equal(d.deliveries[0].channel_id, 'slack')
    const list = (await api.alertsList({ severity: ['critical', 'high'] }, admin)).data as any
    assert.ok(list.rows.some((r: any) => r.id === id) && list.rows.every((r: any) => r.first_notified_at))
  })
  it('serves model health, supervised status, rollback outcomes and per-detection classification from the real ClickHouse tables', async () => {
    const ml = await import('../v4/ml.ts')
    const ctx: any = { user: 'admin', permissions: new Set(['detection.view', 'alerts.view']), requestId: 'e2e' }
    const h = ((await ml.mlHealth({}, ctx)) as any).data
    assert.equal(h.available, true)
    assert.equal(h.supervised.last_attempt.status, 'rejected')                      // check_supervised.py ended with a noise-label attempt that the gate rejected
    assert.deepEqual(Object.keys(h.telemetry).sort(), ['auth', 'dns', 'http'])           // the worker reports which application-layer sources are ingested
    assert.deepEqual(h.rollbacks.map((r: any) => r.status).sort(), ['done', 'refused', 'refused'])
    const models = ((await ml.mlModels({}, ctx)) as any).data.rows
    const clf = models.filter((m: any) => m.model_name === 'attack_classifier')
    assert.ok(clf.some((m: any) => m.status === 'active') && clf.some((m: any) => m.status === 'rejected'), 'registry shows active and rejected classifier versions')
    assert.ok(clf.find((m: any) => m.status === 'active').metrics.per_class.port_scan.precision >= 0.9)
    assert.ok(models.some((m: any) => m.model_name.endsWith('_cluster') && m.algorithm === 'kmeans'), 'clustering models are registered')
    // classification is attached to the detection the classifier scored
    const did = 'synthetic-new-s'
    const cls = await query(`SELECT predicted_class FROM \`${config.database}\`.ndr_ml_classifications FINAL WHERE detection_id = {id:String}`, { id: did })
    assert.equal(cls.rows[0]?.predicted_class, 'port_scan')
    // a real detection from the scorer returns an empty classification list (the classifier only scored the synthetic reviewed ones) and the page still renders
    const any1 = (await query(`SELECT detection_id FROM \`${config.database}\`.ndr_ml_detections FINAL WHERE detection_id NOT LIKE 'synthetic-%' LIMIT 1`)).rows[0] as any
    const det = ((await ml.mlDetection({ id: any1.detection_id }, ctx)) as any).data
    assert.deepEqual(det.classification, [])
  })
  it('does not notify again for the same incidents (dedupe) and survives a repeated sync', async () => {
    const before = (await all<any>('SELECT count(*) AS n FROM notif_outbox'))[0].n
    await store.setSync('detections_cursor', '2000-01-01 00:00:00.000'); await svc.syncDetections(); await svc.deliveryTick(50)
    assert.equal((await all<any>('SELECT count(*) AS n FROM notif_outbox'))[0].n, before)
    assert.equal(posts.length, Number((await all<any>("SELECT count(*) AS n FROM notif_outbox WHERE kind = 'alert' AND status = 'sent'"))[0].n))
  })
})
