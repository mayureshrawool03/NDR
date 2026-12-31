import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL AND the local ClickHouse (testing/chlocal.sh). A local HTTP server plays "the website"; a local HTTP server plays Slack. Nothing leaves this machine.
if (process.env.NDR_TEST_PG !== '1' || !process.env.TI_TEST_CH_ADMIN_URL) { console.log('ti enforcement tests skipped: needs NDR_TEST_PG=1 and testing/chlocal.sh'); process.exit(0) }
process.env.TI_HEALTH_ALLOW_LOOPBACK = '1'; process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'

const { init, pool, run, get, all, now } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const { importIocs, reviewIoc } = await import('./iocStore.ts')
const { loadBundledAdvisories } = await import('./advisories.ts')
const { runScan } = await import('./scan.ts')
const { scenario, insertRows, adminSql, trafficRow, ADDR, HOST } = await import('./testing/synthetic.ts')
const { resetTelemetryCache } = await import('./detect.ts')
const { importInventory } = await import('../inventory/store.ts')
const H = await import('./health.ts'); const E = await import('./enforce.ts')
const { deliveryTick } = await import('../notify/service.ts')

const T = Math.floor(Date.now() / 1000)
let siteStatus = 200, apiStatus = 200
const web = http.createServer((req, res) => { const s = req.url === '/api' ? apiStatus : siteStatus; res.writeHead(s); res.end('x') })
const slackBodies: any[] = []
const slack = http.createServer((req, res) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { slackBodies.push(JSON.parse(b)); res.writeHead(200); res.end('ok') }) })
await new Promise<void>((r) => web.listen(0, '127.0.0.1', r)); await new Promise<void>((r) => slack.listen(0, '127.0.0.1', r))
const webPort = (web.address() as any).port, slackPort = (slack.address() as any).port
process.env.NOTIFY_SLACK_WEBHOOK_URL = `http://127.0.0.1:${slackPort}/hook`

const alice = { user: 'alice', permissions: new Set(['threat_intel.manage']) }
const bob = { user: 'bob', permissions: new Set(['response.contain', 'threat_intel.manage']) }
const carol = { user: 'carol', permissions: new Set(['response.contain']) }
const TARGET = ADDR.c2Allowed
const input = (o: object = {}) => ({ target: TARGET, direction: 'both', ttl_hours: 24, reason: 'allowed outbound sessions from a payment-adjacent server to an address listed by the advisory', attest_not_shared: 'Hosting provider confirmed this VPS is a single-tenant machine', ...o })

before(async () => {
  await init(); await initNotify()
  await run('TRUNCATE ti_sources, ti_iocs, ti_ioc_sources, ti_ioc_history, ti_imports, ti_detections, ti_state, ti_rule_settings, ti_block_requests, ti_health_targets, ti_health_checks, ti_incidents, ti_evidence_snapshots, ti_enforcement_audit, ti_protected, notif_outbox, notif_attempts RESTART IDENTITY CASCADE')
  await adminSql('TRUNCATE TABLE `network-logs`.traffic_logs'); await adminSql('TRUNCATE TABLE `network-logs`.threat_logs')
  const s = scenario(T); await insertRows('traffic_logs', s.traffic); await insertRows('threat_logs', s.threat)
  const b = loadBundledAdvisories(); await importIocs({ entries: b.entries, sources: b.sources, actor: 'tester', apply: true }); resetTelemetryCache()
  const inv = await importInventory({ format: 'csv', mode: 'replace', dryRun: false, confirmReplace: true, actor: 'tester', content: `name,hostname,environment,role,criticality,private_ip,services\nweb-prod-1,,production,web,critical,${ADDR.webInternal},443/tcp:https\npay-app-1,,production,app,critical,${HOST.prodServer},` }); assert.equal(inv.ok, true)
  await runScan({ trigger: 'manual', nowSec: T + 5, skipNotify: true })
  await H.saveTarget(H.validateTarget({ id: 'site', name: 'Website', url: `http://127.0.0.1:${webPort}/`, expected_codes: [200], max_latency_ms: 2000 }) as any, 'tester')
  await H.saveTarget(H.validateTarget({ id: 'api', name: 'Payment API', url: `http://127.0.0.1:${webPort}/api`, expected_codes: [200], max_latency_ms: 2000 }) as any, 'tester')
  await run("UPDATE notif_channels SET enabled = TRUE WHERE id = 'slack'")
  const ioc = await get<any>('SELECT id FROM ti_iocs WHERE normalized = ?', TARGET); await reviewIoc(ioc.id, 'confirm', 'carol', 'seen contacting production; confirmed by the SOC')
})
after(async () => { web.close(); slack.close(); delete process.env.TI_ENFORCEMENT_ENABLED; await run("UPDATE notif_channels SET enabled = FALSE WHERE id = 'slack'"); await pool.end() })

const states = async (id: string) => (await all<any>('SELECT action, from_status, to_status, actor FROM ti_enforcement_audit WHERE request_id = ? ORDER BY id', id)).map((x: any) => `${x.action}:${x.actor}`)

describe('policy: prohibited blocks cannot even be requested', () => {
  it('a CDN address, a whole provider range and an unrelated address are refused and the refusal is audited', async () => {
    for (const target of ['104.21.9.205', '13.0.0.0/8', '45.115.124.0/24', '198.51.100.99']) await assert.rejects(E.createRequest(input({ target }) as any, 'alice'), /prohibited by policy/, target)
    const a = await all<any>("SELECT detail FROM ti_enforcement_audit WHERE action = 'refused_by_policy' ORDER BY id")
    assert.equal(a.length, 4); assert.match(JSON.stringify(a[0].detail), /Cloudflare|CDN|fronts many sites/)
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM ti_block_requests'))!.n), 0)
  })
})

describe('workflow in alert-only mode and after it is enabled', () => {
  let id = ''
  it('alert-only (the default): a recommendation can be saved, but nothing can be submitted, approved or applied', async () => {
    delete process.env.TI_ENFORCEMENT_ENABLED
    const r = await E.createRequest(input() as any, 'alice'); id = r.id
    assert.equal(r.assessment.verdict, 'acceptable', JSON.stringify(r.assessment.factors.filter((f) => f.status !== 'pass').map((f) => [f.id, f.status, f.detail])))
    assert.equal(r.assessment.factors.find((f) => f.id === 'dependencies')!.status, 'pass')           // the victim host that called the address is NOT a dependency
    assert.equal((await E.getRequest(id)).status, 'draft')
    for (const step of [() => E.submit(id, 'alice'), () => E.approve(id, bob, 'x'.repeat(30)), () => E.recordPreChange(id, bob), () => E.markApplied(id, bob, 'CHG-1', '')]) await assert.rejects(step(), /switched off|alert-only/i)
  })
  it('submit: re-assesses, moves to pending approval and queues a message for the channel', async () => {
    process.env.TI_ENFORCEMENT_ENABLED = '1'
    await E.submit(id, 'alice'); assert.equal((await E.getRequest(id)).status, 'pending_approval')
    const jobs = await all<any>("SELECT payload FROM notif_outbox WHERE kind = 'ti'"); assert.ok(jobs.some((j: any) => j.payload.event === 'enforcement_requested'))
    while (await deliveryTick(20, ['ti'])) { /* drain */ }
    const m = slackBodies.find((b) => /Firewall change awaiting approval/.test(JSON.stringify(b))); assert.ok(m, 'Slack received the message'); assert.match(JSON.stringify(m), /Block request BLK-/); assert.match(JSON.stringify(m), /has not changed any firewall rule/)
  })
  it('approval: different person, response.contain, and a fresh assessment', async () => {
    await assert.rejects(E.approve(id, { user: 'alice', permissions: new Set(['response.contain']) }, 'x'.repeat(30)), /different person/)
    await assert.rejects(E.approve(id, alice, 'x'.repeat(30)), /response\.contain/)
    const a = await E.approve(id, bob, 'Checked the traffic: only the listed host contacted it; no website dependency'); assert.equal(a.verdict, 'acceptable')
    const r = await E.getRequest(id); assert.equal(r.status, 'approved'); assert.equal(r.approved_by, 'bob'); assert.ok(r.expires_at <= now() + 24 * 3600 + 5)
    await assert.rejects(E.approve(id, bob, 'again'), /pending_approval/)
  })
  it('applying needs a recent, HEALTHY pre-change baseline; the exported change is one address', async () => {
    await assert.rejects(E.markApplied(id, bob, 'CHG-1001', ''), /BEFORE the change/)
    const spec = await E.exportChange(id, bob); assert.match(spec.cli_template, /never executes/); assert.equal(spec.target, TARGET)
    await assert.rejects(E.exportChange(id, alice), /response\.contain/)
    siteStatus = 503; const bad = await E.recordPreChange(id, bob); assert.equal(bad.healthy, false)
    await assert.rejects(E.markApplied(id, bob, 'CHG-1001', ''), /already unhealthy/)
    siteStatus = 200; const good = await E.recordPreChange(id, bob); assert.equal(good.healthy, true); assert.equal(good.total, 2)
    await assert.rejects(E.markApplied(id, bob, 'x', ''), /change reference/)
    await E.markApplied(id, bob, 'CHG-1001', 'applied on the perimeter firewall'); const r = await E.getRequest(id)
    assert.equal(r.status, 'applied'); assert.equal(r.firewall_change_ref, 'CHG-1001'); assert.ok(r.applied_at); assert.ok(Math.abs(r.expires_at - (r.applied_at + 24 * 3600)) < 5)
  })
  it('healthy after the change: verified after two good checks', async () => {
    assert.equal((await E.postCheck(id, 'system')).status, 'applied'); assert.equal((await E.postCheck(id, 'system')).status, 'verified')
    assert.equal((await E.getRequest(id)).health_verdict, 'healthy')
  })
  it('the audit trail records every step, with who did it, and cannot be rewritten', async () => {
    const s = await states(id); assert.deepEqual(s.slice(0, 3), ['created:alice', 'submitted:alice', 'approved:bob']); assert.ok(s.includes('applied:bob') && s.includes('verified:system') && s.includes('exported:bob'))
    await assert.rejects(run("UPDATE ti_enforcement_audit SET actor = 'mallory' WHERE request_id = ?", id), /append-only/)
    await assert.rejects(run('DELETE FROM ti_enforcement_audit WHERE request_id = ?', id), /append-only/)
  })
  it('rollback confirmation by a person closes the request', async () => {
    await assert.rejects(E.confirmRollback(id, alice, 'removed the rule from the firewall'), /response\.contain/)
    const s = await E.confirmRollback(id, bob, 'removed both rules, change CHG-1002'); assert.equal(s.healthy, true)
    assert.equal((await E.getRequest(id)).status, 'rolled_back'); assert.equal(E.canTransition('rolled_back', 'applied'), false)
  })
})

describe('a failure after a change', () => {
  const apply = async (target: string) => {
    const r = await E.createRequest(input({ target, attest_not_shared: 'Single-tenant machine confirmed by the owner of the netblock' }) as any, 'alice')
    return r.id
  }
  it('service failing on consecutive checks after the change: critical incident, evidence kept, SOC told, rollback RECOMMENDED but never automatic', async () => {
    const t2 = '31.59.44.29'
    const ioc = await get<any>('SELECT id FROM ti_iocs WHERE normalized = ?', t2); await reviewIoc(ioc.id, 'confirm', 'carol', 'confirmed by the SOC after review')
    await run("UPDATE ti_detections SET host_ip = host_ip WHERE FALSE")
    const id = await apply(t2)
    await E.submit(id, 'alice'); await E.approve(id, bob, 'Checked: denied attempts only; no dependency'); siteStatus = 200; await E.recordPreChange(id, bob); await E.markApplied(id, bob, 'CHG-2001', '')
    // the rule starts refusing traffic involving the address (a refused session logged after the change)
    await insertRows('traffic_logs', [trafficRow({ t: now() + 1, src: HOST.ioc2, dst: t2, dport: 8080, action: 'deny' })])
    siteStatus = 503
    const a = await E.postCheck(id, 'system'); assert.equal(a.verdict.decision, 'watch'); assert.equal(a.status, 'applied')          // one failure is not enough
    const b = await E.postCheck(id, 'system'); assert.equal(b.verdict.decision, 'rollback_recommended'); assert.equal(b.status, 'unhealthy')
    const r = await E.getRequest(id); assert.equal(r.status, 'unhealthy'); assert.ok(r.incident_id); assert.equal(r.rollback.recommended, true); assert.match(r.rollback.policy, /person carries out/)
    const inc = await get<any>('SELECT * FROM ti_incidents WHERE id = ?', r.incident_id); assert.equal(inc.severity, 'critical'); assert.equal(inc.summary.change_ref, 'CHG-2001'); assert.equal(inc.summary.change_time, r.applied_at)
    const snap = await get<any>('SELECT * FROM ti_evidence_snapshots WHERE request_id = ?', id); assert.ok(snap.row_count >= 1); assert.match(JSON.stringify(snap.data.not_preserved), /Application/)
    const jobs = await all<any>("SELECT payload FROM notif_outbox WHERE kind = 'ti'"); assert.ok(jobs.some((j: any) => j.payload.event === 'health_failed' && j.payload.severity === 'critical'))
    assert.ok((await states(id)).includes('incident_created:system'))
    // still not rolled back by the software: a person confirms, after fixing the service
    siteStatus = 200; const c = await E.postCheck(id, 'system'); assert.equal(c.status, 'verified')                                  // recovered on its own: recorded, not rolled back
    assert.equal((await E.getRequest(id)).status, 'verified')
  })
  it('a failure that was already present before the change is NOT blamed on the rule', async () => {
    const t3 = '31.59.44.29'
    await run("UPDATE ti_block_requests SET status = 'rolled_back' WHERE status IN ('verified','unhealthy','applied')")
    const id = await apply(t3)
    await E.submit(id, 'alice'); await E.approve(id, bob, 'Checked: nothing depends on it'); siteStatus = 200; apiStatus = 200
    await run("UPDATE ti_health_targets SET enabled = FALSE WHERE id = 'api'")
    siteStatus = 200; await E.recordPreChange(id, bob); await E.markApplied(id, bob, 'CHG-3001', '')
    siteStatus = 503                            // fails only AFTER the change... and the pre-check said healthy: this is attributable, so use a pre-failing non-critical variant instead
    await run("UPDATE ti_block_requests SET pre_health = jsonb_set(pre_health, '{failed}', pre_health->'failed' || (SELECT jsonb_build_array(jsonb_build_object('target_id','site','target_name','Website','critical',true,'ok',false)))) WHERE id = ?", id)
    await E.postCheck(id, 'system'); const v = await E.postCheck(id, 'system')
    assert.equal(v.verdict.decision, 'not_attributable'); assert.equal(v.verdict.recommended, false); assert.match(v.verdict.reason, /already failing before the change/)
    siteStatus = 200; await run("UPDATE ti_health_targets SET enabled = TRUE WHERE id = 'api'")
  })
  it('no health targets configured: the effect cannot be assessed, and it says so (never "healthy")', async () => {
    const s = await H.runChecks('manual', null); assert.equal(s.configured, true)
    await run("UPDATE ti_health_targets SET enabled = FALSE")
    const none = await H.runChecks('manual', null); assert.equal(none.configured, false); assert.equal(none.healthy, false)
    await run("UPDATE ti_health_targets SET enabled = TRUE")
  })
})

describe('expiry', () => {
  it('an approval that was never applied expires; a rule past its expiry is flagged for removal', async () => {
    await run("UPDATE ti_block_requests SET status = 'rolled_back' WHERE status NOT IN ('rolled_back','expired','cancelled','rejected')")
    const r = await E.createRequest(input({ target: '31.59.44.29', attest_not_shared: 'Single-tenant machine confirmed by the owner of the netblock' }) as any, 'alice')
    await E.submit(r.id, 'alice'); await E.approve(r.id, bob, 'Checked: nothing depends on it at all')
    await run('UPDATE ti_block_requests SET expires_at = ? WHERE id = ?', now() - 5, r.id)
    const t = await E.enforcementTick(); assert.equal(t.expired, 1); assert.equal((await E.getRequest(r.id)).status, 'expired')
    assert.ok((await states(r.id)).includes('expired:system'))
  })
})
