import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, describe, it } from 'node:test'

// Scan -> outbox -> Slack (a LOCAL mock), against the local ClickHouse with synthetic traffic.
if (process.env.NDR_TEST_PG !== '1' || !process.env.TI_TEST_CH_ADMIN_URL) { console.log('ti notification tests skipped: needs NDR_TEST_PG=1 and testing/chlocal.sh'); process.exit(0) }
process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'
const { init, pool, run, all } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const { importIocs } = await import('./iocStore.ts')
const { loadBundledAdvisories } = await import('./advisories.ts')
const { runScan } = await import('./scan.ts')
const { scenario, insertRows, adminSql, HOST, ADDR } = await import('./testing/synthetic.ts')
const { resetTelemetryCache } = await import('./detect.ts')
const { importInventory } = await import('../inventory/store.ts')
const { deliveryTick } = await import('../notify/service.ts')

const T = Math.floor(Date.now() / 1000)
const bodies: any[] = []
const slack = http.createServer((req, res) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { bodies.push(JSON.parse(b)); res.writeHead(200); res.end('ok') }) })
await new Promise<void>((r) => slack.listen(0, '127.0.0.1', r))
process.env.NOTIFY_SLACK_WEBHOOK_URL = `http://127.0.0.1:${(slack.address() as any).port}/hook`
const drain = async () => { while (await deliveryTick(50, ['ti'])) { /* until empty */ } }
const text = () => bodies.map((b) => JSON.stringify(b)).join('\n')

before(async () => {
  await init(); await initNotify()
  await run('TRUNCATE ti_sources, ti_iocs, ti_ioc_sources, ti_ioc_history, ti_imports, ti_detections, ti_state, ti_rule_settings, ti_host_state, notif_outbox, notif_attempts RESTART IDENTITY CASCADE')
  await adminSql('TRUNCATE TABLE `network-logs`.traffic_logs'); await adminSql('TRUNCATE TABLE `network-logs`.threat_logs')
  const s = scenario(T); await insertRows('traffic_logs', s.traffic); await insertRows('threat_logs', s.threat)
  const b = loadBundledAdvisories(); await importIocs({ entries: b.entries, sources: b.sources, actor: 'tester', apply: true }); resetTelemetryCache()
  await importInventory({ format: 'csv', mode: 'replace', dryRun: false, confirmReplace: true, actor: 'tester', content: `name,hostname,environment,role,criticality,private_ip,services\nweb-prod-1,,production,web,critical,${ADDR.webInternal},443/tcp:https\npay-app-1,,production,app,critical,${HOST.prodServer},` })
  await run("UPDATE notif_channels SET enabled = TRUE, min_severity = 'medium' WHERE id = 'slack'")
})
after(async () => { slack.close(); await run("UPDATE notif_channels SET enabled = FALSE, min_severity = 'high' WHERE id = 'slack'"); await pool.end() })

describe('scan notifications to Slack', () => {
  it('pages for high-confidence IOC matches, repeated beaconing, correlated and high-risk hosts, with the evidence and the advisory', async () => {
    const r = await runScan({ trigger: 'manual', nowSec: T + 5 }); assert.ok(r.detections.notified > 0)
    await drain()
    const t = text()
    assert.match(t, /NDR SECURITY ALERT/); assert.match(t, /ATTACK SOURCE/); assert.match(t, /TARGET SERVER/); assert.match(t, /ATTACK DETAILS/); assert.match(t, /Recommended mitigation/); assert.match(t, /Limitations and missing telemetry/)
    assert.match(t, /\*Severity:\* .*CRITICAL/); assert.match(t, /Contact with an address listed by a CSIRT-Fin advisory/); assert.match(t, /45\.115\.124\.42/); assert.match(t, /CSIRT-Fin 261830103401/); assert.match(t, /Repeated outbound connections \(possible beaconing\)/); assert.match(t, /198\.51\.100\.77/)
    assert.match(t, /Host classified HIGH RISK/); assert.match(t, /Several independent findings on one host/)
    assert.match(t, /has not changed any firewall rule/)
  })
  it('does not page for informational findings, weak file-name matches, refused-only low severity, or unlisted neighbours', async () => {
    const t = text()
    assert.doesNotMatch(t, new RegExp(HOST.beaconEst.replace(/\./g, '\\.')))             // established pattern: informational
    const titles = (await all<any>("SELECT payload->>'title' AS t FROM notif_outbox WHERE kind = 'ti'")).map((r: any) => r.t)
    assert.ok(!titles.some((x: string) => /ioc filename match/i.test(x)), titles.join('|'))      // a bare file name is never a page
    assert.doesNotMatch(t, /login\.jsp|q\.jsp/i)                                                  // and never cited as corroboration
    assert.doesNotMatch(t, new RegExp(ADDR.notListedNeighbour.replace(/\./g, '\\.')))
    assert.doesNotMatch(t, new RegExp(ADDR.rangeMember.replace(/\./g, '\\.')))           // 45.92.229.5 was only refused inbound: low
    assert.doesNotMatch(t, /\bAWS\b|Amazon|Azure|\bGCP\b/)                                  // ownership is never part of the message
  })
  it('a second scan does not page again for the same findings; a worse one would', async () => {
    const before = (await all<any>("SELECT count(*) AS n FROM notif_outbox WHERE kind = 'ti'"))[0].n
    await runScan({ trigger: 'manual', nowSec: T + 10 }); await drain()
    assert.equal((await all<any>("SELECT count(*) AS n FROM notif_outbox WHERE kind = 'ti'"))[0].n, before)
  })
  it('the hourly cap holds findings back and says so once; nothing is lost from the console', async () => {
    await run('TRUNCATE ti_detections, ti_state, notif_outbox RESTART IDENTITY CASCADE'); bodies.length = 0
    await run("INSERT INTO ti_state (key, value, updated_at) VALUES ('notify', '{\"max_per_hour\": 2}'::jsonb, 0)")
    await runScan({ trigger: 'manual', nowSec: T + 20 }); await drain()
    const jobs = await all<any>("SELECT payload FROM notif_outbox WHERE kind = 'ti'")
    assert.equal(jobs.filter((j: any) => j.payload.event !== 'rate_limited').length, 2); assert.equal(jobs.filter((j: any) => j.payload.event === 'rate_limited').length, 1)
    assert.match(text(), /Notification limit reached/)
    assert.ok(Number((await all<any>('SELECT count(*) AS n FROM ti_detections'))[0].n) > 5)
  })
  it('a channel whose minimum severity is higher is not sent lower-severity findings', async () => {
    await run("TRUNCATE ti_detections, ti_state, notif_outbox RESTART IDENTITY CASCADE; UPDATE notif_channels SET min_severity = 'critical' WHERE id = 'slack'"); bodies.length = 0
    await runScan({ trigger: 'manual', nowSec: T + 30 }); await drain()
    const sev = (await all<any>("SELECT DISTINCT severity FROM notif_outbox WHERE kind = 'ti'")).map((r: any) => r.severity); assert.deepEqual(sev, ['critical'])
    await run("UPDATE notif_channels SET min_severity = 'medium' WHERE id = 'slack'")
  })
})
