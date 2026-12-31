import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'

// Needs BOTH a throwaway PostgreSQL (NDR_TEST_PG=1 + PG*) and a throwaway local ClickHouse (testing/chlocal.sh; exports CH_* for the READ-ONLY user and TI_TEST_CH_ADMIN_*).
// The traffic is SYNTHETIC (testing/synthetic.ts) and exists only in that local instance.
if (process.env.NDR_TEST_PG !== '1' || !process.env.TI_TEST_CH_ADMIN_URL) { console.log('ti detection (ClickHouse) tests skipped: needs NDR_TEST_PG=1 and testing/chlocal.sh'); process.exit(0) }

const { init, pool, run, all, get } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const { importIocs } = await import('./iocStore.ts')
const { loadBundledAdvisories } = await import('./advisories.ts')
const { runScan } = await import('./scan.ts')
const { scenario, insertRows, adminSql, ADDR, HOST } = await import('./testing/synthetic.ts')
const { resetTelemetryCache } = await import('./detect.ts')
const { invalidate, importInventory } = await import('../inventory/store.ts')
const { saveRuleSettings } = await import('./detStore.ts')

const T = Math.floor(Date.now() / 1000)
const S = scenario(T)
const find = async (rule: string, host?: string) => all<any>(`SELECT * FROM ti_detections WHERE rule = ? ${host ? 'AND host_ip = ?' : ''} ORDER BY id`, ...(host ? [rule, host] : [rule]))
const sevOf = async (rule: string, host: string) => (await find(rule, host)).map((r: any) => r.severity)

before(async () => {
  await init(); await initNotify()
  await run('TRUNCATE ti_sources, ti_iocs, ti_ioc_sources, ti_ioc_history, ti_imports, ti_detections, ti_state, ti_rule_settings RESTART IDENTITY CASCADE')
  await adminSql('TRUNCATE TABLE `network-logs`.traffic_logs'); await adminSql('TRUNCATE TABLE `network-logs`.threat_logs')
  await insertRows('traffic_logs', S.traffic); await insertRows('threat_logs', S.threat)
  const b = loadBundledAdvisories()
  await importIocs({ entries: b.entries, sources: b.sources, actor: 'tester', apply: true })
  // the inventory, through the real importer: the web server behind the published address, and a production application server
  const inv = await importInventory({ format: 'csv', mode: 'replace', dryRun: false, confirmReplace: true, actor: 'tester', content: `name,hostname,environment,role,criticality,private_ip,services\nweb-prod-1,,production,web,critical,${ADDR.webInternal},443/tcp:https\npay-app-1,,production,app,critical,${HOST.prodServer},` })
  assert.equal(inv.ok, true, JSON.stringify(inv.errors))
  invalidate(); resetTelemetryCache()
})
after(async () => { await pool.end() })

let first: Awaited<ReturnType<typeof runScan>>
describe('scan against local ClickHouse with synthetic traffic', () => {
  it('runs every rule without error and reports honest per-rule status', async () => {
    first = await runScan({ trigger: 'manual', nowSec: T + 5, skipNotify: true })
    const bad = first.rules.filter((r) => r.status === 'error'); assert.deepEqual(bad, [])
    assert.ok(first.telemetry && first.telemetry.span_hours! > 24, 'baseline-dependent rules have real history')
    assert.equal(first.indicators.ips, 562)
    const st = Object.fromEntries(first.rules.map((r) => [r.rule, r.status]))
    assert.equal(st.ioc_ip_match, 'ok'); assert.equal(st.c2_beacon_port, 'ok'); assert.equal(st.payment_egress, 'not_configured'); assert.equal(st.payment_endpoint_access, 'not_configured')
  })
  it('IOC matching: direction and firewall action decide severity; neighbours of a listed address do not match', async () => {
    const out = await find('ioc_ip_match', HOST.ioc1); assert.equal(out.length, 1)
    assert.equal(out[0].peer_ip, ADDR.c2Allowed); assert.equal(out[0].severity, 'critical'); assert.equal(out[0].direction, 'outbound'); assert.equal(out[0].action, 'allowed'); assert.equal(out[0].events, 4); assert.equal(out[0].dst_port, 443)
    assert.deepEqual(out[0].advisories, ['CSIRT-FIN-261830103401']); assert.equal(out[0].confidence, 'exact_indicator'); assert.ok(out[0].ioc_id)
    assert.equal(out[0].host_env, null)                                                           // 10.1.1.10 is not in the inventory: unknown stays unknown, nothing is guessed
    assert.equal(out[0].evidence.observed.firewall_threat_events.names[0], 'synthetic-threat-signature')   // firewall's own threat event for the same indicator attached
    assert.deepEqual(await sevOf('ioc_ip_match', HOST.ioc2), ['medium'])                          // denied outbound attempts
    const inbound = await find('ioc_ip_match', ADDR.webInternal); const high = inbound.find((r: any) => r.peer_ip === ADDR.inboundIoc)
    assert.equal(high.severity, 'critical'); assert.equal(high.direction, 'inbound'); assert.equal(high.host_name, 'web-prod-1'); assert.equal(high.host_env, 'production')   // inventory attached via the translated address                // allowed inbound to a production server: high, raised one level because the server is production
    const range = inbound.find((r: any) => r.peer_ip === ADDR.rangeMember); assert.equal(range.severity, 'low'); assert.equal(range.action, 'denied')   // from a shorthand-expanded range member, stopped by the firewall
    const peers = (await all<any>("SELECT DISTINCT peer_ip FROM ti_detections WHERE rule = 'ioc_ip_match'")).map((r: any) => r.peer_ip)
    assert.ok(!peers.includes(ADDR.notListedNeighbour) && !peers.includes(ADDR.notListedInbound), 'unlisted neighbours never match')
  })
  it('domains match on the host part of a logged URL only; file names are weak', async () => {
    const urls = await all<any>("SELECT * FROM ti_detections WHERE rule = 'ioc_url_match' ORDER BY indicator")
    assert.deepEqual(urls.map((r: any) => r.indicator), ['aptupdate.org', 'cloudflare.avicforging.com', 'jetpack.cv'])   // evil-aptupdate.org, aptupdate.org.example.com and myjetpack.cv do not match
    assert.equal(urls.find((r: any) => r.indicator === 'aptupdate.org').action, 'denied'); assert.equal(urls.find((r: any) => r.indicator === 'aptupdate.org').severity, 'medium'); assert.equal(urls[1].severity, 'high')
    const files = await all<any>("SELECT * FROM ti_detections WHERE rule = 'ioc_filename_match' ORDER BY indicator")
    assert.deepEqual(files.map((r: any) => r.indicator), ['login.jsp', 'q.jsp']); assert.ok(files.every((r: any) => r.severity === 'low' && r.confidence === 'weak'))
  })
  it('beaconing follows the addendum thresholds; an established pattern is informational', async () => {
    assert.deepEqual(await sevOf('c2_beacon_port', HOST.beaconCrit), ['critical']); assert.deepEqual(await sevOf('c2_beacon_port', HOST.beaconHigh), ['high'])
    assert.deepEqual(await sevOf('c2_beacon_port', HOST.beaconEst), ['informational'])
    const crit = (await find('c2_beacon_port', HOST.beaconCrit))[0]; assert.equal(crit.events, 130); assert.equal(crit.dst_port, 8080); assert.equal(crit.evidence.observed.periodicity.periodic, true)
    assert.match(crit.evidence.limitations.join(' '), /no HTTP headers/)
  })
  it('cloud-provider address with heavy traffic is NOT a finding because of who owns it', async () => {
    const aws = await all<any>('SELECT * FROM ti_detections WHERE peer_ip = ?', ADDR.awsLike)
    assert.ok(aws.every((r: any) => r.severity === 'informational'), JSON.stringify(aws.map((r: any) => [r.rule, r.severity])))   // only the established 8080 pair, informational
    assert.equal((await all<any>('SELECT 1 FROM ti_detections WHERE host_ip = ?', HOST.cloudA)).length, 0)                          // 500 sessions to :443 is ordinary
  })
  it('behavioural rules: repeated denied, unusual port, new destination, volume, request rate', async () => {
    assert.deepEqual(await sevOf('repeated_denied', HOST.denied), ['medium'])
    const up = await find('unusual_port_outbound', HOST.unusual); assert.equal(up.length, 1); assert.equal(up[0].dst_port, 4444)
    const nd = await find('new_destination_server', HOST.prodServer); assert.deepEqual(nd.map((r: any) => r.peer_ip), [ADDR.newDst])      // the destination it already used is not new
    assert.equal(nd[0].host_name, 'pay-app-1')
    const vol = await find('outbound_volume_spike', HOST.spike); assert.equal(vol.length, 1); assert.equal(vol[0].severity, 'high'); assert.ok(vol[0].evidence.observed.ratio > 20)
    assert.equal((await find('outbound_volume_spike', HOST.steady)).length, 0)                                                     // a host that always sends this much
    const api = await find('api_abuse_rate'); assert.equal(api.length, 1); assert.equal(api[0].peer_ip, ADDR.abuser); assert.equal(api[0].severity, 'medium')   // 900 sessions is 1.5x the floor: a busy source is often a shared address, so high needs 3x the floor and 2x the factor over the baseline
    ; assert.equal(api[0].host_ip, ADDR.webInternal); assert.match(api[0].evidence.limitations.join(' '), /Network-level proxy/)
  })
  it('correlation counts independent signal families on one host, not the same traffic twice', async () => {
    const corr = await find('multi_indicator_host')
    const hosts = corr.map((r: any) => r.host_ip)
    assert.ok(!hosts.includes(HOST.beaconCrit), 'beaconing + repeated connections on the same traffic is one signal')
  })
  it('a second scan over the same data changes nothing (idempotent) and finds nothing new to count', async () => {
    const before = await get<any>('SELECT count(*) AS n, sum(events) AS ev FROM ti_detections')
    const again = await runScan({ trigger: 'manual', nowSec: T + 10, skipNotify: true })
    assert.deepEqual(again.rules.filter((r) => r.status === 'error'), [])
    const after = await get<any>('SELECT count(*) AS n, sum(events) AS ev FROM ti_detections')
    assert.equal(after.n, before.n); assert.equal(after.ev, before.ev)
  })
  it('new ingested rows are counted once: the ingest watermark moves forward', async () => {
    await insertRows('traffic_logs', [scenario(T).traffic.find((r: any) => r.dst_ip === ADDR.c2Allowed)!].map((r: any) => ({ ...r, ingest_time: new Date((T + 20) * 1000).toISOString().slice(0, 23).replace('T', ' '), session_id: 999999 })))
    resetTelemetryCache()
    await runScan({ trigger: 'manual', nowSec: T + 120, skipNotify: true })
    assert.equal((await find('ioc_ip_match', HOST.ioc1))[0].events, 5)
    await runScan({ trigger: 'manual', nowSec: T + 240, skipNotify: true })
    assert.equal((await find('ioc_ip_match', HOST.ioc1))[0].events, 5, 'not counted again')
  })
  it('false-positive handling: an ignored host list silences a rule for that host, an expired indicator stops matching', async () => {
    await saveRuleSettings('c2_beacon_port', true, { ignore_hosts: [`${HOST.beaconHigh}/32`] }, 'tester')
    await run("DELETE FROM ti_detections WHERE rule = 'c2_beacon_port'")
    await runScan({ trigger: 'manual', nowSec: T + 300, only: ['c2_beacon_port'], skipNotify: true })
    assert.equal((await find('c2_beacon_port', HOST.beaconHigh)).length, 0); assert.equal((await find('c2_beacon_port', HOST.beaconCrit)).length, 1)
    await run("UPDATE ti_iocs SET expires_at = 1 WHERE normalized = ?", ADDR.c2Denied)
    await run("DELETE FROM ti_state WHERE key LIKE 'wm.%'"); await run('DELETE FROM ti_detections WHERE rule = ?', 'ioc_ip_match')
    await runScan({ trigger: 'manual', nowSec: T + 360, only: ['ioc_ip_match'], skipNotify: true })
    assert.equal((await find('ioc_ip_match', HOST.ioc2)).length, 0, 'an expired indicator no longer produces detections')
    assert.equal((await find('ioc_ip_match', HOST.ioc1)).length, 1)
  })
})
