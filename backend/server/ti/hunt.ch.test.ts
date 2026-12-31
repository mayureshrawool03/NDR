import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'

if (process.env.NDR_TEST_PG !== '1' || !process.env.TI_TEST_CH_ADMIN_URL) { console.log('ti hunt (ClickHouse) tests skipped: needs NDR_TEST_PG=1 and testing/chlocal.sh'); process.exit(0) }
const { init, pool, run, get } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const { importIocs } = await import('./iocStore.ts')
const { loadBundledAdvisories } = await import('./advisories.ts')
const { runHunt, listHunts, getHunt, promoteHunt, availableRange } = await import('./hunt.ts')
const { scenario, insertRows, adminSql, ADDR, HOST } = await import('./testing/synthetic.ts')
const { resetTelemetryCache } = await import('./detect.ts')
const T = Math.floor(Date.now() / 1000)

before(async () => {
  await init(); await initNotify()
  await run('TRUNCATE ti_sources, ti_iocs, ti_ioc_sources, ti_ioc_history, ti_imports, ti_detections, ti_state, ti_rule_settings, ti_hunts RESTART IDENTITY CASCADE')
  await adminSql('TRUNCATE TABLE `network-logs`.traffic_logs'); await adminSql('TRUNCATE TABLE `network-logs`.threat_logs')
  const s = scenario(T); await insertRows('traffic_logs', s.traffic); await insertRows('threat_logs', s.threat)
  const b = loadBundledAdvisories(); await importIocs({ entries: b.entries, sources: b.sources, actor: 'tester', apply: true }); resetTelemetryCache()
})
after(async () => { await pool.end() })

describe('historical hunt against local ClickHouse (synthetic traffic)', () => {
  it('a 90-day hunt searches only the range that exists and says so', async () => {
    const av = await availableRange(); assert.ok(av.oldest && av.newest)
    const h = await runHunt({ days: 90, kinds: ['ioc_ip', 'ioc_domain', 'ioc_filename'] }, 'tester', T + 30)
    assert.equal(h.status, 'completed'); assert.equal(h.coverage.requested_days, 90); assert.equal(h.coverage.complete, false)
    assert.ok(h.coverage.searched_days! > 2.5 && h.coverage.searched_days! < 3.2, `searched ${h.coverage.searched_days}`); assert.match(h.coverage.message, /only 2\.9|only 3|only 2\./)
    const ip = h.kinds.find((k) => k.kind === 'ioc_ip')!
    assert.equal(ip.status, 'completed'); assert.ok(ip.events >= 4 + 5 + 2 + 3); assert.ok(ip.hosts >= 3)
    const labels = ip.groups.map((g) => g.label).join(' '); assert.ok(labels.includes(ADDR.c2Allowed) && labels.includes(ADDR.inboundIoc)); assert.ok(!labels.includes(ADDR.notListedNeighbour))
    assert.ok(ip.first_seen! >= h.coverage.searched_from! && ip.last_seen! <= h.coverage.searched_to! + 600)
    assert.equal(h.kinds.find((k) => k.kind === 'ioc_domain')!.groups.length, 4 - 1)   // aptupdate.org, cloudflare.avicforging.com, jetpack.cv (3 groups); look-alikes excluded
    assert.ok(h.telemetry_gaps.length >= 3)
    const stored = await getHunt(h.id); assert.equal(stored.coverage.searched_days, h.coverage.searched_days); assert.equal((await listHunts(5))[0].id, h.id)
  })
  it('behavioural hunts: beaconing, repeated connections, rare ports, volume', async () => {
    const h = await runHunt({ days: 7, kinds: ['beaconing', 'repeated_connections', 'unusual_ports', 'volume'] }, 'tester', T + 40)
    const by = Object.fromEntries(h.kinds.map((k) => [k.kind, k]))
    assert.ok(by.beaconing.groups.some((g) => g.hosts[0] === HOST.beaconCrit && (g.detail as any).level === 'critical'))
    assert.ok(by.beaconing.groups.some((g) => g.hosts[0] === HOST.beaconHigh))
    assert.ok(by.repeated_connections.groups.some((g) => g.hosts[0] === HOST.beaconCrit))
    assert.ok(by.unusual_ports.groups.some((g) => g.hosts[0] === HOST.unusual && (g.detail as any).port === 4444))
    const v = by.volume.groups.find((g) => g.hosts[0] === HOST.spike); assert.ok(v && (v.detail as any).ratio > 20); assert.ok(!by.volume.groups.some((g) => g.hosts[0] === HOST.steady))
  })
  it('an indicator-free system reports "skipped", not "no matches"', async () => {
    await run("UPDATE ti_iocs SET status = 'revoked'")
    const h = await runHunt({ days: 7, kinds: ['ioc_ip'] }, 'tester', T + 50)
    assert.equal(h.kinds[0].status, 'skipped'); assert.match(h.kinds[0].note, /No active IP/)
    await run("UPDATE ti_iocs SET status = 'active'")
  })
  it('promoting a hunt creates findings that appear on the host', async () => {
    const h = await runHunt({ days: 7, kinds: ['ioc_ip'] }, 'tester', T + 60)
    const r = await promoteHunt(h.id); assert.ok(r.created >= 3)
    const d = await get<any>("SELECT * FROM ti_detections WHERE host_ip = ? AND dedupe_key LIKE 'hunt%'", HOST.ioc1); assert.ok(d); assert.equal(d.evidence.source, `historical hunt #${h.id}`); assert.equal(d.severity, 'critical')
  })
  it('input is validated', async () => {
    await assert.rejects(runHunt({ days: 0, kinds: ['ioc_ip'] }, 't'), /days must be between/); await assert.rejects(runHunt({ days: 400, kinds: ['ioc_ip'] }, 't'), /days must be between/)
    await assert.rejects(runHunt({ days: 5, kinds: [] }, 't'), /at least one/)
  })
})

describe('hunt parameters are validated like the scheduled rules', () => {
  it('unknown keys, out-of-range values and unsupported searches are refused; valid overrides are honoured', async () => {
    await assert.rejects(runHunt({ days: 7, kinds: ['beaconing'], params: { beaconing: { min_count: 1 } } }, 't', T + 70), /between/)
    await assert.rejects(runHunt({ days: 7, kinds: ['beaconing'], params: { beaconing: { evil: 1 } } as any }, 't', T + 70), /unknown parameter/)
    await assert.rejects(runHunt({ days: 7, kinds: ['beaconing'], params: { ioc_ip: { x: 1 } } as any }, 't', T + 70), /not supported/)
    const strict = await runHunt({ days: 7, kinds: ['beaconing'], params: { beaconing: { min_count: 120, critical_count: 120 } } }, 't', T + 80)
    assert.deepEqual(strict.kinds[0].groups.map((g) => g.hosts[0]), [HOST.beaconCrit])      // only the 130-connection window reaches 120
  })
})
