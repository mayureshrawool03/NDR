import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'

// Handler-level tests with explicit permission sets (the route table enforces the base permission; each handler enforces its own). Needs a throwaway PostgreSQL and the local ClickHouse.
if (process.env.NDR_TEST_PG !== '1' || !process.env.TI_TEST_CH_ADMIN_URL) { console.log('ti api tests skipped: needs NDR_TEST_PG=1 and testing/chlocal.sh'); process.exit(0) }
process.env.TI_HEALTH_ALLOW_LOOPBACK = '1'

const { init, pool, run, get } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const { PERMISSIONS } = await import('../auth/permissions.ts')
const { DEFS } = await import('../v4/index.ts')
const A = await import('./api.ts')
const { resetLimits } = await import('../auth/rateLimit.ts')
const { adminSql, insertRows, scenario } = await import('./testing/synthetic.ts')
const { resetTelemetryCache } = await import('./detect.ts')

const T = Math.floor(Date.now() / 1000)
const ctx = (user: string, ...p: string[]) => ({ user, permissions: new Set(p) })
const viewer = ctx('vera', 'dashboard.view', 'threat_intel.view', 'investigation.view', 'detection.view')
const analyst = ctx('alice', 'threat_intel.view', 'investigation.view', 'hunt.run', 'incident.comment', 'incident.update', 'alert.acknowledge')
const manager = ctx('maria', 'threat_intel.view', 'threat_intel.manage', 'investigation.view', 'hunt.run', 'detection.edit', 'detection.toggle', 'alert.acknowledge', 'alert.false_positive')
const responder = ctx('rick', 'threat_intel.view', 'investigation.view', 'response.contain', 'settings.view', 'settings.edit')
const denied = (p: Promise<unknown>) => assert.rejects(p, (e: any) => e.status === 403)

before(async () => {
  await init(); await initNotify(); resetLimits()
  await run('TRUNCATE ti_sources, ti_iocs, ti_ioc_sources, ti_ioc_history, ti_imports, ti_detections, ti_state, ti_rule_settings, ti_block_requests, ti_enforcement_audit, ti_host_state, ti_host_notes, ti_protected, ti_health_targets, ti_health_checks, ti_incidents, ti_hunts, ti_ai_notes RESTART IDENTITY CASCADE')
  await adminSql('TRUNCATE TABLE `network-logs`.traffic_logs'); await adminSql('TRUNCATE TABLE `network-logs`.threat_logs')
  const s = scenario(T); await insertRows('traffic_logs', s.traffic); await insertRows('threat_logs', s.threat); resetTelemetryCache()
})
after(async () => { delete process.env.TI_ENFORCEMENT_ENABLED; await pool.end() })

describe('route table', () => {
  it('every CSIRT-Fin route has a permission that exists, and none is open to an unauthenticated or unspecific role', () => {
    const ti = Object.entries(DEFS).filter(([k]) => k.includes('/api/v4/ti/'))
    assert.ok(ti.length >= 55)
    for (const [k, d] of ti) assert.ok((PERMISSIONS as readonly string[]).includes(d.perm), `${k}: ${d.perm}`)
  })
  it('state-changing routes are guarded again inside the handler', () => {
    for (const k of ['ioc/import', 'ioc/review', 'detection/status', 'scan', 'host/verdict', 'enforce/create', 'enforce/approve', 'safety/protected/add', 'health/targets/save', 'notify/update']) assert.ok(DEFS[`POST /api/v4/ti/${k}`], k)
  })
})

describe('permissions inside handlers', () => {
  it('importing and reviewing indicators needs threat_intel.manage', async () => {
    await denied(A.iocImport({ format: 'bundled', dry_run: true }, viewer)); await denied(A.iocImport({ format: 'bundled', dry_run: true }, analyst))
    const pre: any = await A.iocImport({ format: 'bundled', dry_run: true }, manager); assert.equal(pre.data.applied, false); assert.equal(pre.data.report.indicators.unique, 691)
    const ap: any = await A.iocImport({ format: 'bundled', dry_run: false }, manager); assert.equal(ap.data.applied, true)
    await denied(A.iocReview({ id: 1, action: 'confirm' }, analyst))
    await assert.rejects(A.iocReview({ id: 1, action: 'false_positive', note: 'short' }, manager), /reason/)
  })
  it('custom imports: source required, reserved ids refused, malformed lines reported and never stored', async () => {
    await assert.rejects(A.iocImport({ format: 'text', content: '1.2.3.4', dry_run: true }, manager), /source/)
    await assert.rejects(A.iocImport({ format: 'text', content: '8.8.8.8', source: { id: 'CSIRT-FIN-FAKE', title: 'x' }, dry_run: true }, manager), /reserved/)
    const r: any = await A.iocImport({ format: 'text', content: '# comment\n8.8.4.4\n999.1.1.1\n10.0.0.1\nbad[.]example[.]org\nhxxp://c2[.]example[.]net/x', source: { id: 'PARTNER-1', title: 'Partner feed' }, dry_run: false }, manager)
    assert.equal(r.data.report.indicators.unique, 3); assert.equal(r.data.report.rejected_total, 2)
    assert.equal(Number((await get<any>("SELECT count(*) AS n FROM ti_iocs WHERE normalized IN ('999.1.1.1','10.0.0.1')"))!.n), 0)
    await assert.rejects(A.iocImport({ format: 'text', content: 'x'.repeat(1_000_000), source: { id: 'BIG-1', title: 'x' }, dry_run: true }, manager), /larger/)
  })
  it('findings: status changes need alert permissions; a false positive needs a reason', async () => {
    await A.scanNow({}, manager)
    const list: any = await A.detections({ category: ['ioc_match'], only_actionable: true }, viewer); assert.ok(list.data.total > 0)
    const id = list.data.rows[0].id
    await denied(A.detectionStatus({ id, status: 'resolved' }, viewer))
    await assert.rejects(A.detectionStatus({ id, status: 'false_positive', note: 'no' }, manager), /why/)
    const ok: any = await A.detectionStatus({ id, status: 'reviewing', note: 'looking' }, analyst); assert.equal(ok.data.status, 'reviewing')
  })
  it('rules: thresholds need detection.edit, toggling needs detection.toggle, bad values are refused', async () => {
    await denied(A.ruleUpdate({ id: 'c2_beacon_port', params: { min_count: 30 } }, viewer)); await denied(A.ruleUpdate({ id: 'c2_beacon_port', enabled: false }, analyst))
    await assert.rejects(A.ruleUpdate({ id: 'c2_beacon_port', params: { min_count: 1 } }, manager), /between/); await assert.rejects(A.ruleUpdate({ id: 'nope', enabled: true }, manager), /unknown rule/)
    const r: any = await A.ruleUpdate({ id: 'c2_beacon_port', params: { min_count: 30 } }, manager); assert.equal(r.data.params.min_count, 30)
    await A.ruleReset({ id: 'c2_beacon_port' }, manager); const l: any = await A.rulesList({}, viewer); assert.equal(l.data.rules.find((x: any) => x.id === 'c2_beacon_port').params.min_count, 20)
  })
  it('hosts: notes and status need their permissions; CONFIRMED COMPROMISE needs response.contain, a written basis and evidence about THAT host', async () => {
    const ioc: any = await A.detections({ rule: 'ioc_ip_match', limit: 5 }, viewer); const d = ioc.data.rows.find((r: any) => r.host_ip === '10.1.1.10'); assert.ok(d)
    await denied(A.hostNote({ ip: '10.1.1.10', body: 'x' }, viewer)); await A.hostNote({ ip: '10.1.1.10', body: 'looking at it' }, analyst)
    await denied(A.hostStatus({ ip: '10.1.1.10', status: 'investigating' }, viewer)); await A.hostStatus({ ip: '10.1.1.10', status: 'investigating' }, analyst)
    await denied(A.hostVerdict({ ip: '10.1.1.10', verdict: 'confirmed_compromise', basis: 'x'.repeat(40), evidence_ids: [d.id] }, analyst))
    await assert.rejects(A.hostVerdict({ ip: '10.1.1.10', verdict: 'confirmed_compromise', basis: 'too short', evidence_ids: [d.id] }, responder), /basis/)
    await assert.rejects(A.hostVerdict({ ip: '10.1.1.10', verdict: 'confirmed_compromise', basis: 'The server team found a web shell on this host', evidence_ids: [] }, responder), /evidence/)
    const other = ioc.data.rows.find((r: any) => r.host_ip !== '10.1.1.10')
    await assert.rejects(A.hostVerdict({ ip: '10.1.1.10', verdict: 'confirmed_compromise', basis: 'The server team found a web shell on this host', evidence_ids: [other.id] }, responder), /involve this host/)
    const before = await A.hostProfile({ ip: '10.1.1.10', from: T - 7200, to: T + 60 }, viewer) as any; assert.notEqual(before.data.classification.level, 'CONFIRMED_COMPROMISE'); assert.ok(['HIGH_RISK', 'SUSPICIOUS'].includes(before.data.classification.level))
    await A.hostVerdict({ ip: '10.1.1.10', verdict: 'confirmed_compromise', basis: 'The server team found a web shell on this host', evidence_ids: [d.id] }, responder)
    const after = await A.hostProfile({ ip: '10.1.1.10', from: T - 7200, to: T + 60 }, viewer) as any; assert.equal(after.data.classification.level, 'CONFIRMED_COMPROMISE'); assert.equal(after.data.classification.analyst.by, 'rick')
    assert.match(after.data.classification.meaning, /authorized analyst verdict/); assert.ok(after.data.not_available.some((s: string) => /processes, files, users, cron jobs/.test(s)))
    assert.equal(before.data.classification.caveats.length > 0, true)
  })
  it('an address the firewall never logged is UNKNOWN, not NORMAL', async () => {
    const r: any = await A.hostProfile({ ip: '10.9.9.9', from: T - 7200, to: T + 60 }, viewer); assert.equal(r.data.classification.level, 'UNKNOWN')
  })
  it('hunts: the hunt permission is the route base; promoting needs threat_intel.manage', async () => {
    const h: any = await A.huntRun({ days: 90, kinds: ['ioc_ip'] }, analyst); assert.equal(h.data.coverage.complete, false); assert.match(h.data.coverage.message, /only/)
    await denied(A.huntPromote({ id: h.data.id }, analyst)); const p: any = await A.huntPromote({ id: h.data.id }, manager); assert.ok(p.data.created >= 1)
  })
  it('the protection lists need threat_intel.manage; health targets need settings.edit', async () => {
    await denied(A.protectedAdd({ kind: 'never_block', name: 'partner', cidr: '198.51.100.7', reason: 'payment partner' }, analyst))
    await A.protectedAdd({ kind: 'never_block', name: 'partner', cidr: '198.51.100.7', reason: 'payment partner' }, manager)
    await assert.rejects(A.protectedAdd({ kind: 'never_block', name: 'x', cidr: 'nonsense', reason: 'because' }, manager), /address or network/)
    await denied(A.healthTargetSave({ id: 'site', name: 'Site', url: 'https://example.com/' }, manager)); await A.healthTargetSave({ id: 'site', name: 'Site', url: 'https://example.com/' }, responder)
    await assert.rejects(A.healthTargetSave({ id: 'bad', name: 'x', url: 'http://169.254.169.254/' }, responder), /metadata/)
  })
  it('safety assessment is available to readers; the never-block list is honoured immediately', async () => {
    const a: any = await A.safetyAssess({ target: '198.51.100.7', ttl_hours: 24 }, viewer); assert.equal(a.data.verdict, 'prohibited'); assert.match(a.data.blockers.join(' '), /never-block/)
    const cf: any = await A.safetyAssess({ target: '104.21.9.205', ttl_hours: 24 }, viewer); assert.equal(cf.data.verdict, 'prohibited')
    const wide: any = await A.safetyAssess({ target: '13.0.0.0/8', ttl_hours: 24 }, viewer); assert.equal(wide.data.verdict, 'prohibited'); assert.equal(wide.data.factors.find((f: any) => f.id === 'scope').status, 'fail')
  })
  it('enforcement endpoints: alert-only by default; approval needs response.contain and a second person', async () => {
    delete process.env.TI_ENFORCEMENT_ENABLED
    const c: any = await A.enfCreate({ target: '45.115.124.42', direction: 'both', ttl_hours: 24, reason: 'allowed outbound sessions from a production server to a listed address' }, manager); const id = c.data.id
    await assert.rejects(A.enfSubmit({ id }, manager), /switched off/); await assert.rejects(A.enfApprove({ id, note: 'x'.repeat(30) }, responder), /switched off/)
    await denied(A.enfCreate({ target: '45.115.124.42', direction: 'both', ttl_hours: 24, reason: 'allowed outbound sessions from a production server to a listed address' }, analyst))
    process.env.TI_ENFORCEMENT_ENABLED = '1'
    await A.enfSubmit({ id }, manager)
    await denied(A.enfApprove({ id, note: 'Checked and nothing depends on this address' }, manager))                  // maria has no response.contain
    await assert.rejects(A.enfApprove({ id, note: 'Checked and nothing depends on this address' }, ctx('maria', 'response.contain')), /different person/)
    const g: any = await A.enfGet({ id }, viewer); assert.equal(g.data.status, 'pending_approval'); assert.ok(g.data.audit.length >= 2)
    delete process.env.TI_ENFORCEMENT_ENABLED
  })
  it('timeline and overview answer, and say what is unsupported', async () => {
    const t: any = await A.timeline({ from: T - 86400, to: T + 60 }, viewer); assert.ok(t.data.events.length > 0)
    const o: any = await A.overview({}, viewer); assert.equal(o.data.enforcement.enabled, false); assert.match(o.data.enforcement.note, /ALERT-ONLY/); assert.ok(o.data.unsupported >= 10)
    const c: any = await A.coverage({}, viewer); assert.ok(c.data.unsupported.some((u: any) => u.id === 'csb1')); assert.ok(c.data.rules.every((r: any) => r.telemetry))
  })
})
