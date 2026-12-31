import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { DEFAULT_OPS, classify, evaluate, opsTargets, reconcile, validateOps, type OpsRow, type OpsSnapshot } from './ops.ts'
import { buildOpsPayload, buildUpdatePayload, renderOpsSlack, renderOpsText, renderUpdateText } from './payload.ts'
import { DEFAULT_SETTINGS, explain, inCidr, overrideMatches, validateSettings, type Channel } from './policy.ts'

// SYNTHETIC measurements only: nothing here is read from or written to any real system.
const healthy = (): OpsSnapshot => ({
  at: 1_000_000, clickhouse: { ok: true }, traffic: { ageSec: 5 }, threat: { ageSec: 600 },
  kafka: { consumers: [{ table: 'traffic_kafka', lastPollAgeSec: 3, exceptionAgeSec: null, exceptionText: null }, { table: 'threat_kafka', lastPollAgeSec: 4, exceptionAgeSec: null, exceptionText: null }] },
  scorer: { tablesPresent: true, everRan: true, lastOkAgeSec: 60, failedRecent: 0, lagSec: 700 },
  notifier: { heartbeatAgeSec: 10, passErrors: {}, backlog: 0, oldestPendingAgeSec: null, deadRecent: 0 },
  channels: [{ id: 'slack', enabled: true, configured: true, consecutiveFailures: 0, lastOkAgeSec: 120 }],
})
const keys = (s: OpsSnapshot) => evaluate(s, DEFAULT_OPS).map((f) => f.key).sort()

describe('operational evaluation', () => {
  it('reports nothing for a healthy pipeline', () => assert.deepEqual(keys(healthy()), []))
  it('flags stale traffic and says that silence is not safety', () => {
    const s = healthy(); s.traffic = { ageSec: 3000 }
    const f = evaluate(s, DEFAULT_OPS).find((x) => x.key === 'telemetry_stale:traffic')!
    assert.equal(f.severity, 'high'); assert.match(f.detail, /does NOT mean/); assert.match(f.detail, /may have stopped sending/)
  })
  it('blames the pipeline when a Kafka consumer is also unhealthy', () => {
    const s = healthy(); s.traffic = { ageSec: 3000 }; s.kafka!.consumers[0].lastPollAgeSec = 4000
    assert.match(evaluate(s, DEFAULT_OPS).find((x) => x.key === 'telemetry_stale:traffic')!.detail, /pipeline is the likely cause/)
    assert.ok(keys(s).includes('kafka_consumer_stalled:traffic_kafka'))
  })
  it('does not monitor threat freshness by default (sparse by nature) but can', () => {
    const s = healthy(); s.threat = { ageSec: 999_999 }
    assert.deepEqual(keys(s), [])
    assert.ok(evaluate(s, { ...DEFAULT_OPS, thresholds: { ...DEFAULT_OPS.thresholds, threat_stale_sec: 3600 } }).some((f) => f.key === 'telemetry_stale:threat'))
  })
  it('a consumer exception is medium and keeps the text', () => {
    const s = healthy(); s.kafka!.consumers[1].exceptionAgeSec = 60; s.kafka!.consumers[1].exceptionText = 'MEMORY_LIMIT_EXCEEDED'
    const f = evaluate(s, DEFAULT_OPS).find((x) => x.key === 'kafka_consumer_exception:threat_kafka')!
    assert.equal(f.severity, 'medium'); assert.match(f.detail, /MEMORY_LIMIT_EXCEEDED/)
  })
  it('flags a stalled scorer, failing runs and latency, but only when the ML tables exist and have run', () => {
    const s = healthy(); s.scorer!.lastOkAgeSec = 5000; s.scorer!.lagSec = 9000
    assert.deepEqual(keys(s), ['detection_latency', 'scorer_stalled'])
    const t = healthy(); t.scorer!.failedRecent = 4
    assert.deepEqual(keys(t), ['scorer_failing'])
    const u = healthy(); u.scorer = { tablesPresent: false, everRan: false, lastOkAgeSec: null, failedRecent: 0, lagSec: null }
    assert.deepEqual(keys(u), []); u.scorer = { tablesPresent: true, everRan: false, lastOkAgeSec: null, failedRecent: 0, lagSec: null }; assert.deepEqual(keys(u), [])
  })
  it('ClickHouse down is critical and suppresses freshness findings it cannot measure', () => {
    const s = healthy(); s.clickhouse = { ok: false, error: 'connect ECONNREFUSED' }; s.traffic = null
    assert.deepEqual(keys(s), ['clickhouse_unreachable']); assert.equal(evaluate(s, DEFAULT_OPS)[0].severity, 'critical')
  })
  it('notifier problems: lost heartbeat, failing passes, backlog, stalled queue, dead jobs', () => {
    const s = healthy(); s.notifier = { heartbeatAgeSec: 900, passErrors: { sync: 'boom', mirror: 'x' }, backlog: 500, oldestPendingAgeSec: 4000, deadRecent: 2 }
    assert.deepEqual(keys(s), ['notification_backlog', 'notification_dead_jobs', 'notification_stalled', 'notifier_heartbeat_lost', 'notifier_pass_failing:mirror', 'notifier_pass_failing:sync'])
    const never = healthy(); never.notifier.heartbeatAgeSec = null
    assert.match(evaluate(never, DEFAULT_OPS)[0].detail, /never reported/)
  })
  it('channel failures: consecutive failures and an enabled channel without a secret', () => {
    const s = healthy(); s.channels[0].consecutiveFailures = 3
    assert.deepEqual(keys(s), ['channel_delivery_failing:slack'])
    const t = healthy(); t.channels[0].configured = false
    assert.deepEqual(keys(t), ['channel_not_configured:slack'])
    const u = healthy(); u.channels[0].enabled = false; u.channels[0].consecutiveFailures = 9
    assert.deepEqual(keys(u), [])
  })
})

describe('pipeline state classification', () => {
  const st = (s: OpsSnapshot) => classify(s, evaluate(s, DEFAULT_OPS)).state
  it('distinguishes the four situations', () => {
    assert.equal(st(healthy()), 'no_suspicious_activity')
    const a = healthy(); a.traffic = { ageSec: 5000 }; assert.equal(st(a), 'no_telemetry')
    const b = healthy(); b.scorer!.lastOkAgeSec = 5000; assert.equal(st(b), 'processing_failed')
    const c = healthy(); c.channels[0].consecutiveFailures = 5; assert.equal(st(c), 'notification_failed')
    const d = healthy(); d.clickhouse = { ok: false }; d.traffic = null; assert.equal(st(d), 'unknown')
  })
  it('no telemetry outranks everything else, and an unmeasurable freshness is unknown, never healthy', () => {
    const s = healthy(); s.traffic = { ageSec: 5000 }; s.channels[0].consecutiveFailures = 5; s.scorer!.lastOkAgeSec = 5000
    assert.equal(st(s), 'no_telemetry')
    const u = healthy(); u.traffic = null; assert.equal(st(u), 'unknown')
  })
  it('a failing alert sync counts as processing failure', () => { const s = healthy(); s.notifier.passErrors = { sync: 'ClickHouse timeout' }; assert.equal(st(s), 'processing_failed') })
})

describe('state machine', () => {
  const T = 1_000_000
  const f = (key = 'scorer_stalled', severity: 'high' | 'medium' | 'low' | 'critical' = 'high') => ({ key, category: 'detection' as const, severity, title: 't', detail: 'd' })
  const row = (over: Partial<OpsRow> = {}): OpsRow => ({ key: 'scorer_stalled', category: 'detection', severity: 'high', title: 't', detail: 'd', status: 'open', opened_at: T - 1000, last_seen: T - 10, episode: 1, notified_at: T - 1000, last_notified_at: T - 1000, resolved_at: null, resolved_notified: false, ...over })
  it('notifies once when a condition opens, not on every pass', () => {
    assert.deepEqual(reconcile([], [f()], DEFAULT_OPS, T).notify, [{ key: 'scorer_stalled', state: 'open' }])
    assert.deepEqual(reconcile([row()], [f()], DEFAULT_OPS, T).notify, [])
  })
  it('reminds only after the configured interval', () => {
    assert.deepEqual(reconcile([row({ last_notified_at: T - 7 * 3600 })], [f()], DEFAULT_OPS, T).notify, [{ key: 'scorer_stalled', state: 'reminder' }])
    assert.deepEqual(reconcile([row({ last_notified_at: T - 7 * 3600 })], [f()], { ...DEFAULT_OPS, renotify_hours: 0 }, T).notify, [])
  })
  it('severity increase notifies again; below the minimum severity stays in-app', () => {
    assert.deepEqual(reconcile([row({ severity: 'medium' })], [f('scorer_stalled', 'high')], DEFAULT_OPS, T).notify, [{ key: 'scorer_stalled', state: 'open' }])
    const low = reconcile([], [f('x', 'low')], DEFAULT_OPS, T)
    assert.deepEqual(low.notify, []); assert.equal(low.upsert.length, 1)          // recorded and visible, never discarded
  })
  it('resolves only after the damping period, and sends recovery only if the opening was announced', () => {
    assert.deepEqual(reconcile([row({ last_seen: T - 60 })], [], DEFAULT_OPS, T), { upsert: [], resolve: [], notify: [] })   // flapping: still inside the grace period
    assert.deepEqual(reconcile([row({ last_seen: T - 600 })], [], DEFAULT_OPS, T), { upsert: [], resolve: ['scorer_stalled'], notify: [{ key: 'scorer_stalled', state: 'resolved' }] })
    assert.deepEqual(reconcile([row({ last_seen: T - 600, notified_at: null })], [], DEFAULT_OPS, T).notify, [])
    assert.deepEqual(reconcile([row({ last_seen: T - 600 })], [], { ...DEFAULT_OPS, send_recovery: false }, T).notify, [])
  })
  it('a resolved condition that returns is announced again as a new episode', () => {
    assert.deepEqual(reconcile([row({ status: 'resolved' })], [f()], DEFAULT_OPS, T).notify, [{ key: 'scorer_stalled', state: 'open' }])
  })
})

describe('operational notice targets (no self-alerting loop)', () => {
  const ch = (id: string, over: Partial<Channel> = {}): Channel => ({ id, kind: id as any, name: id, enabled: true, configured: true, min_severity: 'high', ...over })
  it('never sends a channel-failure notice into the failing channel, nor into any channel that is itself failing', () => {
    const chans = [ch('slack'), ch('teams'), ch('email')]
    assert.deepEqual(opsTargets('channel_delivery_failing:slack', 'high', DEFAULT_OPS, chans, new Set(['slack'])).map((c) => c.id), ['teams', 'email'])
    assert.deepEqual(opsTargets('scorer_stalled', 'high', DEFAULT_OPS, chans, new Set(['teams'])).map((c) => c.id), ['slack', 'email'])
    assert.deepEqual(opsTargets('channel_delivery_failing:slack', 'high', DEFAULT_OPS, [ch('slack')], new Set(['slack'])), [])          // nothing left: in-app only
  })
  it('respects disabled, unconfigured and policy-excluded channels', () => {
    const chans = [ch('slack', { enabled: false }), ch('teams', { configured: false }), ch('email')]
    assert.deepEqual(opsTargets('scorer_stalled', 'high', DEFAULT_OPS, chans, new Set()).map((c) => c.id), ['email'])
    assert.deepEqual(opsTargets('scorer_stalled', 'high', { ...DEFAULT_OPS, channels: ['slack'] }, [ch('slack'), ch('email')], new Set()).map((c) => c.id), ['slack'])
  })
})

describe('operational settings validation and payloads', () => {
  it('accepts valid settings and rejects out-of-range values and unknown channels', () => {
    const ok = validateOps({ min_severity: 'high', thresholds: { traffic_stale_sec: 900 }, channels: ['slack'] }, ['slack'])
    assert.equal(ok.min_severity, 'high'); assert.equal(ok.thresholds.traffic_stale_sec, 900); assert.equal(ok.thresholds.scorer_stale_sec, DEFAULT_OPS.thresholds.scorer_stale_sec)
    assert.throws(() => validateOps({ thresholds: { traffic_stale_sec: 5 } }, []), /traffic_stale_sec/)
    assert.throws(() => validateOps({ channels: ['nope'] }, ['slack']), /unknown channel/)
    assert.throws(() => validateOps({ min_severity: 'urgent' }, []), /min_severity/)
  })
  it('operational payloads are labelled as operational, mask secrets, and link to Data Health', () => {
    const p = buildOpsPayload({ key: 'k', category: 'pipeline', severity: 'high', title: 'T', detail: 'POST https://example.invalid/slack-webhook failed password=hunter2', opened_at: 1_700_000_000 }, 'open', 'https://ndr.example.test/')
    assert.ok(!p.detail.includes('abcdefghijklmnopqrstuvwx') && !p.detail.includes('hunter2'))
    assert.equal(p.link, 'https://ndr.example.test/health'); assert.match(p.note, /not a security detection/)
    assert.match(renderOpsText(p), /NDR OPERATIONS \[HIGH\]/); assert.match(JSON.stringify(renderOpsSlack(p)), /Open Data Health/)
    assert.match(renderOpsText({ ...p, state: 'resolved' }), /\[RESOLVED\]/)
  })
  it('update payloads carry actor and comment and never invent an assignee', () => {
    const u = buildUpdatePayload({ id: 'abc123abc123', severity: 'high', category: 'port_scan', asset: '10.1.1.1' }, 'assigned', 'alice', 'bob', 'taking this', 'https://x.test')
    assert.match(renderUpdateText(u), /assigned to bob by alice/); assert.equal(u.link, 'https://x.test/ml/alerts/abc123abc123')
  })
})

describe('notification policy overrides', () => {
  const ch = (id: string, over: Partial<Channel> = {}): Channel => ({ id, kind: id as any, name: id, enabled: true, configured: true, min_severity: 'low', ...over })
  const T = 1_700_000_000
  const alert = (over: Record<string, unknown> = {}) => ({ id: 'a1', severity: 'medium', status: 'new', first_seen: T - 60, category: 'port_scan', direction: 'inbound', asset: '10.20.1.5', src_ip: '203.0.113.9', ...over }) as any
  const withOv = (overrides: any[], environments: any = { prod: ['10.20.0.0/16'] }) => validateSettings({ ...DEFAULT_SETTINGS, overrides, environments }, ['slack'])

  it('CIDR and exact-address matching', () => {
    assert.ok(inCidr('10.20.1.5', '10.20.0.0/16')); assert.ok(!inCidr('10.21.1.5', '10.20.0.0/16')); assert.ok(inCidr('1.2.3.4', '1.2.3.4')); assert.ok(inCidr('9.9.9.9', '0.0.0.0/0')); assert.ok(!inCidr('::1', '10.0.0.0/8'))
  })
  it('an override with no criteria matches nothing; criteria are ANDed', () => {
    const envs = { prod: ['10.20.0.0/16'] }
    assert.ok(!overrideMatches({ name: 'x', match: {}, mode: 'none' }, alert(), envs))
    assert.ok(overrideMatches({ name: 'x', match: { categories: ['port_scan'], environments: ['prod'] }, mode: 'immediate' }, alert(), envs))
    assert.ok(!overrideMatches({ name: 'x', match: { categories: ['port_scan'], environments: ['prod'] }, mode: 'immediate' }, alert({ asset: '192.168.1.1' }), envs))
    assert.ok(!overrideMatches({ name: 'x', match: { categories: ['long_session'], environments: ['prod'] }, mode: 'immediate' }, alert(), envs))
  })
  it('a medium alert on a production asset can notify immediately, while elsewhere it stays a digest', () => {
    const s = withOv([{ name: 'prod scans', match: { categories: ['port_scan'], environments: ['prod'] }, mode: 'immediate', min_severity: 'medium', channels: ['slack'] }])
    const d = explain(alert(), s, [ch('slack')], T)
    assert.equal(d.plans.length, 1); assert.equal(d.plans[0].dedupe, 'a:a1:slack:medium'); assert.match(d.reason, /prod scans/)
    const other = explain(alert({ asset: '192.168.9.9' }), s, [ch('slack')], T)
    assert.equal(other.plans.length, 0); assert.match(other.reason, /digest/)
  })
  it('a "none" override suppresses visibly, with the override name as the reason', () => {
    const s = withOv([{ name: 'lab noise', match: { assets: ['10.20.1.0/24'] }, mode: 'none' }])
    const d = explain(alert({ severity: 'high' }), s, [ch('slack')], T)
    assert.equal(d.plans.length, 0); assert.match(d.reason, /lab noise/); assert.equal(d.override, 'lab noise')
  })
  it('every non-notification has a stated reason', () => {
    const chans = [ch('slack')]
    assert.match(explain(alert({ suppressed: true }), DEFAULT_SETTINGS, chans, T).reason, /suppressed by an analyst/)
    assert.match(explain(alert({ status: 'acknowledged' }), DEFAULT_SETTINGS, chans, T).reason, /acknowledged/)
    assert.match(explain(alert({ first_seen: T - 99999 }), DEFAULT_SETTINGS, chans, T).reason, /stale/)
    assert.match(explain(alert({ severity: 'informational' }), DEFAULT_SETTINGS, chans, T).reason, /"none"/)
    assert.match(explain(alert({ severity: 'high' }), DEFAULT_SETTINGS, [ch('slack', { enabled: false })], T).reason, /no channel is enabled/)
    assert.match(explain(alert({ severity: 'high' }), DEFAULT_SETTINGS, chans, T).reason, /^immediate/)
  })
  it('default critical and high routing is unchanged by the new fields (immediate)', () => {
    for (const sev of ['critical', 'high']) assert.equal(explain(alert({ severity: sev }), DEFAULT_SETTINGS, [ch('slack')], T).plans.length, 1)
  })
  it('validation rejects bad overrides', () => {
    const v = (o: any, e: any = { prod: ['10.0.0.0/8'] }) => () => validateSettings({ ...DEFAULT_SETTINGS, overrides: [o], environments: e }, ['slack'])
    assert.throws(v({ name: 'x', match: {}, mode: 'none' }), /at least one match criterion/)
    assert.throws(v({ name: 'x', match: { environments: ['nope'] }, mode: 'none' }), /unknown environment/)
    assert.throws(v({ name: 'x', match: { assets: ['10.0.0.0/99'] }, mode: 'none' }), /not an IPv4/)
    assert.throws(v({ name: 'x', match: { categories: ['a'] }, mode: 'digest' }), /mode must be/)
    assert.throws(v({ name: '', match: { categories: ['a'] }, mode: 'none' }), /name is required/)
    assert.throws(v({ name: 'x', match: { directions: ['sideways'] }, mode: 'none' }), /directions/)
    assert.throws(() => validateSettings({ ...DEFAULT_SETTINGS, environments: { 'bad name!': ['10.0.0.0/8'] } }, ['slack']), /environment name/)
    assert.throws(() => validateSettings({ ...DEFAULT_SETTINGS, environments: { prod: ['not-an-ip'] } }, ['slack']), /not an IPv4/)
    assert.throws(() => validateSettings({ ...DEFAULT_SETTINGS, overrides: new Array(51).fill({ name: 'x', match: { categories: ['a'] }, mode: 'none' }) }, ['slack']), /at most 50/)
  })
})
