import { test } from 'node:test'
import assert from 'node:assert/strict'
import { classifyHost, type DetLite } from './host.ts'

const d = (id: number, rule: string, severity: string, o: Partial<DetLite> = {}): DetLite => ({ id, rule, category: rule.startsWith('ioc') ? 'ioc_match' : 'outbound', severity, status: 'open', indicator: null, action: 'allowed', direction: 'outbound', last_seen: 2000, first_seen: 1000, peer_ip: '192.0.2.1', ...o })
const base = { events: 500, feedFresh: true, feedNote: '', verdict: null }

test('NORMAL only with telemetry, a fresh feed and no open finding above informational', () => {
  const c = classifyHost({ ...base, detections: [] }); assert.equal(c.level, 'NORMAL'); assert.match(c.meaning, /No significant suspicious behavior/); assert.ok(c.caveats.join(' ').includes('processes, files, users, cron jobs'))
  assert.equal(classifyHost({ ...base, detections: [d(1, 'c2_beacon_port', 'informational')] }).level, 'NORMAL')   // established pattern
  assert.equal(classifyHost({ ...base, detections: [d(1, 'repeated_denied', 'medium', { status: 'false_positive' })] }).level, 'NORMAL')
})
test('UNKNOWN when nothing was logged, or when the feed itself is stale (never NORMAL on a dead feed)', () => {
  const none = classifyHost({ ...base, events: 0, detections: [] }); assert.equal(none.level, 'UNKNOWN'); assert.match(none.evidence.join(' '), /No firewall traffic events/)
  const stale = classifyHost({ ...base, feedFresh: false, feedNote: 'The newest traffic event is 90 min old', detections: [] }); assert.equal(stale.level, 'UNKNOWN'); assert.match(stale.evidence.join(' '), /90 min old/)
  assert.notEqual(classifyHost({ ...base, feedFresh: false, feedNote: 'stale', detections: [d(1, 'outbound_repeated', 'medium')] }).level, 'UNKNOWN')   // an existing finding is still shown
})
test('SUSPICIOUS for one finding; HIGH RISK for a critical one or independent signal families', () => {
  const s = classifyHost({ ...base, detections: [d(1, 'outbound_repeated', 'medium')] }); assert.equal(s.level, 'SUSPICIOUS'); assert.match(s.evidence[0], /#1 outbound repeated/)
  assert.equal(classifyHost({ ...base, detections: [d(1, 'ioc_ip_match', 'critical', { indicator: '1.2.3.4' })] }).level, 'HIGH_RISK')
  assert.equal(classifyHost({ ...base, detections: [d(1, 'ioc_ip_match', 'high', { indicator: '1.2.3.4' }), d(2, 'outbound_volume_spike', 'medium')] }).level, 'HIGH_RISK')
  // the same traffic seen by three rules is one family
  assert.equal(classifyHost({ ...base, detections: [d(1, 'c2_beacon_port', 'high'), d(2, 'outbound_repeated', 'medium'), d(3, 'unusual_port_outbound', 'medium')] }).level, 'SUSPICIOUS')
  assert.equal(classifyHost({ ...base, detections: [d(1, 'ioc_ip_match', 'high', { indicator: '1.1.1.1' }), d(2, 'ioc_ip_match', 'high', { indicator: '2.2.2.2' })] }).level, 'HIGH_RISK')
  assert.equal(classifyHost({ ...base, detections: [d(1, 'ioc_ip_match', 'low', { indicator: '1.1.1.1', action: 'denied' }), d(2, 'ioc_ip_match', 'low', { indicator: '2.2.2.2', action: 'denied' })] }).level, 'SUSPICIOUS')
})
test('weak indicators (file names) never count toward "several signals"', () => {
  const weak = (id: number, ind: string) => d(id, 'ioc_filename_match', 'low', { indicator: ind, confidence: 'weak', direction: 'outbound', action: 'allowed' })
  assert.equal(classifyHost({ ...base, detections: [weak(1, 'login.jsp'), weak(2, 'q.jsp'), weak(3, 'recon.jsp')] }).level, 'SUSPICIOUS')
  assert.equal(classifyHost({ ...base, detections: [weak(1, 'login.jsp'), d(2, 'ioc_ip_match', 'high', { indicator: '1.1.1.1', confidence: 'exact_indicator' })] }).level, 'SUSPICIOUS')
})
test('CONFIRMED COMPROMISE is reachable only through an analyst verdict, never by scoring', () => {
  const heavy = [d(1, 'ioc_ip_match', 'critical', { indicator: '1.1.1.1' }), d(2, 'c2_beacon_port', 'critical'), d(3, 'outbound_volume_spike', 'high'), d(4, 'multi_indicator_host', 'critical', { category: 'correlation' })]
  assert.equal(classifyHost({ ...base, detections: heavy }).level, 'HIGH_RISK')
  const c = classifyHost({ ...base, detections: heavy, verdict: { verdict: 'confirmed_compromise', by: 'alice', at: 5000, basis: 'Web shell found on the host by the server team' } })
  assert.equal(c.level, 'CONFIRMED_COMPROMISE'); assert.match(c.evidence[0], /alice/); assert.match(c.evidence[0], /Web shell/); assert.equal(c.analyst?.by, 'alice')
})
test('after an analyst closes the host as benign, only NEWER findings count', () => {
  const v = { verdict: 'benign_activity' as const, by: 'bob', at: 3000, basis: 'authorised pentest window' }
  assert.equal(classifyHost({ ...base, detections: [d(1, 'c2_beacon_port', 'high', { last_seen: 2500 })], verdict: v }).level, 'NORMAL')
  assert.equal(classifyHost({ ...base, detections: [d(1, 'c2_beacon_port', 'high', { last_seen: 3500 })], verdict: v }).level, 'SUSPICIOUS')
})
