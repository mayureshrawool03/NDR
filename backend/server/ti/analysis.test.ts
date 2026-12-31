import { test } from 'node:test'
import assert from 'node:assert/strict'
import { apiRateVerdict, beaconVerdict, correlate, iocMatchSeverity, mad, median, regularity, volumeVerdict } from './analysis.ts'

const ip = { critical_repeat: 3, repeat_denied_high: 20 }
const bp = { min_count: 20, max_targets: 2, critical_count: 100, established_days: 2 }

test('IOC match severity follows direction and firewall action, never address ownership', () => {
  assert.equal(iocMatchSeverity({ direction: 'outbound', allowed: 1, denied: 0 }, ip).severity, 'high')
  assert.equal(iocMatchSeverity({ direction: 'outbound', allowed: 5, denied: 0 }, ip).severity, 'critical')
  assert.equal(iocMatchSeverity({ direction: 'outbound', allowed: 0, denied: 3 }, ip).severity, 'medium')
  assert.equal(iocMatchSeverity({ direction: 'outbound', allowed: 0, denied: 40 }, ip).severity, 'high')
  assert.equal(iocMatchSeverity({ direction: 'inbound', allowed: 2, denied: 0 }, ip).severity, 'high')
  assert.equal(iocMatchSeverity({ direction: 'inbound', allowed: 0, denied: 5 }, ip).severity, 'low')
  assert.equal(iocMatchSeverity({ direction: 'inbound', allowed: 0, denied: 500 }, ip).severity, 'medium')
  assert.equal(iocMatchSeverity({ direction: 'unknown', allowed: 0, denied: 5 }, ip).severity, 'low')
  assert.equal(iocMatchSeverity({ direction: 'inbound', allowed: 1, denied: 0, environment: 'production' }, ip).severity, 'critical')
  assert.ok(!/aws|cloud|cdn|amazon/i.test(iocMatchSeverity({ direction: 'outbound', allowed: 1, denied: 0 }, ip).why))
})

test('beaconing follows the addendum thresholds exactly', () => {
  assert.equal(beaconVerdict({ count: 19, targets: 1, allowed: 19, denied: 0, establishedDays: 0 }, bp).severity, null)
  assert.equal(beaconVerdict({ count: 20, targets: 3, allowed: 20, denied: 0, establishedDays: 0 }, bp).severity, null)
  assert.equal(beaconVerdict({ count: 20, targets: 2, allowed: 20, denied: 0, establishedDays: 0 }, bp).severity, 'high')
  assert.equal(beaconVerdict({ count: 99, targets: 1, allowed: 99, denied: 0, establishedDays: 0 }, bp).severity, 'high')
  assert.equal(beaconVerdict({ count: 100, targets: 1, allowed: 100, denied: 0, establishedDays: 0 }, bp).severity, 'critical')
  assert.equal(beaconVerdict({ count: 150, targets: 2, allowed: 150, denied: 0, establishedDays: 0 }, bp).severity, 'high')   // critical needs exactly one target
})

test('false-positive handling: an established pattern is informational; a fully denied window is one level lower', () => {
  const v = beaconVerdict({ count: 400, targets: 1, allowed: 400, denied: 0, establishedDays: 3 }, bp)
  assert.equal(v.severity, 'informational'); assert.equal(v.established, true); assert.match(v.why, /established/)
  assert.equal(beaconVerdict({ count: 120, targets: 1, allowed: 0, denied: 120, establishedDays: 0 }, bp).severity, 'high')
  assert.equal(beaconVerdict({ count: 30, targets: 1, allowed: 0, denied: 30, establishedDays: 0 }, bp).severity, 'medium')
})

test('regularity: a jittered beacon is periodic, a browser-like burst is not, few samples say nothing', () => {
  const beacon = Array.from({ length: 30 }, (_, i) => i * 30 + (i % 3)), r = regularity(beacon, 0.6)
  assert.equal(r.periodic, true); assert.ok(r.cv! < 0.1); assert.ok(r.median_gap_sec! >= 29 && r.median_gap_sec! <= 31)
  const burst = [0, 1, 1, 2, 90, 91, 91, 92, 93, 400, 401, 405, 800, 801, 802, 803], b = regularity(burst, 0.6)
  assert.equal(b.periodic, false)
  assert.equal(regularity([1, 2, 3], 0.6).periodic, null)
  assert.equal(regularity([], 0.6).samples, 0)
})

test('volume: needs a real baseline; spikes are measured against the host\'s own median', () => {
  const base = Array.from({ length: 48 }, (_, i) => 10_000_000 + (i % 5) * 1_000_000)
  const p = { min_bytes: 100_000_000, factor: 5, min_baseline_hours: 24 }
  assert.equal(volumeVerdict(50_000_000, base, p).status, 'below_minimum')
  assert.equal(volumeVerdict(300_000_000, base.slice(0, 10), p).status, 'insufficient_baseline')
  const a = volumeVerdict(300_000_000, base, p); assert.equal(a.anomaly, true); assert.equal(a.severity, 'high'); assert.ok(a.ratio! > 20)
  assert.equal(volumeVerdict(120_000_000, base, { ...p, factor: 20 }).anomaly, false)
  assert.equal(volumeVerdict(200_000_000, Array.from({ length: 48 }, () => 150_000_000), p).anomaly, false)   // a host that always sends this much
  assert.equal(median([1, 3, 2]), 2); assert.equal(mad([1, 2, 3, 4, 100]), 1)
})

test('API request rate: absolute floor and baseline factor both apply', () => {
  const p = { min_sessions: 600, factor: 4 }
  assert.equal(apiRateVerdict(500, 10, p).anomaly, false)
  assert.equal(apiRateVerdict(700, 300, p).anomaly, false)          // busy but within 4x of the busiest ordinary source
  assert.equal(apiRateVerdict(2000, 300, p).anomaly, true)
  assert.equal(apiRateVerdict(700, null, p).anomaly, true); assert.match(apiRateVerdict(700, null, p).why, /no baseline/)
})

test('weak indicators never corroborate anything', () => {
  const w = (id: number, ind: string) => ({ id, rule: 'ioc_filename_match', severity: 'low', peer_ip: null, indicator: ind, category: 'ioc_match', status: 'open', confidence: 'weak' })
  assert.equal(correlate([w(1, 'a.jsp'), w(2, 'b.jsp'), w(3, 'c.jsp')], { min_kinds: 2, min_iocs: 3 }).correlated, false)
})
test('correlation counts independent signals, not repeats', () => {
  const f = (id: number, rule: string, ind: string | null = null, category = 'outbound') => ({ id, rule, severity: 'high', peer_ip: null, indicator: ind, category, status: 'open' })
  assert.equal(correlate([f(1, 'c2_beacon_port'), f(2, 'c2_beacon_port'), f(3, 'c2_beacon_port')], { min_kinds: 2, min_iocs: 3 }).correlated, false)
  assert.equal(correlate([f(1, 'c2_beacon_port'), f(2, 'ioc_ip_match', '1.2.3.4', 'ioc_match')], { min_kinds: 2, min_iocs: 3 }).correlated, true)
  // the same traffic seen by three rules is ONE signal
  assert.equal(correlate([f(1, 'c2_beacon_port'), f(2, 'outbound_repeated'), f(3, 'repeated_denied')], { min_kinds: 2, min_iocs: 3 }).correlated, false)
  assert.equal(correlate([f(1, 'c2_beacon_port'), f(2, 'unusual_port_outbound')], { min_kinds: 2, min_iocs: 3 }).correlated, false)
  assert.equal(correlate([f(1, 'unusual_port_outbound'), f(2, 'outbound_volume_spike')], { min_kinds: 2, min_iocs: 3 }).correlated, true)
  assert.equal(correlate([f(1, 'ioc_ip_match', '1.1.1.1', 'ioc_match'), f(2, 'ioc_ip_match', '2.2.2.2', 'ioc_match'), f(3, 'ioc_ip_match', '3.3.3.3', 'ioc_match')], { min_kinds: 2, min_iocs: 3 }).correlated, true)
  assert.equal(correlate([{ ...f(1, 'c2_beacon_port'), status: 'false_positive' }, f(2, 'outbound_volume_spike')], { min_kinds: 2, min_iocs: 3 }).correlated, false)
})
