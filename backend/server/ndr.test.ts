import test from 'node:test'
import assert from 'node:assert/strict'
import { freshness } from './ndr.ts'
import { hash32, isPrivateIp, modelOf, panModel, panSeverity, severityFor, alertRisk } from './threatModel.ts'
import { quantise } from './soc.ts'

test('freshness: unknown when there is no timestamp, never healthy by default', () => {
  assert.equal(freshness(null), 'unknown')
  assert.equal(freshness(10), 'healthy')
  assert.equal(freshness(300), 'healthy')
  assert.equal(freshness(301), 'degraded')
  assert.equal(freshness(3601), 'down')
})

test('firewall threat categories map to a category and ATT&CK technique; unknown ones do not invent detail', () => {
  assert.equal(panModel('brute-force').mitre.techniqueId, 'T1110')
  assert.equal(panModel('code-execution').category, 'exploitation')
  assert.equal(panModel('something-new').mitre.techniqueId, 'T1190')
  assert.equal(panSeverity('informational'), 'info')
  assert.equal(panSeverity('critical'), 'critical')
})

test('severity escalation only for the documented row characteristics', () => {
  assert.equal(severityFor('medium', 'port_scan', {}), 'medium')
  assert.equal(severityFor('medium', 'high_risk_app', { risk: 5, sessions: 10 }), 'high')
  assert.equal(severityFor('medium', 'high_risk_app', { risk: 5, sessions: 100 }), 'critical')
  assert.equal(severityFor('high', 'large_outbound', { sent: 11 * 1024 ** 3 }), 'critical')
  assert.ok(alertRisk('critical', {}) <= 99)
})

test('alert ids are stable, detection models fall back safely, private ranges are recognised', () => {
  assert.equal(hash32('a|b'), hash32('a|b'))
  assert.notEqual(hash32('a|b'), hash32('a|c'))
  assert.equal(modelOf('does_not_exist').name, 'does_not_exist')
  assert.equal(isPrivateIp('192.168.6.173'), true)
  assert.equal(isPrivateIp('172.32.0.1'), false)
  assert.equal(isPrivateIp('8.8.8.8'), false)
})

test('alert generation works on a window that stays put between polls', () => {
  const a = quantise({ from: 1000 - 86400 + 7, to: 1_800_000_007 })
  const b = quantise({ from: 1000 - 86400 + 31, to: 1_800_000_031 })
  assert.deepEqual(a, b)
  assert.equal(a.to % 300, 0)
  const short = quantise({ from: 1_800_000_000 - 900, to: 1_800_000_000 + 41 })
  assert.equal(short.to % 60, 0)
})
