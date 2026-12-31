import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { DEFAULT_RISK, assessRisk, loadRiskConfig, type RiskInput } from './risk.ts'
import { attackSuccess } from './payload.ts'

const base = (over: Partial<RiskInput> = {}): RiskInput => ({ detection_severity: 'high', events: 28, targets: [{ resolved: true, name: 'web-prod-01', environment: 'production', criticality: 'critical' }], outcome_state: 'blocked_or_reset', ml: { present: false }, detection_confidence: 'medium', ...over })

describe('calculated incident risk', () => {
  it('lists every component with its points, maximum and reason, and the total is their sum', () => {
    const r = assessRisk(base())
    assert.equal(r.score, r.components.reduce((a, c) => a + c.points, 0))
    assert.deepEqual(r.components.map((c) => c.name), ['detection_severity', 'frequency', 'breadth', 'target_criticality', 'target_environment', 'firewall_disposition', 'ml_anomaly', 'evidence_quality'])
    assert.ok(r.components.every((c) => c.reason.length > 5 && c.points >= 0 && c.points <= c.max))
    assert.ok(r.not_included.some((x) => /reputation/.test(x)) && r.not_included.some((x) => /AI confidence/.test(x)))
  })
  it('weights a critical production server above a low-criticality development server for the same detection', () => {
    const prod = assessRisk(base()), dev = assessRisk(base({ targets: [{ resolved: true, name: 'web-dev-01', environment: 'development', criticality: 'low' }] }))
    assert.ok(prod.score - dev.score >= 20, `${prod.score} vs ${dev.score}`)
  })
  it('an unmapped destination gets no criticality or environment weight, and says why; it never lowers priority', () => {
    const r = assessRisk(base({ targets: [{ resolved: false }] }))
    assert.equal(r.components.find((c) => c.name === 'target_criticality')!.points, 0); assert.match(r.components.find((c) => c.name === 'target_criticality')!.reason, /no destination could be mapped/)
    assert.equal(r.routing_severity, 'high', 'routing is never below the detection severity')
  })
  it('only ever RAISES the routing severity, by at most the configured number of steps', () => {
    const r = assessRisk(base({ detection_severity: 'low', outcome_state: 'possible_exploitation', events: 500, detection_confidence: 'high', targets: [{ resolved: true, environment: 'production', criticality: 'critical', name: 'a' }, { resolved: true, environment: 'production', criticality: 'critical', name: 'b' }, { resolved: true, environment: 'production', criticality: 'critical', name: 'c' }] }))
    assert.equal(r.level === 'critical' || r.level === 'high', true); assert.equal(r.routing_severity, 'medium', 'one step above low')
    assert.equal(assessRisk(base({ detection_severity: 'low' }), { ...DEFAULT_RISK, maxEscalation: 0 }).routing_severity, 'low')
    assert.equal(assessRisk(base({ detection_severity: 'critical', targets: [{ resolved: false }], events: 1, outcome_state: null, detection_confidence: null })).routing_severity, 'critical', 'a low calculated level never lowers a critical detection')
  })
  it('breadth and frequency add points; an AI confidence is not an input at all', () => {
    const one = assessRisk(base({ events: 1, targets: [{ resolved: false }] })), many = assessRisk(base({ events: 300, targets: Array.from({ length: 6 }, () => ({ resolved: false })) }))
    assert.ok(many.score > one.score); assert.equal(many.components.find((c) => c.name === 'breadth')!.points, 7)
    assert.ok(!('ai_confidence' in (assessRisk(base()) as any)))
  })
  it('thresholds are configurable and bad values are reported, leaving the defaults', () => {
    const ok = loadRiskConfig({ NDR_RISK_CUTS: '90,70,50,20', NDR_RISK_MAX_ESCALATION: '0', NDR_RISK_FREQUENCY: '5:3,50:8' })
    assert.deepEqual(ok.config.cuts, { critical: 90, high: 70, medium: 50, low: 20 }); assert.equal(ok.config.maxEscalation, 0); assert.deepEqual(ok.config.frequency, [[5, 3], [50, 8]]); assert.deepEqual(ok.problems, [])
    const bad = loadRiskConfig({ NDR_RISK_CUTS: '10,20,30,40', NDR_RISK_MAX_ESCALATION: '7', NDR_RISK_FREQUENCY: 'x' })
    assert.deepEqual(bad.config, DEFAULT_RISK); assert.equal(bad.problems.length, 3)
  })
})

describe('attack success assessment', () => {
  it('a reset or an allowed signature match is an attempt; "possible" needs returned data; "confirmed" needs an analyst', () => {
    assert.equal(attackSuccess('blocked_or_reset', 'unverified').value, 'attempted')
    assert.equal(attackSuccess('attempt_observed', 'unverified').value, 'attempted')
    assert.equal(attackSuccess('possible_exploitation', 'unverified').value, 'possible')
    assert.equal(attackSuccess('attempt_observed', 'suspected').value, 'possible')
    assert.equal(attackSuccess('blocked_or_reset', 'confirmed_by_analyst').value, 'confirmed')
    assert.equal(attackSuccess('inconclusive', 'unverified').value, 'unknown'); assert.equal(attackSuccess(null, null).value, 'unknown')
  })
  it('never asserts success in its wording for an attempt', () => {
    for (const o of ['blocked_or_reset', 'attempt_observed', 'inconclusive']) assert.doesNotMatch(attackSuccess(o, 'unverified').text, /was successful|is compromised|has been compromised/i)
  })
})
