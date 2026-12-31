import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { CATALOG, RULE_IDS, validateAllow, validateBacktest, validateRuleChange } from './rules.ts'

describe('rule catalogue', () => {
  it('has unique ids, defaults inside their bounds, and sane bounds', () => {
    assert.equal(RULE_IDS.size, CATALOG.length)
    for (const r of CATALOG) {
      assert.ok(r.name && r.description && r.limitations && r.required_telemetry.length, `${r.id} documents itself`)
      assert.ok(['traffic', 'threat'].includes(r.group))
      for (const p of r.params) { assert.ok(p.min < p.max, `${r.id}.${p.key}`); assert.ok(p.default >= p.min && p.default <= p.max, `${r.id}.${p.key} default`); assert.ok(['rules', 'campaign'].includes(p.target)) }
    }
  })
})

describe('rule change validation', () => {
  it('accepts in-bounds values and returns only whitelisted, typed parameters', () => {
    assert.deepEqual(validateRuleChange('port_scan', { params: { min_dports: 80 } }), { enabled: null, params: { min_dports: 80 } })
    assert.deepEqual(validateRuleChange('repeated_denied', { params: { min_deny_ratio: 0.7 } }).params, { min_deny_ratio: 0.7 })
    assert.deepEqual(validateRuleChange('port_scan', { enabled: false }), { enabled: false, params: null })
  })
  it('rejects unknown rules and parameters, out-of-range and non-numeric values, fractions for integers, and empty changes', () => {
    assert.throws(() => validateRuleChange('nope', { enabled: true }), /unknown rule/)
    assert.throws(() => validateRuleChange('port_scan', { params: { sneaky: 1 } }), /no tunable parameter/)
    assert.throws(() => validateRuleChange('port_scan', { params: { min_dports: 1 } }), /between/)
    assert.throws(() => validateRuleChange('port_scan', { params: { min_dports: 1e9 } }), /between/)
    assert.throws(() => validateRuleChange('port_scan', { params: { min_dports: '80' } }), /must be a number/)
    assert.throws(() => validateRuleChange('port_scan', { params: { min_dports: NaN } }), /must be a number/)
    assert.throws(() => validateRuleChange('port_scan', { params: { min_dports: 80.5 } }), /whole number/)
    assert.throws(() => validateRuleChange('port_scan', { params: [] as any }), /object/)
    assert.throws(() => validateRuleChange('port_scan', { enabled: 'yes' }), /true or false/)
    assert.throws(() => validateRuleChange('port_scan', {}), /nothing to change/)
  })
  it('a rule with no parameters can only be enabled or disabled', () => {
    assert.throws(() => validateRuleChange('critical_signature', { params: { x: 1 } }), /no tunable parameter/)
    assert.equal(validateRuleChange('critical_signature', { enabled: false }).enabled, false)
  })
})

describe('allow-list validation', () => {
  const ok = (o: Record<string, unknown> = {}) => ({ rule_id: 'port_scan', entity_type: 'src', entity: '203.0.113.9', reason: 'authorised scanner', expires_days: 30, ...o })
  it('accepts a scoped, reasoned, expiring exception', () => assert.deepEqual(validateAllow(ok()), { rule_id: 'port_scan', entity_type: 'src', entity: '203.0.113.9', reason: 'authorised scanner', days: 30 }))
  it('accepts a rule id, a category or * as scope', () => { for (const r of ['*', 'port_scan', 'port_scan']) validateAllow(ok({ rule_id: r })); assert.throws(() => validateAllow(ok({ rule_id: 'made_up' })), /known rule id/) })
  it('requires an expiry within a year and a real reason: there are no permanent exceptions', () => {
    for (const d of [undefined, null, 0, -1, 366, 'x', NaN]) assert.throws(() => validateAllow(ok({ expires_days: d })), /expires_days/)
    assert.throws(() => validateAllow(ok({ reason: 'ok' })), /reason/)
    assert.throws(() => validateAllow(ok({ reason: '   ' })), /reason/)
  })
  it('validates entity shape and refuses overly broad networks', () => {
    assert.throws(() => validateAllow(ok({ entity: 'not-an-ip' })), /IPv4/)
    assert.throws(() => validateAllow(ok({ entity: '10.0.0.0/24' })), /single addresses/)
    assert.throws(() => validateAllow(ok({ entity_type: 'cidr', entity: '10.0.0.5' })), /prefix/)
    assert.throws(() => validateAllow(ok({ entity_type: 'cidr', entity: '0.0.0.0/0' })), /larger than/)
    assert.throws(() => validateAllow(ok({ entity_type: 'cidr', entity: '10.0.0.0/8' })), /larger than/)
    assert.throws(() => validateAllow(ok({ rule_id: '*', entity_type: 'cidr', entity: '10.0.0.0/20' })), /larger than \/24/)
    validateAllow(ok({ entity_type: 'cidr', entity: '10.0.0.0/16' })); validateAllow(ok({ rule_id: '*', entity_type: 'cidr', entity: '10.0.0.0/24' }))
    assert.throws(() => validateAllow(ok({ entity_type: 'host' })), /entity_type/)
  })
})

describe('backtest validation', () => {
  it('defaults to 24 hours, applies the same bounds as a real change, and caps the window', () => {
    assert.deepEqual(validateBacktest({ rule_id: 'port_scan', params: { min_dports: 100 } }), { rule_id: 'port_scan', enabled: true, params: { min_dports: 100 }, hours: 24 })
    assert.equal(validateBacktest({ rule_id: 'port_scan', enabled: false, hours: 6 }).enabled, false)
    assert.throws(() => validateBacktest({ rule_id: 'port_scan', hours: 48 }), /hours/)
    assert.throws(() => validateBacktest({ rule_id: 'port_scan', hours: 0 }), /hours/)
    assert.throws(() => validateBacktest({ rule_id: 'port_scan', params: { min_dports: 1 } }), /between/)
    assert.throws(() => validateBacktest({ rule_id: 'x' }), /unknown rule/)
  })
})

describe('v4 route permissions', () => {
  it('every new admin route has an explicit permission, and writes need a write permission', async () => {
    const { V4_PERMISSION } = await import('../v4/index.ts')
    const want: Record<string, string> = {
      'POST /api/v4/ml/alert/assign': 'alerts.view', 'POST /api/v4/ml/alert/note': 'alerts.view', 'POST /api/v4/ml/ops/settings/update': 'settings.edit', 'POST /api/v4/ml/rules/reset': 'detection.edit',
      'POST /api/v4/ml/allowlist/add': 'detection.edit', 'POST /api/v4/ml/allowlist/remove': 'detection.edit', 'POST /api/v4/ml/backtest': 'detection.test', 'POST /api/v4/assets': 'assets.view', 'POST /api/v4/asset': 'assets.view',
      'POST /api/v4/ml/rules': 'detection.view', 'POST /api/v4/ml/ops': 'dashboard.view',
    }
    for (const [k, v] of Object.entries(want)) assert.equal(V4_PERMISSION[k], v, k)
  })
})
