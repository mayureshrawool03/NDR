import assert from 'node:assert/strict'
import fs from 'node:fs'
import { describe, it } from 'node:test'
import { DEFAULT_POLICY, directionSql } from './direction.ts'

describe('direction SQL', () => {
  it('matches the Python implementation (shared golden file)', { skip: !fs.existsSync(new URL('../../../ml/tests/golden/direction_default.sql', import.meta.url)) && 'golden file is not part of this repository' }, () => {
    const golden = fs.readFileSync(new URL('../../../ml/tests/golden/direction_default.sql', import.meta.url), 'utf8').trim()
    assert.equal(directionSql({ externalZones: ['WAN'], internalZones: [], internalCidrs: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'] }), golden)
    assert.equal(directionSql(DEFAULT_POLICY), golden)
  })
  it('rejects unsafe zone names and CIDRs', () => {
    assert.throws(() => directionSql({ externalZones: ["WAN') OR 1=1 --"], internalZones: [], internalCidrs: [] }), /unsafe zone/)
    assert.throws(() => directionSql({ externalZones: ['WAN'], internalZones: [], internalCidrs: ["10.0.0.0/8'); DROP"] }), /unsafe CIDR/)
  })
})
