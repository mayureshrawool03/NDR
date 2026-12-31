import { describe, expect, it } from 'vitest'
import { COMBINE_RULE, conflictMessage, validateFilterValue, validateIp } from './filterRules'

describe('filter value validation', () => {
  it('accepts IPv4, IPv6, CIDR and prefix for IP fields', () => {
    for (const v of ['8.8.8.8', '10.0.0.0/8', '10.10.*', '2001:db8::1', '2001:db8::/32', '::1']) for (const k of ['ip', 'src', 'dst']) expect(validateFilterValue(k, v)).toBeNull()
  })
  it('rejects malformed IPs with a message that shows what is allowed', () => {
    for (const v of ['999.1.1.1', '8.8.8', 'abc', '8.8.8.8/40', '1.1.1.1/', '10.0.0.0/8/9', '2001:::1', 'x*y*']) expect(validateFilterValue('dst', v)).toMatch(/IP address|CIDR|prefix length/)
    expect(validateIp('2001:db8::/129')).toMatch(/0 and 128/)
  })
  it('ports are whole numbers from 0 to 65535', () => {
    for (const k of ['port', 'dport', 'sport']) { expect(validateFilterValue(k, '443')).toBeNull(); expect(validateFilterValue(k, '70000')).toMatch(/0 to 65535/); expect(validateFilterValue(k, '-1')).toMatch(/0 to 65535/); expect(validateFilterValue(k, 'http')).toMatch(/0 to 65535/) }
  })
  it('ids, protocol, action, country, enums', () => {
    expect(validateFilterValue('sid', '12345')).toBeNull(); expect(validateFilterValue('sid', '12a')).toMatch(/whole number/)
    expect(validateFilterValue('proto', 'tcp')).toBeNull(); expect(validateFilterValue('proto', 'tcp udp')).toMatch(/single word/)
    expect(validateFilterValue('act', 'reset-both')).toBeNull(); expect(validateFilterValue('act', 'a b')).toMatch(/single word/)
    expect(validateFilterValue('dcc', 'United States')).toBeNull(); expect(validateFilterValue('dcc', '12')).toMatch(/country name/)
    expect(validateFilterValue('out', 'allowed')).toBeNull(); expect(validateFilterValue('out', 'maybe')).toMatch(/one of/)
  })
  it('empty values, the list separator and over-long text are refused', () => {
    expect(validateFilterValue('app', '   ')).toBe('Enter a value.')
    expect(validateFilterValue('app', 'a|b')).toMatch(/"\|"/)
    expect(validateFilterValue('app', 'x'.repeat(201))).toMatch(/too long/)
    expect(validateFilterValue('app', 'ssl')).toBeNull()
  })
  it('a value cannot be both required and excluded', () => {
    expect(conflictMessage('Destination IP', 'not', '8.8.8.8', ['8.8.8.8'], [])).toMatch(/already filtered to equal/)
    expect(conflictMessage('Destination IP', 'eq', '8.8.8.8', [], ['8.8.8.8'])).toMatch(/not equal/)
    expect(conflictMessage('Destination IP', 'not', '8.8.4.4', ['8.8.8.8'], [])).toBeNull()
  })
  it('states how filters combine', () => { expect(COMBINE_RULE).toMatch(/AND/) })
})
