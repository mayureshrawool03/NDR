import { describe, expect, it } from 'vitest'
import { buildCard, outcome, title } from './critical'

const base = { source: 'finding', id: 1, rule: 'repeated_denied', severity: 'critical', status: 'open', host_ip: '10.0.0.5', host_name: 'media', peer_ip: '45.125.47.11', dst_port: 443, events: 600, first_seen: 1_700_000_000, last_seen: 1_700_003_600, action: 'deny', evidence: { observed: { denied_sessions: 600, allowed_sessions: 0 } } }

describe('critical alert card', () => {
  it('titles source to destination:port', () => { expect(title(base)).toBe('media (10.0.0.5) → 45.125.47.11:443') })
  it('names the firewall action and counts', () => { expect(outcome(base)).toContain('Denied (deny)'); expect(outcome({ action: 'allow, reset-both' })).toBe('Allowed (allow); Reset (reset-both)') })
  it('says not recorded rather than guessing', () => { const c = buildCard({ ...base, action: null, evidence: {}, events: null, dst_port: null }, base.last_seen, true); expect(c.outcome).toBe('Not recorded'); expect(c.observed).toContain('not recorded'); expect(c.unknowns.join(' ')).toContain('port: not recorded') })
  it('states no live check and no compromise as unknowns, never as clean', () => {
    const c = buildCard(base, base.last_seen + 86400, true)
    expect(c.unknowns.some((u) => /no live check is recorded/.test(u))).toBe(true); expect(c.unknowns.some((u) => /Compromise: not established/.test(u))).toBe(true)
    expect(c.lastSeen).toContain('24 h ago')
  })
  it('does not invent a rate', () => { expect(/per \d+ minutes/.test(buildCard(base, base.last_seen, true).observed)).toBe(false) })
  it('shows a recorded verdict as fact and drops the compromise unknown', () => {
    const c = buildCard({ ...base, host_state: { verdict: 'confirmed_compromise', verdict_by: 'alice', verdict_at: 1_700_000_000, verdict_basis: 'implant found' } }, base.last_seen, true)
    expect(c.evidence.some((e) => e.kind === 'fact' && /confirmed compromise, recorded by alice/.test(e.text))).toBe(true); expect(c.unknowns.some((u) => /Compromise/.test(u))).toBe(false); expect(c.next).toMatch(/contained/)
  })
  it('flags a stalled feed and labels rule output as rule', () => {
    const c = buildCard({ ...base, evidence: { ...base.evidence, verdict: 'x refused' } }, base.last_seen, false)
    expect(c.unknowns.join(' ')).toContain('stalled'); expect(c.evidence.some((e) => e.kind === 'rule')).toBe(true)
  })
})
