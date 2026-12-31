import { describe, expect, it } from 'vitest'
import { FACTOR_LABEL, PAGE_CATEGORIES, TABS, VERDICT_TONE, ageText, expiresText, parsePorts, splitList } from './ti'

describe('CSIRT-Fin helpers', () => {
  it('unknown is shown as UNKNOWN, never as pass', () => { expect(FACTOR_LABEL.unknown).toBe('UNKNOWN'); expect(FACTOR_LABEL.pass).not.toBe(FACTOR_LABEL.unknown) })
  it('a prohibited block is never shown in a reassuring tone', () => { expect(VERDICT_TONE.prohibited).toBe('bad'); expect(VERDICT_TONE.not_recommended).toBe('bad'); expect(VERDICT_TONE.acceptable).toBe('ok'); expect(VERDICT_TONE.review_required).toBe('warn') })
  it('the ten required areas each have a tab', () => { for (const w of ['Threat Intelligence', 'IOC Matches', 'Suspicious Outbound', 'C2 Detection', 'Behavioral Anomalies', 'Host Investigation', 'Historical Hunting', 'Block Safety', 'Incident Timeline', 'Enforcement Audit']) expect(TABS.some((t) => t.label === w)).toBe(true) })
  it('categories map to pages without overlap', () => { const all = Object.values(PAGE_CATEGORIES).flat(); expect(new Set(all).size).toBe(all.length) })
  it('ages and expiry read plainly', () => { expect(ageText(null)).toBe('unknown'); expect(ageText(30)).toBe('just now'); expect(ageText(7200)).toBe('2 h ago'); expect(expiresText(1000, 1000 + 5 * 86400)).toBe('expired 5 d ago'); expect(expiresText(null)).toBe('no expiry'); expect(expiresText(1000 + 90 * 86400, 1000)).toBe('in 90 d') })
  it('ports are parsed strictly', () => { expect(parsePorts('8080, 443 8080')).toEqual([8080, 443]); expect(parsePorts('')).toEqual([]); expect(parsePorts('0')).toBeNull(); expect(parsePorts('70000')).toBeNull(); expect(parsePorts('http')).toBeNull(); expect(splitList('1.2.3.4/32\n10.0.0.0/8, ;')).toEqual(['1.2.3.4/32', '10.0.0.0/8']) })
})
