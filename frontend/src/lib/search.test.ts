import { describe, expect, it } from 'vitest'
import { incomplete, scopeSentence, target, totalHits, type SearchReply } from './search'

const reply = (sources: any[]): SearchReply => ({ q: 'x', limit: 5, sources, not_searchable: [] })
describe('global search helpers', () => {
  it('opens each record type at its own page', () => {
    expect(target({ type: 'ip', value: '', snippet: '', status: null, last_seen: null, ref: { key: '10.0.0.5' } }).path).toBe('/ip/10.0.0.5')
    expect(target({ type: 'alert', value: '', snippet: '', status: 'new', last_seen: 1, ref: { id: 'abc' } }).path).toBe('/ml/alerts/abc')
    expect(target({ type: 'threat', value: '', snippet: '', status: null, last_seen: 1, ref: { key: 'Evil Thing(1234)' } }).patch).toEqual({ thr: 'Evil Thing' })
    expect(target({ type: 'application', value: '', snippet: '', status: null, last_seen: 1, ref: { key: 'ssl' } })).toEqual({ path: '/live', patch: { app: 'ssl' } })
  })
  it('findings open the host page, or the list page for their category', () => {
    expect(target({ type: 'finding', value: '', snippet: '', status: 'open', last_seen: 1, ref: { host_ip: '10.0.0.5', category: 'c2' } }).path).toBe('/ti/hosts/10.0.0.5')
    expect(target({ type: 'finding', value: '', snippet: '', status: 'open', last_seen: 1, ref: { host_ip: null, category: 'c2' } }).path).toBe('/ti/c2')
  })
  it('an asset without a recorded IP opens the server inventory', () => { expect(target({ type: 'asset', value: '', snippet: '', status: null, last_seen: null, ref: { ip: null } }).path).toBe('/servers') })
  it('a denied or failed source makes the search incomplete, even with hits elsewhere', () => {
    const r = reply([{ id: 'ip', state: 'ok', items: [{}] }, { id: 'alert', state: 'denied', items: [] }, { id: 'finding', state: 'error', items: [] }])
    expect(incomplete(r).map((s) => s.id)).toEqual(['alert', 'finding']); expect(totalHits(r)).toBe(1)
  })
  it('the scope sentence states filters apply to log results only', () => {
    const t = scopeSentence('Last 24 hours', 1_700_000_000, 1_700_086_400, 2)
    expect(t).toContain('Last 24 hours'); expect(t).toContain('2 active filters narrow the firewall-log results only'); expect(t).toContain('time range only')
  })
})
