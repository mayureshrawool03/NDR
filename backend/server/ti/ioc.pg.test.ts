import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (TRUNCATEs the ti_ tables): NDR_TEST_PG=1 plus the PG* variables. The only data is the two advisories' indicators and labelled test values.
if (process.env.NDR_TEST_PG !== '1') { console.log('ti ioc pg tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

const { init, pool, run, get, all, now } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const st = await import('./iocStore.ts')
const { loadBundledAdvisories } = await import('./advisories.ts')

const TRUNC = 'TRUNCATE ti_sources, ti_iocs, ti_ioc_sources, ti_ioc_history, ti_imports RESTART IDENTITY CASCADE'
const bundled = loadBundledAdvisories()
const importBundled = (apply = true, actor = 'tester') => st.importIocs({ entries: bundled.entries, sources: bundled.sources, actor, apply, label: 'bundled advisories' })
const TEST_SRC = { id: 'TEST-SOURCE-1', title: 'synthetic test source (not a real advisory)' }

before(async () => { await init(); await initNotify() })
after(async () => { await pool.end() })
beforeEach(async () => { await run(TRUNC) })

describe('indicator import against PostgreSQL', () => {
  it('a preview stores nothing; applying stores every valid indicator once, with source, original text and history', async () => {
    const pre = await importBundled(false); assert.equal(pre.applied, false)
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM ti_iocs'))!.n), 0)
    const r = await importBundled(true); assert.equal(r.applied, true)
    const n = Number((await get<any>('SELECT count(*) AS n FROM ti_iocs'))!.n); assert.equal(n, r.report.indicators.unique)
    assert.equal(n, 691)
    const ip = await get<any>("SELECT * FROM ti_iocs WHERE type = 'ip' AND normalized = '193.37.32.90'")
    assert.ok(ip); assert.equal(ip.review_status, 'pending'); assert.equal(ip.source_confidence, null); assert.equal(ip.status, 'active'); assert.ok(ip.expires_at > now() + 80 * 86400); assert.match(ip.expiry_basis, /platform default/)
    const link = await all<any>('SELECT * FROM ti_ioc_sources WHERE ioc_id = ?', ip.id)
    assert.equal(link.length, 1); assert.match(link[0].original, /193\[\.\]37\[\.\]32\[\.\]72, \.90/); assert.match(link[0].expanded_from, /193\[\.\]37/); assert.equal(link[0].source_id, 'CSIRT-FIN-261830103401')
    assert.equal(Number((await get<any>("SELECT count(*) AS n FROM ti_ioc_history WHERE event = 'imported'"))!.n), 691)
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM ti_sources'))!.n), 2)
  })
  it('the same indicator listed in both advisories is stored once with both sources recorded', async () => {
    await importBundled()
    const dup = await get<any>("SELECT id FROM ti_iocs WHERE type = 'ip' AND normalized = '154.36.161.221'")
    const srcs = await all<any>('SELECT source_id FROM ti_ioc_sources WHERE ioc_id = ? ORDER BY source_id', dup.id)
    assert.deepEqual(srcs.map((x: any) => x.source_id), ['CSIRT-FIN-261830103401', 'CSIRT-FIN-261830103401-ADD1'])
  })
  it('re-importing is idempotent and reports everything as already stored', async () => {
    await importBundled()
    const again = await importBundled(true)
    assert.equal(again.report.indicators.new, 0); assert.equal(again.report.indicators.already_stored, 691)
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM ti_iocs'))!.n), 691)
    assert.equal(Number((await get<any>("SELECT count(*) AS n FROM ti_ioc_history WHERE event = 'imported'"))!.n), 691)
  })
  it('a cross-source duplicate is detected and only a new source link is added', async () => {
    await importBundled()
    const r = await st.importIocs({ entries: [{ raw: '31[.]59[.]44[.]29', type_hint: 'ip', source_id: TEST_SRC.id }], sources: [TEST_SRC], actor: 'tester', apply: true })
    assert.equal(r.report.indicators.cross_source, 1); assert.equal(r.report.indicators.new, 0)
    const i = await get<any>("SELECT id FROM ti_iocs WHERE normalized = '31.59.44.29'")
    assert.equal((await all<any>('SELECT 1 FROM ti_ioc_sources WHERE ioc_id = ?', i.id)).length, 2)
    assert.equal(Number((await get<any>("SELECT count(*) AS n FROM ti_ioc_history WHERE ioc_id = ? AND event = 'seen_in_additional_source'", i.id))!.n), 1)
  })
  it('malformed indicators are reported and never stored', async () => {
    const r = await st.importIocs({ entries: [{ raw: '999.1.1.1', type_hint: 'ip', source_id: TEST_SRC.id }, { raw: '10.0.0.1', type_hint: 'ip', source_id: TEST_SRC.id }, { raw: 'abc123', type_hint: 'sha256', source_id: TEST_SRC.id },
      { raw: 'not a domain', type_hint: 'domain', source_id: TEST_SRC.id }, { raw: '45.0.0.0/8', type_hint: 'cidr', source_id: TEST_SRC.id }, { raw: '8.8.4.4', type_hint: 'ip', source_id: TEST_SRC.id }], sources: [TEST_SRC], actor: 'tester', apply: true })
    assert.equal(r.report.rejected_total, 5); assert.equal(r.report.indicators.unique, 1)
    assert.deepEqual((await all<any>('SELECT normalized FROM ti_iocs')).map((x: any) => x.normalized), ['8.8.4.4'])
  })
  it('a failing import is all-or-nothing', async () => {
    const bad = { id: 'x'.repeat(400), title: 't' }   // fits TEXT; force a failure another way: an invalid ioc type is impossible, so break the transaction with a NOT NULL violation
    await assert.rejects(st.importIocs({ entries: [{ raw: '8.8.4.4', type_hint: 'ip', source_id: bad.id }], sources: [{ ...bad, title: null as any }], actor: 'tester', apply: true }))
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM ti_iocs'))!.n), 0); assert.equal(Number((await get<any>('SELECT count(*) AS n FROM ti_imports'))!.n), 0)
  })
})

describe('search, review, expiry', () => {
  beforeEach(async () => { await importBundled() })
  it('filters by type, source, text and matchability', async () => {
    assert.equal((await st.listIocs({ type: 'domain' })).total, 10)
    // counts checked against an independent expansion of the printed lists (Python, same PDFs): 151 + 412 - 1 listed in both = 562 unique addresses
    assert.equal((await st.listIocs({ type: 'ip', source_id: 'CSIRT-FIN-261830103401' })).total, 151)
    assert.equal((await st.listIocs({ type: 'ip', source_id: 'CSIRT-FIN-261830103401-ADD1' })).total, 412)
    assert.ok((await st.listIocs({ q: 'teruishuo' })).rows.some((r) => r.normalized === 'v.teruishuo.net'))
    assert.ok((await st.listIocs({ q: '[.]37[.]32' })).total > 0)                    // the original (defanged) text is searchable
    assert.equal((await st.listIocs({ matchable: false, type: 'sha256' })).total, 32); assert.equal((await st.listIocs({ type: 'file_name' })).total, 58)
    assert.equal((await st.listIocs({ q: '%' })).total, 0)                           // wildcards are escaped, not interpreted
    assert.ok((await st.listIocs({ q: 'memshell' })).rows.length >= 1)               // searchable by the file name next to a hash
  })
  it('review actions change effective status, are recorded, and false positives leave the active set', async () => {
    const id = (await get<any>("SELECT id FROM ti_iocs WHERE normalized = '45.115.124.42'")).id
    const before = (await st.activeIocs(['ip'])).length
    await st.reviewIoc(id, 'false_positive', 'alice', 'this is our payment partner')
    assert.equal((await st.activeIocs(['ip'])).length, before - 1)
    const d = await st.iocDetail(id); assert.equal(d.effective_status, 'false_positive'); assert.equal(d.reviewed_by, 'alice'); assert.equal(d.history[0].event, 'review:false_positive')
    await st.reviewIoc(id, 'set_pending', 'alice', 'reconsidered'); assert.equal((await st.activeIocs(['ip'])).length, before)
    await st.reviewIoc(id, 'revoke', 'alice', 'withdrawn by source'); assert.equal((await st.iocDetail(id)).effective_status, 'revoked'); assert.equal((await st.activeIocs(['ip'])).length, before - 1)
    await st.reviewIoc(id, 'reactivate', 'alice', 'back'); assert.equal((await st.activeIocs(['ip'])).length, before)
    assert.equal(await st.reviewIoc(999999, 'confirm', 'alice', ''), null)
  })
  it('expiry: an expired indicator is excluded at once, then marked, searchable and extendable', async () => {
    const id = (await get<any>("SELECT id FROM ti_iocs WHERE normalized = '31.59.44.29'")).id
    await run('UPDATE ti_iocs SET expires_at = ? WHERE id = ?', now() - 10, id)
    assert.ok(!(await st.activeIocs(['ip'])).some((x) => x.id === id))              // excluded even before the sweep ran
    assert.equal((await st.iocDetail(id)).effective_status, 'expired')
    assert.equal(await st.expireIocs(), 1); assert.equal((await get<any>('SELECT status FROM ti_iocs WHERE id = ?', id)).status, 'expired')
    assert.equal((await st.listIocs({ status: 'expired' })).total, 1)
    await st.reviewIoc(id, 'extend', 'alice', 'still seen in the wild', 30)
    assert.ok((await st.activeIocs(['ip'])).some((x) => x.id === id)); assert.equal((await st.iocDetail(id)).status, 'active')
  })
  it('an indicator that reappears in a source after expiry is flagged for review, not silently revived', async () => {
    const id = (await get<any>("SELECT id FROM ti_iocs WHERE normalized = '31.59.44.29'")).id
    await run("UPDATE ti_iocs SET status = 'expired', expires_at = ? WHERE id = ?", now() - 5, id)
    await st.importIocs({ entries: [{ raw: '31.59.44.29', type_hint: 'ip', source_id: TEST_SRC.id }], sources: [TEST_SRC], actor: 'tester', apply: true })
    const d = await st.iocDetail(id); assert.equal(d.status, 'expired'); assert.equal(d.review_status, 'needs_attention'); assert.ok(d.history.some((h: any) => h.event === 'reappeared_in_source'))
  })
  it('summary counts are consistent with the stored rows', async () => {
    const s = await st.iocSummary(); assert.equal(s.counts.total, 691); assert.equal(s.counts.active, 691); assert.equal(s.sources.length, 2)
    assert.equal(s.by_type.find((x: any) => x.type === 'ip')!.total, 562)
  })
})
