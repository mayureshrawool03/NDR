import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (see auth.test.ts). Covers analyst-state persistence and the permission checks, not ClickHouse.
if (process.env.NDR_TEST_PG !== '1') { console.log('workflow tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

const { init, pool, run } = await import('./auth/db.ts')
const soc = await import('./soc.ts')
const { ApiError } = await import('./ch.ts')

const ctx = (...perms: string[]) => ({ user: 'analyst1', permissions: new Set(perms) as ReadonlySet<string> })
const status = async (fn: () => Promise<unknown>) => { try { await fn(); return 0 } catch (e) { return e instanceof ApiError ? e.status : -1 } }

describe('analyst workflow state', () => {
  before(async () => { await init(); await run('DELETE FROM ndr_workflow') })
  after(async () => { await run('DELETE FROM ndr_workflow'); await pool.end() })

  it('stores, lists and deletes documents of a known kind', async () => {
    const c = ctx('investigation.view', 'investigation.edit')
    await soc.docPut({ kind: 'investigation', id: 'INV-1', data: { name: 'Case A', entities: [] } }, c)
    const list: any = (await soc.docList({ kind: 'investigation' }, c)).data
    assert.deepEqual(list.map((x: any) => x.id), ['INV-1'])
    assert.equal(list[0].name, 'Case A')
    await soc.docPut({ kind: 'investigation', id: 'INV-1', data: { name: 'Case A2' } }, c)
    assert.equal(((await soc.docList({ kind: 'investigation' }, c)).data as any)[0].name, 'Case A2', 'upsert replaces')
    await soc.docDelete({ kind: 'investigation', id: 'INV-1' }, c)
    assert.equal(((await soc.docList({ kind: 'investigation' }, c)).data as any).length, 0)
  })

  it('refuses unknown kinds, bad ids and missing permissions', async () => {
    assert.equal(await status(() => soc.docPut({ kind: 'users', id: 'x', data: {} }, ctx('investigation.edit'))), 400)
    assert.equal(await status(() => soc.docPut({ kind: 'investigation', id: '../x', data: {} }, ctx('investigation.edit'))), 400)
    assert.equal(await status(() => soc.docPut({ kind: 'investigation', id: 'a', data: {} }, ctx('investigation.view'))), 403)
    assert.equal(await status(() => soc.docList({ kind: 'rule' }, ctx())), 403)
  })

  it('alert actions need the matching permission and a valid alert id', async () => {
    assert.equal(await status(() => soc.alertsAct({ ids: ['ALR-000001'], action: { type: 'suppress' } }, ctx('alert.acknowledge'))), 403)
    assert.equal(await status(() => soc.alertsAct({ ids: ['ALR-000001'], action: { type: 'nope' } }, ctx('alert.acknowledge'))), 400)
    const r: any = await soc.alertsAct({ ids: ['ALR-000001', 'not-an-id'], action: { type: 'acknowledge' } }, ctx('alert.acknowledge'))
    assert.equal(r.data.updated, 1, 'malformed ids are ignored')
    assert.equal((await soc.wfGet('alert_state', 'ALR-000001'))?.data.status, 'acknowledged')
    await soc.alertsAct({ ids: ['ALR-000001'], action: { type: 'assign', assignee: 'bob' } }, ctx('alert.assign'))
    const st = (await soc.wfGet('alert_state', 'ALR-000001'))!.data
    assert.equal(st.assignee, 'bob'); assert.equal(st.status, 'investigating')
  })

  it('incident updates validate input, check permissions per field and keep comments in order', async () => {
    const id = 'INC-2026-12345'
    assert.equal(await status(() => soc.incidentsUpdate({ id: 'bad' }, ctx('incident.update'))), 400)
    assert.equal(await status(() => soc.incidentsUpdate({ id, status: 'bogus' }, ctx('incident.update'))), 400)
    assert.equal(await status(() => soc.incidentsUpdate({ id, status: 'closed' }, ctx('incident.update'))), 403)
    assert.equal(await status(() => soc.incidentsUpdate({ id, assignee: 'bob' }, ctx('incident.update'))), 403)
    await soc.incidentsUpdate({ id, status: 'investigating', assignee: 'bob', comment: 'first' }, ctx('incident.update', 'incident.assign', 'incident.comment'))
    await soc.incidentsUpdate({ id, comment: 'second' }, ctx('incident.comment'))
    const d = (await soc.wfGet('incident_state', id))!.data
    assert.equal(d.status, 'investigating'); assert.equal(d.assignee, 'bob')
    assert.deepEqual(d.comments.map((c: any) => [c.author, c.text]), [['analyst1', 'first'], ['analyst1', 'second']])
  })

  it('manual incidents require permission, a title, a severity and a valid IP', async () => {
    assert.equal(await status(() => soc.incidentsCreate({ title: 't', severity: 'high', sourceIp: '10.0.0.1' }, ctx())), 403)
    assert.equal(await status(() => soc.incidentsCreate({ title: '', severity: 'high', sourceIp: '10.0.0.1' }, ctx('incident.create'))), 400)
    assert.equal(await status(() => soc.incidentsCreate({ title: 't', severity: 'urgent', sourceIp: '10.0.0.1' }, ctx('incident.create'))), 400)
    assert.equal(await status(() => soc.incidentsCreate({ title: 't', severity: 'high', sourceIp: "10.0.0.1'; DROP" }, ctx('incident.create'))), 400)
    const r: any = await soc.incidentsCreate({ title: 'Lateral movement', severity: 'high', sourceIp: '10.0.0.1', alertIds: ['ALR-000002'], scope: { from: 1, to: 2 } }, ctx('incident.create'))
    assert.match(r.data.id, /^INC-\d{4}-\d{5}$/)
    assert.equal((await soc.wfGet('alert_state', 'ALR-000002'))?.data.incidentId, r.data.id)
  })
})
