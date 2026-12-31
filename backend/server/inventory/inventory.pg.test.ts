import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, it } from 'node:test'

// Needs a throwaway PostgreSQL (TRUNCATEs the inventory tables): NDR_TEST_PG=1 plus the PG* variables. Synthetic servers only.
if (process.env.NDR_TEST_PG !== '1') { console.log('inventory pg tests skipped: set NDR_TEST_PG=1 and the PG* variables for a disposable PostgreSQL'); process.exit(0) }

const { init, pool, run, get, all } = await import('../auth/db.ts')
const { initNotify } = await import('../notify/store.ts')
const store = await import('./store.ts')
const api = await import('./api.ts')
const { resetLimits } = await import('../auth/rateLimit.ts')

const admin = { user: 'admin', permissions: new Set(['assets.view', 'assets.manage']) }
const viewer = { user: 'viewer', permissions: new Set(['assets.view']) }
const CSV = `name,hostname,environment,role,criticality,public_ip,private_ip,services
web-prod-01,web-prod-01.example.test,production,web,critical,100.128.0.10,10.40.0.11,443/tcp
db-prod-01,db-prod-01.example.test,production,database,critical,,10.40.0.21,5432/tcp
`
before(async () => { await init(); await initNotify(); process.env.INVENTORY_CACHE_SEC = '1' })
after(async () => { await pool.end() })
beforeEach(async () => { await run('TRUNCATE inv_assets, inv_imports RESTART IDENTITY CASCADE'); store.invalidate(); resetLimits() })
const imp = (content: string, o: Partial<Parameters<typeof store.importInventory>[0]> = {}) => store.importInventory({ format: 'csv', content, mode: 'merge', dryRun: false, actor: 'test', ...o })

describe('import', () => {
  it('a dry run validates and reports but changes nothing', async () => {
    const r = await imp(CSV, { dryRun: true })
    assert.equal(r.ok, true); assert.equal(r.applied, false); assert.deepEqual(r.added, ['web-prod-01', 'db-prod-01'])
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM inv_assets'))!.n), 0)
  })
  it('applies atomically, records the import, and a second identical import changes nothing', async () => {
    const r = await imp(CSV); assert.equal(r.applied, true); assert.equal((await store.listAssets()).total, 2)
    const again = await imp(CSV); assert.deepEqual(again.unchanged.sort(), ['db-prod-01', 'web-prod-01']); assert.equal(again.added.length + again.updated.length, 0)
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM inv_imports'))!.n), 2)
  })
  it('refuses the WHOLE import when any row is invalid: nothing is partly applied', async () => {
    const r = await imp(`${CSV}web-prod-02,,production,web,high,not-an-ip,10.40.0.12,443/tcp\n`)
    assert.equal(r.ok, false); assert.equal(r.applied, false); assert.match(r.errors[0].message, /not a valid IP/)
    assert.equal(Number((await get<any>('SELECT count(*) AS n FROM inv_assets'))!.n), 0)
  })
  it('merge updates by name and leaves other servers alone; an address already held by another stored server is a conflict', async () => {
    await imp(CSV)
    const up = await imp(`name,environment,criticality,private_ip,role\nweb-prod-01,production,high,10.40.0.11,web tier\n`)
    assert.deepEqual(up.updated, ['web-prod-01']); assert.equal((await store.listAssets()).total, 2)
    assert.equal((await store.listAssets({ q: 'web-prod-01' })).rows[0].criticality, 'high')
    const clash = await imp(`name,environment,criticality,private_ip\nintruder,production,low,10.40.0.21\n`)
    assert.equal(clash.ok, false); assert.match(clash.errors[0].message, /already assigned to "db-prod-01" \(existing\)/)
  })
  it('an address can move between two servers in one import (swap) without tripping the uniqueness guard', async () => {
    await imp(`name,environment,criticality,private_ip\na,production,high,10.1.0.1\nb,production,high,10.1.0.2\n`)
    const r = await imp(`name,environment,criticality,private_ip\na,production,high,10.1.0.2\nb,production,high,10.1.0.1\n`); assert.equal(r.applied, true, JSON.stringify(r.errors))
    assert.equal((await store.listAssets({ q: '10.1.0.2' })).rows[0].name, 'a')
  })
  it('replace requires confirmation, then removes servers that are not in the file', async () => {
    await imp(CSV)
    const small = `name,environment,criticality,private_ip\nonly-one,staging,low,10.9.9.9\n`
    const refused = await imp(small, { mode: 'replace' }); assert.equal(refused.ok, false); assert.match(refused.errors[0].message, /would remove 2 stored server/)
    const ok = await imp(small, { mode: 'replace', confirmReplace: true }); assert.equal(ok.applied, true); assert.deepEqual(ok.removed.sort(), ['db-prod-01', 'web-prod-01'])
    assert.deepEqual((await store.listAssets()).rows.map((r) => r.name), ['only-one'])
  })
  it('the database itself refuses a host address on two servers, whatever the application did', async () => {
    await imp(CSV)
    await assert.rejects(() => run("INSERT INTO inv_assets (name, environment, created_at, updated_at) VALUES ('sneaky', 'other', 1, 1)").then(() => run("INSERT INTO inv_asset_ips (asset_id, ip, scope, kind) SELECT id, '10.40.0.11', 'private', 'host' FROM inv_assets WHERE name = 'sneaky'")), /unique|duplicate/i)
  })
  it('JSON imports work and a delete is permanent and invalidates the resolver', async () => {
    const r = await imp(JSON.stringify({ assets: [{ name: 'api-01', environment: 'staging', criticality: 'medium', private_ips: ['10.7.0.1'] }] }), { format: 'json' }); assert.equal(r.applied, true)
    assert.equal((await store.resolveStored({ published_ip: '10.7.0.1' })).status, 'resolved')
    assert.equal(await store.deleteAsset('API-01'), true); assert.equal((await store.resolveStored({ published_ip: '10.7.0.1' })).status, 'unknown')
  })
})

describe('resolution from the stored inventory', () => {
  it('maps a public/private pair to the server, and reports a disagreement as unknown', async () => {
    await imp(CSV)
    const ok = await store.resolveStored({ published_ip: '100.128.0.10', internal_ip: '10.40.0.11', port: 443 }); assert.equal(ok.status === 'resolved' && ok.target.name, 'web-prod-01')
    const bad = await store.resolveStored({ published_ip: '100.128.0.10', internal_ip: '10.40.0.21' }); assert.equal(bad.status === 'unknown' && bad.code, 'conflict')
  })
  it('a database failure keeps alerting alive: the resolver answers "no inventory", never a guessed server', async () => {
    await imp(CSV); store.invalidate()
    await run('ALTER TABLE inv_assets RENAME TO inv_assets_off')
    try { const r = await store.resolveStored({ published_ip: '100.128.0.10', internal_ip: '10.40.0.11' }); assert.equal(r.status, 'unknown'); assert.equal(r.status === 'unknown' && r.code, 'no_inventory') }
    finally { await run('ALTER TABLE inv_assets_off RENAME TO inv_assets'); store.invalidate() }
  })
})

describe('API', () => {
  it('lists with filters and pagination, and reports the integrity of the stored inventory', async () => {
    await imp(CSV)
    const d = (await api.inventoryList({ environment: 'production', limit: 1 }, viewer)).data as any
    assert.equal(d.total, 2); assert.equal(d.rows.length, 1); assert.equal(d.counts.servers, 2); assert.equal(d.counts.by_environment.production, 2); assert.deepEqual(d.integrity, [])
    await assert.rejects(() => api.inventoryList({ environment: 'moon' }, viewer), /invalid environment/)
  })
  it('import and delete need assets.manage; the default is a preview; applying is audited', async () => {
    await assert.rejects(() => api.inventoryImport({ format: 'csv', content: CSV }, viewer), /permission/)
    await assert.rejects(() => api.inventoryDelete({ name: 'x' }, viewer), /permission/)
    const preview = (await api.inventoryImport({ format: 'csv', content: CSV }, admin)).data as any; assert.equal(preview.applied, false)
    const done = (await api.inventoryImport({ format: 'csv', content: CSV, dry_run: false }, admin)).data as any; assert.equal(done.applied, true)
    assert.ok(Number((await get<any>("SELECT count(*) AS n FROM audit_events WHERE event_type = 'INVENTORY_IMPORTED'"))!.n) >= 1)
    const logged = JSON.stringify(await all<any>("SELECT metadata FROM audit_events WHERE event_type = 'INVENTORY_IMPORTED'")); assert.ok(!logged.includes('web-prod-01') && !logged.includes('10.40.0.11'), 'the audit trail holds counts, not file content')
  })
  it('rejects a bad format, an oversized body and a hostile resolve request', async () => {
    await assert.rejects(() => api.inventoryImport({ format: 'xml', content: 'x' }, admin), /format must be csv or json/)
    await assert.rejects(() => api.inventoryImport({ format: 'csv', content: 'x'.repeat(1_000_000) }, admin), /larger than/)
    await assert.rejects(() => api.inventoryResolve({ published_ip: "1.1.1.1'; DROP TABLE inv_assets;--" }, viewer), /not a valid IP/)
    await assert.rejects(() => api.inventoryResolve({ published_ip: '10.0.0.1', port: 70000 }, viewer), /port must be/)
  })
  it('rate-limits imports per user', async () => {
    for (let i = 0; i < 12; i++) await api.inventoryImport({ format: 'csv', content: CSV }, admin)
    await assert.rejects(() => api.inventoryImport({ format: 'csv', content: CSV }, admin), /Too many imports/)
  })
})
