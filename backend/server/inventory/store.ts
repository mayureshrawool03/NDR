// PostgreSQL store for the server inventory (the same database the console and the notifier already use). Imports are all-or-nothing and transactional; a failed import
// changes nothing. The resolver works on an in-memory index that is rebuilt after an import and re-read from the database at most every INVENTORY_CACHE_SEC seconds, so a
// notifier or AI worker pod sees an import made through the API within that time.
import { all, get, now, q, run, tx } from '../auth/db.ts'
import { crossCheck, parseImport, type InvAsset, type InvIp, type InvService, type Issue } from './model.ts'
import { buildIndex, resolveTarget, type Index, type Resolution } from './resolve.ts'

export const INVENTORY_SCHEMA = `
CREATE TABLE IF NOT EXISTS inv_assets (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL CHECK (environment IN ('production','staging','development','other')),
  role TEXT NOT NULL DEFAULT '', criticality TEXT NOT NULL DEFAULT 'unknown' CHECK (criticality IN ('critical','high','medium','low','unknown')),
  owner TEXT NOT NULL DEFAULT '', services JSONB NOT NULL DEFAULT '[]', k8s JSONB, notes TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL, updated_by TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS inv_assets_name_lc ON inv_assets (lower(name));
CREATE TABLE IF NOT EXISTS inv_asset_ips (
  asset_id BIGINT NOT NULL REFERENCES inv_assets(id) ON DELETE CASCADE,
  ip TEXT NOT NULL, scope TEXT NOT NULL CHECK (scope IN ('public','private')), kind TEXT NOT NULL DEFAULT 'host' CHECK (kind IN ('host','shared')),
  PRIMARY KEY (asset_id, ip)
);
CREATE INDEX IF NOT EXISTS inv_asset_ips_ip ON inv_asset_ips (ip);
-- the database itself refuses a host address that belongs to two servers, whatever the application did
CREATE UNIQUE INDEX IF NOT EXISTS inv_asset_ips_host_unique ON inv_asset_ips (ip) WHERE kind = 'host';
CREATE TABLE IF NOT EXISTS inv_imports (
  id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, actor TEXT, mode TEXT NOT NULL, format TEXT NOT NULL,
  added INTEGER NOT NULL, updated INTEGER NOT NULL, removed INTEGER NOT NULL, total INTEGER NOT NULL, warnings INTEGER NOT NULL DEFAULT 0
);
`
export const initInventory = () => q(INVENTORY_SCHEMA)

// ------------------------------------------------------------------ read
interface AssetRow { id: number; name: string; hostname: string; environment: InvAsset['environment']; role: string; criticality: InvAsset['criticality']; owner: string; services: InvService[]; k8s: InvAsset['k8s']; notes: string; updated_at: number; updated_by: string | null }
async function hydrate(rows: AssetRow[]): Promise<(InvAsset & { id: number; updated_at: number; updated_by: string | null })[]> {
  if (!rows.length) return []
  const ips = await all<{ asset_id: number; ip: string; scope: InvIp['scope']; kind: InvIp['kind'] }>('SELECT asset_id, ip, scope, kind FROM inv_asset_ips WHERE asset_id = ANY(?) ORDER BY scope DESC, ip', `{${rows.map((r) => r.id).join(',')}}`)
  const by = new Map<number, InvIp[]>()
  for (const i of ips) { const l = by.get(i.asset_id) ?? []; l.push({ ip: i.ip, scope: i.scope, kind: i.kind }); by.set(i.asset_id, l) }
  return rows.map((r) => ({ id: r.id, name: r.name, hostname: r.hostname, environment: r.environment, role: r.role, criticality: r.criticality, owner: r.owner, ips: by.get(r.id) ?? [], services: r.services ?? [], k8s: r.k8s ?? null, notes: r.notes, updated_at: Number(r.updated_at), updated_by: r.updated_by }))
}

export async function listAssets(o: { q?: string; environment?: string; criticality?: string; limit?: number; offset?: number } = {}) {
  const where: string[] = [], args: unknown[] = []
  if (o.q) { const t = o.q.trim().slice(0, 100); where.push(`(a.name ILIKE ? OR a.hostname ILIKE ? OR a.role ILIKE ? OR EXISTS (SELECT 1 FROM inv_asset_ips i WHERE i.asset_id = a.id AND i.ip LIKE ?))`); const like = `%${t.replace(/[%_\\]/g, '\\$&')}%`; args.push(like, like, like, `${t.replace(/[%_\\]/g, '\\$&')}%`) }
  if (o.environment) { where.push('a.environment = ?'); args.push(o.environment) }
  if (o.criticality) { where.push('a.criticality = ?'); args.push(o.criticality) }
  const w = where.length ? `WHERE ${where.join(' AND ')}` : ''
  const total = Number((await get<{ n: number }>(`SELECT count(*) AS n FROM inv_assets a ${w}`, ...args))!.n)
  const rows = await all<AssetRow>(`SELECT a.* FROM inv_assets a ${w} ORDER BY array_position(ARRAY['critical','high','medium','low','unknown'], a.criticality), a.name LIMIT ? OFFSET ?`, ...args, Math.min(500, Math.max(1, o.limit ?? 100)), Math.max(0, o.offset ?? 0))
  return { rows: await hydrate(rows), total }
}

export async function summary() {
  const env = await all<{ environment: string; n: number }>('SELECT environment, count(*) AS n FROM inv_assets GROUP BY environment')
  const crit = await all<{ criticality: string; n: number }>('SELECT criticality, count(*) AS n FROM inv_assets GROUP BY criticality')
  const ips = await get<{ n: number }>('SELECT count(*) AS n FROM inv_asset_ips')
  return { servers: env.reduce((a, r) => a + Number(r.n), 0), addresses: Number(ips?.n ?? 0), by_environment: Object.fromEntries(env.map((r) => [r.environment, Number(r.n)])), by_criticality: Object.fromEntries(crit.map((r) => [r.criticality, Number(r.n)])) }
}
export async function allAssets(): Promise<InvAsset[]> { return hydrate(await all<AssetRow>('SELECT * FROM inv_assets ORDER BY name')) }
export async function lastImport() { return get<any>('SELECT ts, actor, mode, format, added, updated, removed, total, warnings FROM inv_imports ORDER BY id DESC LIMIT 1') }

// ------------------------------------------------------------------ write
export interface ImportReport {
  ok: boolean; applied: boolean; mode: 'merge' | 'replace'; format: 'csv' | 'json'; total_rows: number
  added: string[]; updated: string[]; unchanged: string[]; removed: string[]; errors: Issue[]; warnings: Issue[]
}
const canon = (a: InvAsset) => JSON.stringify({ n: a.name, h: a.hostname, e: a.environment, r: a.role, c: a.criticality, o: a.owner, k: a.k8s ?? null, t: a.notes, i: [...a.ips].map((x) => [x.ip, x.scope, x.kind]).sort(), s: [...a.services].map((x) => [x.port, x.protocol, x.name]).sort() })
const sameAsset = (a: InvAsset, b: InvAsset) => canon(a) === canon(b)

/**
 * Validate an upload against what is already stored and (unless `dryRun`) apply it in one transaction. `merge` adds and updates by name and leaves other servers alone;
 * `replace` makes the file the whole inventory and requires `confirmReplace`. Any error refuses the whole import: a partly applied inventory would silently mis-name targets.
 */
export async function importInventory(o: { format: 'csv' | 'json'; content: string; mode: 'merge' | 'replace'; dryRun: boolean; confirmReplace?: boolean; actor: string }): Promise<ImportReport> {
  const stored = await allAssets()
  const incomingNames = new Set<string>()
  // names in the file decide which stored servers are replaced; a first pass (without conflicts against stored servers) finds them
  const first = parseImport(o.format, o.content, [])
  for (const a of first.assets) incomingNames.add(a.name.toLowerCase())
  const kept = o.mode === 'replace' ? [] : stored.filter((s) => !incomingNames.has(s.name.toLowerCase()))
  const p = parseImport(o.format, o.content, kept)
  const storedBy = new Map(stored.map((s) => [s.name.toLowerCase(), s]))
  const added: string[] = [], updated: string[] = [], unchanged: string[] = []
  for (const a of p.assets) { const old = storedBy.get(a.name.toLowerCase()); if (!old) added.push(a.name); else if (sameAsset({ ...a, name: old.name }, old)) unchanged.push(a.name); else updated.push(a.name) }
  const removed = o.mode === 'replace' ? stored.filter((s) => !incomingNames.has(s.name.toLowerCase())).map((s) => s.name) : []
  const errors = [...p.errors]
  if (o.mode === 'replace' && !o.dryRun && !o.confirmReplace) errors.push({ row: 0, field: 'mode', message: `replace would remove ${removed.length} stored server(s); confirm it explicitly` })
  if (!p.assets.length && !errors.length) errors.push({ row: 0, field: 'file', message: 'the file contains no servers' })
  const report: ImportReport = { ok: errors.length === 0, applied: false, mode: o.mode, format: o.format, total_rows: p.total_rows, added, updated, unchanged, removed, errors: errors.slice(0, 200), warnings: p.warnings.slice(0, 200) }
  if (!report.ok || o.dryRun) return report
  const t = now()
  await tx(async () => {
    if (o.mode === 'replace') await run('DELETE FROM inv_assets WHERE NOT (lower(name) = ANY(?))', `{${[...incomingNames].map((n) => `"${n.replace(/(["\\])/g, '\\$1')}"`).join(',')}}`)
    for (const a of p.assets) {
      const r = await get<{ id: number }>(`INSERT INTO inv_assets (name, hostname, environment, role, criticality, owner, services, k8s, notes, created_at, updated_at, updated_by)
        VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, ?, ?)
        ON CONFLICT (lower(name)) DO UPDATE SET name = EXCLUDED.name, hostname = EXCLUDED.hostname, environment = EXCLUDED.environment, role = EXCLUDED.role, criticality = EXCLUDED.criticality, owner = EXCLUDED.owner,
          services = EXCLUDED.services, k8s = EXCLUDED.k8s, notes = EXCLUDED.notes, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by RETURNING id`,
        a.name, a.hostname, a.environment, a.role, a.criticality, a.owner, JSON.stringify(a.services), a.k8s ? JSON.stringify(a.k8s) : null, a.notes, t, t, o.actor)
      await run('DELETE FROM inv_asset_ips WHERE asset_id = ?', r!.id)
    }
    // all rows written before any address insert, so a swap of addresses between two servers in one import does not trip the unique index halfway
    for (const a of p.assets) {
      const id = (await get<{ id: number }>('SELECT id FROM inv_assets WHERE lower(name) = lower(?)', a.name))!.id
      for (const i of a.ips) await run('INSERT INTO inv_asset_ips (asset_id, ip, scope, kind) VALUES (?, ?, ?, ?)', id, i.ip, i.scope, i.kind)
    }
    await run('INSERT INTO inv_imports (ts, actor, mode, format, added, updated, removed, total, warnings) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', t, o.actor, o.mode, o.format, added.length, updated.length, removed.length, p.assets.length, p.warnings.length)
  })
  invalidate()
  return { ...report, applied: true }
}

export async function deleteAsset(name: string): Promise<boolean> {
  const n = await run('DELETE FROM inv_assets WHERE lower(name) = lower(?)', name)
  if (n) invalidate()
  return n > 0
}

/** Re-check the stored inventory as a whole (for the console's integrity panel): conflicts that crept in through direct database edits. */
export async function integrity(): Promise<Issue[]> {
  const a = await allAssets()
  return crossCheck(a.map((x, i) => ({ asset: x, row: i + 1 })), []).errors
}

// ------------------------------------------------------------------ cached index for resolution
let cache: { at: number; index: Index; assets: InvAsset[] } | null = null
const TTL_MS = () => Math.max(1, Number(process.env.INVENTORY_CACHE_SEC ?? 30)) * 1000
export const invalidate = () => { cache = null }
export async function loadIndex(): Promise<Index> {
  if (cache && Date.now() - cache.at < TTL_MS()) return cache.index
  try {
    const assets = await allAssets()
    cache = { at: Date.now(), index: buildIndex(assets), assets }
  } catch (e) {
    // a database error must not stop alerting: keep serving the last good index, or an empty one (every target then reads "no inventory", never a guessed name)
    if (cache) return cache.index
    return buildIndex([])
  }
  return cache.index
}

/** Resolve one destination against the stored inventory. */
export async function resolveStored(o: { published_ip?: string | null; internal_ip?: string | null; port?: number | null; protocol?: string | null }): Promise<Resolution> {
  return resolveTarget(await loadIndex(), o)
}
