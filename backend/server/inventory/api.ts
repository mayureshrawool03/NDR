// Inventory endpoints (reached through the v4 route table, so session, CSRF, base permission and rate limits are already applied). Reading needs assets.view; importing or
// deleting needs assets.manage and is audited (counts and names only; file content is never stored in the audit trail).
import { audit } from '../auth/audit.ts'
import { hit } from '../auth/rateLimit.ts'
import { ApiError } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import { Trace } from '../v4/common.ts'
import { scopeOf, type H } from '../v4/explore.ts'
import { DENIED, DIRECTION_SQL, TABLE, compile, type Scope } from '../v4/model.ts'
import { CRITICALITIES, ENVIRONMENTS, LIMITS, normalizeIp } from './model.ts'
import { buildIndex, resolveTarget } from './resolve.ts'
import * as store from './store.ts'

type Body = Record<string, any>
const bad = (m: string) => new ApiError('bad_request', m, 400)
const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const need = (ctx: Ctx, p: string) => { if (!ctx.permissions.has(p)) throw new ApiError('forbidden', 'You do not have permission for this action.', 403) }
const pick = (v: unknown, set: readonly string[], what: string) => { if (v == null || v === '') return undefined; if (typeof v !== 'string' || !set.includes(v)) throw bad(`invalid ${what}`); return v }

export const inventoryList: H = async (b: Body) => {
  const r = await store.listAssets({ q: typeof b.q === 'string' ? b.q : undefined, environment: pick(b.environment, ENVIRONMENTS, 'environment'), criticality: pick(b.criticality, CRITICALITIES, 'criticality'), limit: Math.floor(Number(b.limit)) || 100, offset: Math.floor(Number(b.offset)) || 0 })
  const counts = await store.summary()
  return reply({ ...r, counts, last_import: await store.lastImport(), integrity: await store.integrity(), limits: { max_assets: LIMITS.maxAssets, max_bytes: LIMITS.maxBytes }, environments: ENVIRONMENTS, criticalities: CRITICALITIES })
}

export const inventoryImport: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'assets.manage')
  const g = hit(`inv-import:${ctx.user}`, 12, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many imports. Try again in ${g.retryAfter} s.`, 429)
  const format = b.format === 'json' ? 'json' : b.format === 'csv' ? 'csv' : null
  if (!format) throw bad('format must be csv or json')
  if (typeof b.content !== 'string') throw bad('content must be the file text')
  if (b.content.length > LIMITS.maxBytes) throw bad(`the file is larger than ${LIMITS.maxBytes / 1_000_000} MB`)
  const mode = b.mode === 'replace' ? 'replace' : 'merge'
  const dryRun = b.dry_run !== false          // the default is a preview: applying must be asked for
  const report = await store.importInventory({ format, content: b.content, mode, dryRun, confirmReplace: b.confirm_replace === true, actor: ctx.user })
  if (report.applied) await audit({ type: 'INVENTORY_IMPORTED', meta: { actor_login: ctx.user, mode, format, added: report.added.length, updated: report.updated.length, removed: report.removed.length, warnings: report.warnings.length } })
  return reply(report)
}

export const inventoryDelete: H = async (b: Body, ctx: Ctx) => {
  need(ctx, 'assets.manage')
  const name = typeof b.name === 'string' ? b.name.trim().slice(0, 120) : ''
  if (!name) throw bad('name is required')
  const ok = await store.deleteAsset(name)
  if (!ok) throw new ApiError('bad_request', 'Server not found', 404)
  await audit({ type: 'INVENTORY_DELETED', meta: { actor_login: ctx.user, name } })
  return reply({ deleted: name })
}

/** "Which server is this?" for a pair of addresses and a port. Same logic the notifier and the AI worker use. */
export const inventoryResolve: H = async (b: Body) => {
  const ip = (v: unknown, what: string) => { if (v == null || v === '') return null; const n = typeof v === 'string' ? normalizeIp(v) : null; if (!n) throw bad(`${what} is not a valid IP address`); return n }
  const port = b.port == null || b.port === '' ? null : Math.floor(Number(b.port))
  if (port != null && !(port >= 1 && port <= 65535)) throw bad('port must be 1-65535')
  return reply(await store.resolveStored({ published_ip: ip(b.published_ip ?? b.ip, 'published_ip'), internal_ip: ip(b.internal_ip, 'internal_ip'), port, protocol: typeof b.protocol === 'string' ? b.protocol.slice(0, 10) : null }))
}

/**
 * Destinations that received inbound traffic in the window and cannot be named from the inventory, with the reason. Bounded (top 300 destinations by denied/total sessions).
 * The numbers are exposure facts from the firewall; the "reason" says why the inventory could not name the destination.
 */
export const inventoryUnresolved: H = async (b: Body, ctx: Ctx) => {
  const tr = new Trace(ctx)
  const sc = scopeOf(b), s: Scope = { from: sc.from, to: sc.to }
  const c = compile('traffic', s, [`(${DIRECTION_SQL}) = 'inbound'`])
  const r = await tr.q('inventory: inbound destinations', `
    SELECT toString(dst_ip) AS published_ip, if(nat_dst_ip IN ('', '0.0.0.0', '::'), '', toString(nat_dst_ip)) AS internal_ip, count() AS sessions, countIf(${DENIED}) AS denied, uniqCombined(src_ip) AS sources,
      groupUniqArray(5)(dst_port) AS ports, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TABLE.traffic} ${c.where} GROUP BY published_ip, internal_ip ORDER BY denied DESC, sessions DESC LIMIT 300`, c.params, { heavy: true })
  const ix = await store.loadIndex()
  let mapped = 0
  const rows: any[] = []
  for (const x of r.rows as any[]) {
    const v = resolveTarget(ix, { published_ip: x.published_ip, internal_ip: x.internal_ip || null, port: Array.isArray(x.ports) && x.ports.length === 1 ? Number(x.ports[0]) : null })
    if (v.status === 'resolved') { mapped++; continue }
    rows.push({ ...x, sessions: Number(x.sessions), denied: Number(x.denied), sources: Number(x.sources), reason_code: v.code, reason: v.reason, candidates: v.candidates })
  }
  return tr.reply({ unresolved: rows, mapped_destinations: mapped, destinations_checked: (r.rows as any[]).length, window: s,
    note: 'Top 300 inbound destinations in the window by denied then total sessions. An unresolved destination is never given a guessed name; add it to the inventory or correct the conflicting entry.' })
}
