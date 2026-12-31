// Destination IPs with DNS names, for the console panel and its CSV. One row per destination for the selected time range and filters:
// events, distinct sources, first/last seen (exact, from ClickHouse), the top sources of the rows on screen, and the PTR result.
// Reverse DNS can be missing, stale or set to anything by whoever holds the address block: it is context, never a verdict.
import { ApiError, query } from '../ch.ts'
import { audit } from '../auth/audit.ts'
import { hit } from '../auth/rateLimit.ts'
import { Trace, num, record } from './common.ts'
import { DnsCache } from './dnsCache.ts'
import { dnsClients, dnsConfig, resolveIp, type DnsResult } from './flowDns.ts'
import { ipClass, type IpClass } from './flowReport.ts'
import { loadIndex } from '../inventory/store.ts'
import type { Index } from '../inventory/resolve.ts'
import { inventoryOf, MAPPING_WORDS, type MappingStatus, type PanelInventory } from './flowInventory.ts'
import { build, scopeOf, type Download } from './flows.ts'
import type { H } from './explore.ts'
import { DENIED, TABLE, clamp } from './model.ts'
import { openAlerts } from './flowAlerts.ts'
import { buildIndex } from '../inventory/resolve.ts'

type Body = Record<string, any>
/** Most destinations (by events) held for one selection. Beyond this the panel says so. */
export const MAX_DESTINATIONS = 20_000
export const TOP_SOURCES = 5
const PAGE_BUDGET_MS = 3000

export type PanelStatus = 'found' | 'none' | 'failed' | 'pending' | 'unavailable'
export interface DstAgg { dst_ip: string; cls: IpClass; events: number; sources: number; denied: number; first_seen: number; last_seen: number }
export interface PanelDns { status: PanelStatus; record_type: 'PTR'; names: string[]; forward: DnsResult['forward']; source: string; looked_up: number | null }
export { inventoryOf, MAPPING_WORDS, type MappingStatus, type PanelInventory }
/** `open_alerts`: open, unsuppressed ML alerts whose asset is this address. `repeated_denied`: same lead rule as the Assets page (at least 100 denied sessions from at least 2 sources). A lead, not a verdict. */
export type PanelRow = DstAgg & { dns: PanelDns; inventory: PanelInventory; open_alerts: number; repeated_denied: boolean }
export const repeatedDenied = (d: { denied: number; sources: number }) => d.denied >= 100 && d.sources >= 2

export function toDns(enabled: boolean, r: DnsResult | undefined): PanelDns {
  const base = { record_type: 'PTR' as const, names: [] as string[], forward: '' as const, source: '', looked_up: null }
  if (!enabled) return { ...base, status: 'unavailable' }
  if (!r) return { ...base, status: 'pending' }
  return { record_type: 'PTR', status: r.status === 'not_completed' ? 'pending' : r.status, names: r.names, forward: r.forward, source: r.source, looked_up: r.at }
}

export interface View { q?: string; status?: string; mapping?: string; flag?: string; cls?: string; sort?: { field?: string; dir?: string } }
const STATUS_ORDER: Record<PanelStatus, number> = { found: 0, none: 1, failed: 2, pending: 3, unavailable: 4 }
const ipKey = (ip: string) => (ip.includes(':') ? `6${ip}` : `4${ip.split('.').map((x) => x.padStart(3, '0')).join('.')}`)

/** Search (destination IP or DNS name), filters and sort. Rows without a value for the sort column always go last. */
export function applyView(rows: PanelRow[], v: View): PanelRow[] {
  const q = String(v.q ?? '').trim().slice(0, 253).toLowerCase()
  const inv = (r: PanelRow) => [r.inventory.name, r.inventory.hostname, ...r.inventory.candidates].some((n) => !!n && n.toLowerCase().includes(q))
  const out = rows.filter((r) => (!v.status || r.dns.status === v.status) && (!v.mapping || r.inventory.status === v.mapping) && (!v.flag || (v.flag === 'alerts' ? r.open_alerts > 0 : v.flag === 'denied' ? r.repeated_denied : true)) && (!v.cls || r.cls === v.cls)
    && (!q || r.dst_ip.toLowerCase().includes(q) || inv(r) || r.dns.names.some((n) => n.toLowerCase().includes(q))))
  const field = String(v.sort?.field ?? 'events'), dir = v.sort?.dir === 'asc' ? 1 : -1
  const key: (r: PanelRow) => string | number =
    field === 'dst_ip' ? (r) => ipKey(r.dst_ip) : field === 'inventory' ? (r) => (r.inventory.name ?? '').toLowerCase() : field === 'mapping' ? (r) => r.inventory.status : field === 'name' ? (r) => r.dns.names[0] ?? '' : field === 'status' ? (r) => STATUS_ORDER[r.dns.status]
      : field === 'sources' ? (r) => r.sources : field === 'denied' ? (r) => r.denied : field === 'last_seen' ? (r) => r.last_seen : (r) => r.events
  return out.sort((a, b) => {
    const x = key(a), y = key(b)
    return Number(x === '') - Number(y === '') || (x < y ? -dir : x > y ? dir : 0) || b.events - a.events || (ipKey(a.dst_ip) < ipKey(b.dst_ip) ? -1 : 1)
  })
}

// ---------- shared state ----------
let cache: DnsCache | undefined
const dnsCache = () => {
  if (!cache) { const clients = dnsClients(dnsConfig()); cache = new DnsCache({ resolve: (ip) => resolveIp(ip, clients) }) }
  return cache
}
// The panel polls while lookups are pending; the aggregation behind it is reused for a minute so polling does not re-run it.
const recent = new Map<string, { at: number; value: Promise<unknown> }>()
function remember<T>(key: string, make: () => Promise<T>): Promise<T> {
  const now = Date.now()
  for (const [k, v] of recent) if (now - v.at > 60_000 || recent.size > 40) recent.delete(k)
  let e = recent.get(key)
  if (!e) { e = { at: now, value: make() }; recent.set(key, e); e.value.catch(() => recent.delete(key)) }
  return e.value as Promise<T>
}

async function destinations(tr: Trace | null, b: Body): Promise<{ rows: DstAgg[]; truncated: boolean }> {
  const x = build(b)
  if (x.impossible) return { rows: [], truncated: false }
  const sql = `
    SELECT dst_ip, count() AS events, uniqExact(src_ip) AS sources, countIf(${DENIED}) AS denied, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TABLE.traffic} ${x.where} GROUP BY dst_ip ORDER BY events DESC, dst_ip LIMIT ${MAX_DESTINATIONS + 1}`
  return remember(JSON.stringify([sql, x.params]), async () => {
    const r = tr ? await tr.q('destinations', sql, x.params, { heavy: true }) : await query(sql, x.params, { heavy: true })
    return {
      truncated: r.rows.length > MAX_DESTINATIONS,
      rows: r.rows.slice(0, MAX_DESTINATIONS).map((d: any) => ({ dst_ip: String(d.dst_ip), cls: ipClass(String(d.dst_ip)), events: num(d.events), sources: num(d.sources), denied: num(d.denied), first_seen: num(d.first_seen), last_seen: num(d.last_seen) })),
    }
  })
}

export interface SourceContext { src_ip: string; events: number; first_seen: number; last_seen: number }
async function topSources(tr: Trace, b: Body, ips: string[]): Promise<Map<string, SourceContext[]>> {
  const out = new Map<string, SourceContext[]>()
  if (!ips.length) return out
  const x = build(b, (p) => [`dst_ip IN (${ips.map((ip) => p.str(ip)).join(',')})`])
  const sql = `
    SELECT dst_ip, src_ip, count() AS events, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TABLE.traffic} ${x.where} GROUP BY dst_ip, src_ip ORDER BY events DESC, src_ip LIMIT ${TOP_SOURCES} BY dst_ip`
  const rows = await remember(JSON.stringify([sql, x.params]), async () => (await tr.q('top sources of these destinations', sql, x.params, { heavy: true })).rows)
  for (const r of rows as any[]) {
    const list = out.get(r.dst_ip) ?? []
    list.push({ src_ip: r.src_ip, events: num(r.events), first_seen: num(r.first_seen), last_seen: num(r.last_seen) })
    out.set(r.dst_ip, list)
  }
  return out
}

/** The one place destinations are joined with DNS, inventory and alert context, so the panel and its CSV cannot disagree. */
export function joinRows(agg: DstAgg[], o: { dns: (ip: string) => PanelDns; ix: Index; alerts: Map<string, number> }): PanelRow[] {
  return agg.map((d) => ({ ...d, dns: o.dns(d.dst_ip), inventory: inventoryOf(o.ix, d.dst_ip), open_alerts: o.alerts.get(d.dst_ip) ?? 0, repeated_denied: repeatedDenied(d) }))
}
/** Inventory index for this user: without assets.view the inventory is not consulted (names are protected like the Assets page). */
const indexFor = async (can: boolean): Promise<Index> => (can ? loadIndex() : buildIndex([]))

// ---------- one page of the panel ----------
export const dstDns: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const pageSize = clamp(b.pageSize, 10, 100, 25)
  const page = clamp(b.page, 0, 10_000, 0)
  const view: View = { q: b.q, status: b.status, mapping: b.mapping, flag: b.flag, cls: b.cls, sort: b.sort }
  const canInv = ctx.permissions.has('assets.view')
  const ix = await indexFor(canInv), alerts = canInv ? await openAlerts() : new Map<string, number>() // alerts, like inventory names, need assets.view
  const enabled = dnsConfig().enabled
  const { rows: agg, truncated } = await destinations(tr, b)
  const c = enabled ? dnsCache() : undefined
  const join = (): PanelRow[] => joinRows(agg, { dns: (ip) => toDns(enabled, c?.get(ip)), ix, alerts })
  const slice = (list: PanelRow[]) => list.slice(page * pageSize, (page + 1) * pageSize)

  let matched = applyView(join(), view)
  if (c) {
    await c.now(slice(matched).map((r) => r.dst_ip), PAGE_BUDGET_MS)
    matched = applyView(join(), view)
    c.background(agg.map((d) => d.dst_ip))
  }
  const shown = slice(matched)
  const context = await topSources(tr, b, shown.map((r) => r.dst_ip))
  const pending = c ? agg.reduce((n, d) => n + (c.get(d.dst_ip) ? 0 : 1), 0) : 0
  return tr.reply({
    rows: shown.map((r) => ({ ...r, top_sources: context.get(r.dst_ip) ?? [] })),
    matched: matched.length, total: agg.length, truncated, page, pageSize, top_sources_limit: TOP_SOURCES,
    dns: { enabled, looked_up: enabled ? agg.length - pending : 0, pending },
    inventory: { servers: ix.size, available: ix.size > 0, restricted: !canInv },
  })
}

// ---------- CSV of every matching destination ----------
const WORDS: Record<PanelStatus, string> = { found: 'Name found', none: 'No DNS name found', failed: 'Lookup failed', pending: 'Not looked up yet', unavailable: 'DNS lookup unavailable' }
/** Quoted, and never executable as a spreadsheet formula: hostnames are chosen by third parties. */
export const csvCell = (v: unknown) => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return `"${s.replace(/"/g, '""')}"` }
const iso = (sec: number | null) => (sec ? new Date(sec * 1000).toISOString().slice(0, 19) + 'Z' : '')

export function toCsv(rows: PanelRow[]): string {
  const head = ['Destination IP', 'Server Inventory Name', 'Inventory Mapping Status', 'Inventory Environment', 'Inventory Criticality', 'DNS Names (PTR)', 'Record Type', 'Lookup Status', 'Forward Confirmed', 'Lookup Time (UTC)', 'Lookup Source', 'Address Type', 'Event Count', 'Source IPs', 'Denied Events', 'Open Alerts', 'First Seen (UTC)', 'Last Seen (UTC)']
  const lines = rows.map((r) => [r.dst_ip, r.inventory.name ?? (r.inventory.status === 'ambiguous' ? `Ambiguous: ${r.inventory.candidates.join(' | ')}` : 'No server inventory match'), MAPPING_WORDS[r.inventory.status], r.inventory.environment ?? '', r.inventory.criticality ?? '', r.dns.names.join(';') || WORDS[r.dns.status], r.dns.record_type, WORDS[r.dns.status], r.dns.forward, iso(r.dns.looked_up), r.dns.source, r.cls, r.events, r.sources, r.denied, r.open_alerts, iso(r.first_seen), iso(r.last_seen)].map(csvCell).join(','))
  return [head.map(csvCell).join(','), ...lines].join('\n') + '\n'
}

export async function dstDnsExport(b: Body, user: string, canInventory = false): Promise<Download> {
  const g = hit(`v4xf:${user}`, 10, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many exports. Try again in ${g.retryAfter} s.`, 429)
  const t0 = Date.now(), route = 'POST /api/v4/flows/export (dns)'
  try {
    const s = scopeOf(b)
    const { rows: agg, truncated } = await destinations(null, b)
    if (truncated) throw new ApiError('bad_request', `This selection has more than ${MAX_DESTINATIONS.toLocaleString('en-US')} destinations. Narrow the time range or filters.`, 413)
    const enabled = dnsConfig().enabled
    const c = enabled ? dnsCache() : undefined
    const ix = await indexFor(canInventory), alerts = canInventory ? await openAlerts() : new Map<string, number>()
    const matched = applyView(joinRows(agg, { dns: (ip) => toDns(enabled, c?.get(ip)), ix, alerts }), { q: b.q, status: b.status, mapping: b.mapping, flag: b.flag, cls: b.cls, sort: b.sort })
    audit({ type: 'DATA_EXPORTED', loginId: user, meta: { kind: 'destination_dns_csv', from: s.from, to: s.to, search: String(b.search ?? '') || null, destinations: matched.length } }).catch((e) => console.warn('audit failed:', (e as Error).message))
    record(route, Date.now() - t0, undefined, user)
    const stamp = new Date(s.from * 1000).toISOString().slice(0, 10) + '_' + new Date(s.to * 1000).toISOString().slice(0, 10)
    return { type: 'text/csv; charset=utf-8', filename: `destination-dns_${stamp}.csv`, buffer: Buffer.from(toCsv(matched), 'utf8') }
  } catch (e) {
    record(route, Date.now() - t0, { kind: e instanceof ApiError ? e.kind : 'internal', message: (e as Error).message }, user)
    throw e
  }
}
