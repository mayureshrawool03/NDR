// Global search: one query, several independent record sources. Each source reports its own state (ok, denied, skipped, error), so a failure or a missing permission is
// shown to the user and never hidden behind results from the other sources. Nothing is invented: a source that cannot be searched says so.
//   * firewall traffic and threat logs: the caller's time range AND filters (the same compile() every dashboard query uses)
//   * NDR alerts, CSIRT-Fin findings: the time range only (the filters are firewall-log fields and do not apply to them); records overlapping the range are matched
//   * server inventory: not time-based (it is current state), so neither range nor filters apply
// Matching is case-insensitive, whitespace-trimmed and substring-based ("exact" is a subset of "partial"); an IP matches in either the source or the destination field.
import { all } from '../auth/db.ts'
import { Trace, num } from './common.ts'
import type { H } from './explore.ts'
import { TABLE, clamp, compile, type Kind, type Scope } from './model.ts'

/** Trim, collapse inner whitespace, normalise Unicode forms, cap the length. The caller lower-cases where it compares. */
export const normalizeQuery = (v: unknown): string => String(v ?? '').normalize('NFKC').replace(/\s+/g, ' ').trim().slice(0, 80)
/** A fragment of an IPv4/IPv6 address: hex digits, dots and colons, and at least one separator ("10.0", "45.125.", "fe80::1"). */
export const isIpFragment = (t: string) => /^[0-9a-fA-F:.]{2,45}$/.test(t) && /[.:]/.test(t)

export type SearchState = 'ok' | 'denied' | 'skipped' | 'error'
export interface SearchItem { type: string; value: string; snippet: string; status: string | null; last_seen: number | null; events?: number | null; ref?: Record<string, string | number | null> }
export interface SearchSource { id: string; label: string; state: SearchState; scope: 'time + filters' | 'time range only' | 'not time-based'; message?: string; items: SearchItem[]; more: boolean }

const msg = (e: unknown) => String((e as Error)?.message ?? e).slice(0, 200)

export const globalSearch: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const text = normalizeQuery(b.q), low = text.toLowerCase()
  const limit = clamp(b.limit, 1, 50, 6)
  if (text.length < 2) return tr.reply({ q: text, limit, sources: [], not_searchable: NOT_SEARCHABLE, too_short: true })
  // Scope: the caller's current time range and filters. Older callers send only `hours`.
  const to0 = Math.floor(Date.now() / 1000)
  const sc = (b.scope && typeof b.scope === 'object' ? b.scope : { from: to0 - clamp(b.hours, 1, 168, 24) * 3600, to: to0 }) as Scope
  const has = (p: string) => ctx.permissions.has(p)
  const from = Math.floor(Number(sc.from)), to = Math.ceil(Number(sc.to))
  const sources: SearchSource[] = []
  const src = (id: string, label: string, scope: SearchSource['scope'], need: string | null, run: () => Promise<{ items: SearchItem[]; more: boolean } | 'skipped'>) => async () => {
    const base = { id, label, scope, items: [] as SearchItem[], more: false }
    if (need && !has(need)) { sources.push({ ...base, state: 'denied', message: `You do not have permission to search ${label.toLowerCase()} (${need}). These were not searched.` }); return }
    try {
      const r = await run()
      if (r === 'skipped') sources.push({ ...base, state: 'skipped', message: 'The current filters cannot match this record type, so it was not searched. Clear the filters to include it.' })
      else sources.push({ ...base, state: 'ok', ...r })
    } catch (e) { sources.push({ ...base, state: 'error', message: `The search of ${label.toLowerCase()} failed: ${msg(e)}. Results for it are missing, not empty.` }) }
  }
  const logs = (kind: Kind, col: string, type: string, nice: string) => async (): Promise<{ items: SearchItem[]; more: boolean } | 'skipped'> => {
    const c = compile(kind, sc)
    if (c.impossible) return 'skipped'
    const r = await tr.q(`search ${type} (${kind})`, `SELECT ${col} AS key, count() AS events, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE[kind]} ${c.where} AND positionCaseInsensitive(${col}, {__q:String}) > 0 AND ${col} != '' GROUP BY key ORDER BY events DESC LIMIT ${limit + 1}`, { ...c.params, __q: text })
    return { more: r.rows.length > limit, items: r.rows.slice(0, limit).map((x) => ({ type, value: String(x.key), events: num(x.events), last_seen: num(x.last_seen) || null, status: null, snippet: `${nice}: ${num(x.events).toLocaleString('en-US')} ${kind} log events in range`, ref: { key: String(x.key) } })) }
  }
  const tasks: (() => Promise<void>)[] = []
  const logScope: SearchSource['scope'] = 'time + filters'
  if (isIpFragment(text)) {
    tasks.push(src('ip', 'IP addresses', logScope, 'investigation.view', async () => {
      const per = new Map<string, { events: number; src: number; dst: number; last: number; kinds: Set<string> }>()
      let skipped = 0
      for (const kind of ['traffic', 'threat'] as const) {
        const c = compile(kind, sc)
        if (c.impossible) { skipped++; continue }
        const q = (col: string, side: number) => `SELECT ${col} AS ip, ${side} AS side, event_time FROM ${TABLE[kind]} ${c.where} AND positionCaseInsensitive(${col}, {__q:String}) > 0`
        const r = await tr.q(`search ips (${kind})`, `SELECT ip, count() AS events, countIf(side = 1) AS as_src, countIf(side = 0) AS as_dst, toUnixTimestamp(max(event_time)) AS last_seen FROM (${q('src_ip', 1)} UNION ALL ${q('dst_ip', 0)}) GROUP BY ip ORDER BY events DESC LIMIT ${limit + 1}`, { ...c.params, __q: text })
        for (const x of r.rows) { const k = String(x.ip), cur = per.get(k) ?? { events: 0, src: 0, dst: 0, last: 0, kinds: new Set<string>() }; cur.events += num(x.events); cur.src += num(x.as_src); cur.dst += num(x.as_dst); cur.last = Math.max(cur.last, num(x.last_seen)); cur.kinds.add(kind); per.set(k, cur) }
      }
      if (skipped === 2) return 'skipped'
      const rows = [...per.entries()].sort((a, z) => z[1].events - a[1].events)
      return { more: rows.length > limit, items: rows.slice(0, limit).map(([ip, v]) => ({ type: 'ip', value: ip, events: v.events, last_seen: v.last || null, status: null, snippet: `${v.events.toLocaleString('en-US')} log events: ${v.src.toLocaleString('en-US')} as source, ${v.dst.toLocaleString('en-US')} as destination (${[...v.kinds].join(' and ')} logs)`, ref: { key: ip } })) }
    }))
  } else {
    tasks.push(src('application', 'Applications', logScope, 'investigation.view', logs('traffic', 'application', 'application', 'Application')))
    tasks.push(src('rule', 'Firewall rules', logScope, 'investigation.view', logs('traffic', 'rule_name', 'rule', 'Firewall rule')))
    tasks.push(src('threat', 'Threat signatures', logScope, 'investigation.view', logs('threat', 'threat_name', 'threat', 'Threat')))
  }
  // Servers and host names from the inventory (and the IP addresses recorded for them).
  tasks.push(src('asset', 'Servers (inventory)', 'not time-based', 'assets.view', async () => {
    const rows = await all<any>(`SELECT a.id, a.name, a.hostname, a.environment, a.role, a.criticality, COALESCE(array_agg(i.ip ORDER BY i.ip) FILTER (WHERE i.ip IS NOT NULL), '{}') AS ips
      FROM inv_assets a LEFT JOIN inv_asset_ips i ON i.asset_id = a.id
      GROUP BY a.id HAVING strpos(lower(a.name), ?) > 0 OR strpos(lower(a.hostname), ?) > 0 OR strpos(lower(a.role), ?) > 0 OR bool_or(strpos(lower(i.ip), ?) > 0)
      ORDER BY (lower(a.name) = ?) DESC, a.name LIMIT ?`, low, low, low, low, low, limit + 1)
    return { more: rows.length > limit, items: rows.slice(0, limit).map((a: any) => ({ type: 'asset', value: a.hostname ? `${a.name} (${a.hostname})` : a.name, last_seen: null, status: `${a.environment}, criticality ${a.criticality}`, snippet: `${a.role || 'role not recorded'}; IPs: ${(a.ips as string[]).slice(0, 4).join(', ') || 'none recorded'}`, ref: { ip: (a.ips as string[])[0] ?? null } })) }
  }))
  tasks.push(src('alert', 'NDR alerts', 'time range only', 'alerts.view', async () => {
    const rows = await all<any>(`SELECT id, category, severity, status, suppressed, src_ip, dst_ip, asset, last_seen, observations, summary->>'hostname' AS hostname FROM ml_alerts
      WHERE last_seen >= ? AND first_seen <= ? AND (strpos(lower(id), ?) > 0 OR strpos(lower(category), ?) > 0 OR strpos(lower(COALESCE(src_ip,'')), ?) > 0 OR strpos(lower(COALESCE(dst_ip,'')), ?) > 0 OR strpos(lower(COALESCE(asset,'')), ?) > 0 OR strpos(lower(COALESCE(summary->>'hostname','')), ?) > 0)
      ORDER BY array_position(ARRAY['informational','low','medium','high','critical'], severity) DESC, last_seen DESC LIMIT ?`, from, to, low, low, low, low, low, low, limit + 1)
    return { more: rows.length > limit, items: rows.slice(0, limit).map((a: any) => ({ type: 'alert', value: `${String(a.category).replace(/_/g, ' ')}: ${a.src_ip ?? 'source not recorded'} → ${a.dst_ip ?? 'destination not recorded'}`, last_seen: num(a.last_seen) || null, events: num(a.observations), status: `${a.status}${a.suppressed ? ' (suppressed)' : ''}`, snippet: `${a.severity} severity; ${num(a.observations).toLocaleString('en-US')} observations${a.asset ? `; asset ${a.asset}` : ''}${a.hostname ? `; host ${a.hostname}` : ''}`, ref: { id: String(a.id) } })) }
  }))
  tasks.push(src('finding', 'CSIRT-Fin findings', 'time range only', 'threat_intel.view', async () => {
    const rows = await all<any>(`SELECT id, rule, category, severity, status, host_ip, host_name, peer_ip, dst_port, indicator, events, last_seen FROM ti_detections
      WHERE last_seen >= ? AND first_seen <= ? AND (strpos(lower(COALESCE(host_ip,'')), ?) > 0 OR strpos(lower(COALESCE(peer_ip,'')), ?) > 0 OR strpos(lower(COALESCE(host_name,'')), ?) > 0 OR strpos(lower(COALESCE(indicator,'')), ?) > 0 OR strpos(lower(rule), ?) > 0)
      ORDER BY array_position(ARRAY['informational','low','medium','high','critical'], severity) DESC, last_seen DESC LIMIT ?`, from, to, low, low, low, low, low, limit + 1)
    return { more: rows.length > limit, items: rows.slice(0, limit).map((d: any) => ({ type: 'finding', value: `${String(d.rule).replace(/_/g, ' ')}: ${d.host_name ?? d.host_ip ?? 'host not recorded'} → ${d.peer_ip ?? d.indicator ?? 'destination not recorded'}${d.dst_port ? `:${d.dst_port}` : ''}`, last_seen: num(d.last_seen) || null, events: num(d.events), status: d.status, snippet: `${d.severity} severity; ${num(d.events).toLocaleString('en-US')} events`, ref: { id: num(d.id), category: d.category, host_ip: d.host_ip } })) }
  }))
  await Promise.all(tasks.map((t) => t()))
  const order = ['ip', 'application', 'rule', 'threat', 'alert', 'finding', 'asset']
  sources.sort((a, z) => order.indexOf(a.id) - order.indexOf(z.id))
  return tr.reply({ q: text, limit, scope: { from, to, filters: sc.filters ?? {} }, as_of: to0, sources, not_searchable: NOT_SEARCHABLE })
}

/** Record types the platform does not hold, so a search can never find them. Said plainly in the results. */
const NOT_SEARCHABLE = [
  'DNS query names and TLS names (not ingested; hostnames come only from the server inventory, alerts and findings)',
  'Packet payloads, HTTP headers and request bodies (not ingested)',
  'Endpoint, process and file events (not ingested)',
]
