// Overview KPIs, time series, top-N, event lists, event detail and CSV export.
import { ApiError } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import { Params } from '../sql.ts'
import { Trace, bucketFor, num, SEV_COLS, type Reply } from './common.ts'
import { classifyLocation, decorateLoc } from './geo.ts'
import {
  ALLOWED, DENIED, DIRECTION_SQL, FIELD, SESSION_KEY, T_ENFORCED, TABLE, clamp, colOf, compile, kindsOf, q, sel,
  type Kind, type Scope,
} from './model.ts'

type Body = Record<string, any>
export type H = (b: Body, ctx: Ctx) => Promise<Reply>

export const scopeOf = (b: Body): Scope => {
  if (!b?.scope) throw new ApiError('bad_request', 'scope is required', 400)
  return b.scope as Scope
}

/** Same filters, another time window. */
const shift = (s: Scope, from: number, to: number): Scope => ({ ...s, from, to })

// ---------------------------------------------------------------- overview
async function kpiWindow(tr: Trace, s: Scope, label: string) {
  const tc = compile('traffic', s), hc = compile('threat', s)
  const traffic = tc.impossible ? null : tr.q(`${label}: traffic kpis`, `
    SELECT count() AS events, uniqCombined(${SESSION_KEY}) AS sessions, uniqExact(src_ip) AS src_ips, uniqExact(dst_ip) AS dst_ips,
      countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied, sum(bytes) AS bytes, sum(packets) AS packets,
      sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TABLE.traffic} ${tc.where}`, tc.params)
  const threat = hc.impossible ? null : tr.q(`${label}: threat kpis`, `
    SELECT count() AS events, countIf(severity IN ('critical','high')) AS critical_high, ${SEV_COLS},
      uniqExact(src_ip) AS src_ips, uniqExact(dst_ip) AS dst_ips, uniqExact(threat_id) AS signatures,
      countIf(${T_ENFORCED}) AS enforced, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TABLE.threat} ${hc.where}`, hc.params)
  // countries are counted from the firewall's own location strings; only real countries count (not private ranges or placeholders)
  const locs = (kind: Kind, c: ReturnType<typeof compile>) => c.impossible ? null : tr.q(`${label}: ${kind} locations`, `
    SELECT loc, sum(n) AS n FROM (
      SELECT src_location AS loc, count() AS n FROM ${TABLE[kind]} ${c.where} GROUP BY loc
      UNION ALL SELECT dst_location AS loc, count() AS n FROM ${TABLE[kind]} ${c.where} GROUP BY loc) GROUP BY loc`, c.params)
  const [t, h, tl, hl] = await Promise.all([traffic, threat, locs('traffic', tc), locs('threat', hc)])
  const countries = new Set<string>()
  let located = 0, total = 0
  for (const r of [...(tl?.rows ?? []), ...(hl?.rows ?? [])]) {
    const c = classifyLocation(r.loc)
    total += num(r.n)
    if (c.kind === 'country') { countries.add(c.key); located += num(r.n) }
  }
  return { traffic: t?.rows[0] ?? null, threat: h?.rows[0] ?? null, countries: countries.size, geo_events_resolved: located, geo_events_total: total }
}

export const overview: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const span = s.to - s.from
  const prevScope = shift(s, s.from - span, s.from)
  const cur = kpiWindow(tr, s, 'current')
  const prev = b.compare === false ? Promise.resolve(null) : kpiWindow(tr, prevScope, 'previous')

  // Most targeted destinations: by threat events, and by denied inbound traffic (separate lists; they answer different questions).
  const hc = compile('threat', s)
  const tc = compile('traffic', s, [DENIED])
  const targetedThreat = hc.impossible ? null : tr.q('targeted by threats', `
    SELECT dst_ip AS key, count() AS events, uniqCombined(src_ip) AS sources, ${SEV_COLS}, uniqCombined(threat_id) AS signatures, any(dst_location) AS location
    FROM ${TABLE.threat} ${hc.where} GROUP BY dst_ip ORDER BY events DESC LIMIT 10`, hc.params)
  const targetedDenied = tc.impossible ? null : tr.q('targeted by denied traffic', `
    SELECT dst_ip AS key, count() AS events, uniqCombined(src_ip) AS sources, sum(bytes) AS bytes
    FROM ${TABLE.traffic} ${tc.where} GROUP BY dst_ip ORDER BY events DESC LIMIT 10`, tc.params)
  const [c, p, a, d] = await Promise.all([cur, prev, targetedThreat, targetedDenied])
  return tr.reply({
    window: { from: s.from, to: s.to, span },
    previous_window: { from: prevScope.from, to: prevScope.to },
    current: c, previous: p,
    targeted_by_threats: a?.rows ?? [], targeted_by_denied: d?.rows ?? [],
  })
}

// ---------------------------------------------------------------- time series
export const timeseries: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const kind = kindsOf(b.kind)[0]
  const iv = b.interval ? clamp(b.interval, 1, 86400, 60) : bucketFor(s.to - s.from)
  const c = compile(kind, s)
  if (c.impossible) return tr.reply({ interval: iv, from: s.from, to: s.to, points: [], applicable: false })
  const bucket = `toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${c.p.add('UInt32', iv)} SECOND))`
  const sql = kind === 'traffic'
    ? `SELECT ${bucket} AS t, count() AS events, sum(bytes) AS bytes, sum(packets) AS packets,
         countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied,
         countIf(d = 'inbound') AS inbound, countIf(d = 'outbound') AS outbound, countIf(d = 'internal') AS internal,
         sumIf(bytes, d = 'inbound') AS inbound_bytes, sumIf(bytes, d = 'outbound') AS outbound_bytes
       FROM (SELECT event_time, bytes, packets, action, ${DIRECTION_SQL} AS d FROM ${TABLE.traffic} ${c.where})
       GROUP BY t ORDER BY t`
    : `SELECT ${bucket} AS t, count() AS events, ${SEV_COLS}, countIf(${T_ENFORCED}) AS enforced, uniqCombined(src_ip) AS sources
       FROM ${TABLE.threat} ${c.where} GROUP BY t ORDER BY t`
  const r = await tr.q(`${kind} timeseries`, sql, c.params)
  return tr.reply({ interval: iv, from: s.from, to: s.to, kind, points: r.rows, applicable: true })
}

// ---------------------------------------------------------------- top-N
const VIRTUAL_DIM: Record<string, string> = { traffic_direction: DIRECTION_SQL }
const DIM_BLOCK = new Set(['raw_message', 'event_time', 'ingest_time', 'receive_time', 'start_time', 'generated_time', 'sequence_number', 'rule_uuid'])

function dimExpr(kind: Kind, dim: string): { key: string; nonEmpty: string } {
  if (VIRTUAL_DIM[dim] && kind === 'traffic') return { key: VIRTUAL_DIM[dim], nonEmpty: '1' }
  const d = FIELD[dim]
  const col = d?.[kind]
  if (!d || !col || DIM_BLOCK.has(dim)) throw new ApiError('bad_request', `Cannot group ${kind} logs by "${dim}"`, 400)
  if (d.type === 'int') return { key: `toString(${q(col)})`, nonEmpty: '1' }
  return { key: q(col), nonEmpty: `${q(col)} != ''` }
}

const T_METRIC: Record<string, string> = { events: 'count()', bytes: 'sum(bytes)', denied: `countIf(${DENIED})`, sessions: `uniqCombined(${SESSION_KEY})`, sources: 'uniqCombined(src_ip)', targets: 'uniqCombined(dst_ip)' }
const H_METRIC: Record<string, string> = { events: 'count()', denied: `countIf(${T_ENFORCED})`, enforced: `countIf(${T_ENFORCED})`, sources: 'uniqCombined(src_ip)', targets: 'uniqCombined(dst_ip)' }

export const top: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const kind = kindsOf(b.kind)[0]
  const dim = dimExpr(kind, String(b.dim))
  const limit = clamp(b.limit, 1, 200, 10)
  const isCountry = b.dim === 'src_country' || b.dim === 'dst_country'
  const metricName = String(b.metric ?? 'events')
  const order = (kind === 'traffic' ? T_METRIC : H_METRIC)[metricName] ?? 'count()'
  const c = compile(kind, s, [dim.nonEmpty])
  if (c.impossible) return tr.reply({ rows: [], applicable: false })
  const cols = kind === 'traffic'
    ? `count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets`
    : `count() AS events, ${SEV_COLS}, countIf(${T_ENFORCED}) AS enforced, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets`
  // country dims need every raw value so that variants of one country merge before ranking
  const sqlLimit = isCountry ? 400 : limit
  const r = await tr.q(`top ${kind} by ${b.dim}`, `
    SELECT ${dim.key} AS key, ${cols}, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TABLE[kind]} ${c.where} GROUP BY key ORDER BY ${order} DESC, events DESC LIMIT ${sqlLimit}`, c.params)
  let rows = r.rows
  if (isCountry) {
    const m = new Map<string, any>()
    for (const row of rows) {
      const loc = classifyLocation(row.key)
      const cur = m.get(loc.key)
      if (!cur) m.set(loc.key, { ...row, key: loc.key, name: loc.name, loc_kind: loc.kind })
      else for (const k of Object.keys(row)) if (typeof row[k] === 'number' && !['last_seen', 'sources', 'targets'].includes(k)) cur[k] = num(cur[k]) + num(row[k])
    }
    rows = [...m.values()].sort((x, y) => num(y[metricName] ?? y.events) - num(x[metricName] ?? x.events)).slice(0, limit)
  }
  return tr.reply({ rows, applicable: true, dim: b.dim, kind })
}

// ---------------------------------------------------------------- event lists
const LIST_COLS: Record<Kind, string[]> = {
  traffic: ['event_time', 'src_ip', 'src_port', 'src_country', 'dst_ip', 'dst_port', 'dst_country', 'protocol', 'application', 'action', 'rule', 'bytes', 'bytes_sent', 'bytes_received', 'packets', 'elapsed_sec',
    'src_zone', 'dst_zone', 'in_interface', 'out_interface', 'nat_src_ip', 'nat_src_port', 'nat_dst_ip', 'nat_dst_port', 'firewall', 'session_id', 'log_subtype', 'session_end_reason', 'sequence_number', 'serial_number', 'start_time'],
  threat: ['event_time', 'severity', 'threat_name', 'threat_id', 'threat_category', 'src_ip', 'src_port', 'src_country', 'dst_ip', 'dst_port', 'dst_country', 'application', 'protocol', 'action', 'rule', 'firewall',
    'session_id', 'direction', 'log_subtype', 'url_or_filename', 'src_zone', 'dst_zone', 'nat_dst_ip', 'sequence_number', 'serial_number', 'repeat_count'],
}
/** identity columns every row carries, so a row can always be opened and correlated */
const IDENT: Record<Kind, string[]> = { traffic: ['event_time', 'sequence_number', 'serial_number', 'session_id', 'src_ip', 'dst_ip', 'start_time'], threat: ['event_time', 'sequence_number', 'serial_number', 'session_id', 'src_ip', 'dst_ip'] }

export function listColumns(kind: Kind, requested?: unknown): string[] {
  const want = Array.isArray(requested) && requested.length ? requested.map(String) : LIST_COLS[kind]
  const cols = want.filter((c) => colOf(c, kind) && c !== 'raw_message')
  return [...new Set([...cols, ...IDENT[kind]])]
}

const sortSql = (kind: Kind, sort: any): string => {
  const f = sort?.field ? String(sort.field) : 'event_time'
  const col = colOf(f, kind)
  if (!col || f === 'raw_message') throw new ApiError('bad_request', `Cannot sort ${kind} logs by "${f}"`, 400)
  const dir = sort?.dir === 'asc' ? 'ASC' : 'DESC'
  const sev = f === 'severity' && kind === 'threat' ? `multiIf(severity='critical',5,severity='high',4,severity='medium',3,severity='low',2,1)` : null
  return f === 'event_time' ? `ORDER BY event_time ${dir}, sequence_number ${dir}` : `ORDER BY ${sev ?? q(col)} ${dir}, event_time DESC`
}

export const events: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const kind = kindsOf(b.kind)[0]
  const pageSize = clamp(b.pageSize, 1, 500, 100)
  const page = clamp(b.page, 0, 10_000_000, 0)
  const offset = page * pageSize
  if (offset > 10_000) throw new ApiError('bad_request', 'Paging is limited to the first 10,000 rows. Narrow the time range or add filters.', 400)
  const cols = listColumns(kind, b.columns)
  const extra: string[] = []
  const c0 = compile(kind, s)
  if (c0.impossible) return tr.reply({ rows: [], hasMore: false, columns: cols, applicable: false, total: 0, totalCapped: false })
  const c = compile(kind, s, extra)
  // incremental polling for Live Traffic: only rows ingested after the watermark
  let order = sortSql(kind, b.sort)
  if (b.afterIngestMs != null) {
    const ms = clamp(b.afterIngestMs, 0, 4_102_444_800_000, 0)
    c.where += `\n  AND ingest_time > fromUnixTimestamp64Milli(${c.p.add('UInt64', ms)})`
    order = 'ORDER BY ingest_time DESC, sequence_number DESC'
  }
  const select = [...cols.map((x) => sel(x, kind)), `toUnixTimestamp64Milli(ingest_time) AS ingest_ms`]
  const rows = await tr.q(`${kind} events page`, `SELECT ${select.join(', ')} FROM ${TABLE[kind]} ${c.where} ${order} LIMIT ${pageSize + 1} OFFSET ${offset}`, c.params)
  const hasMore = rows.rows.length > pageSize
  let total: number | null = null, totalCapped = false
  if (b.withCount) {
    const cap = clamp(b.countCap, 1000, 5_000_000, 1_000_000)
    const n = await tr.q(`${kind} capped count`, `SELECT count() AS n FROM (SELECT 1 FROM ${TABLE[kind]} ${c0.where} LIMIT ${cap + 1})`, c0.params)
    total = Math.min(num(n.rows[0]?.n), cap); totalCapped = num(n.rows[0]?.n) > cap
  }
  return tr.reply({ rows: decorateLoc(rows.rows.slice(0, pageSize)), hasMore, columns: cols, applicable: true, total, totalCapped, page, pageSize })
}

// ---------------------------------------------------------------- one event, every field
export interface EventRef { kind: Kind; event_time: number; sequence_number?: string; serial_number?: string; session_id?: number; src_ip?: string; dst_ip?: string }
export function identityWhere(kind: Kind, b: Body, p: Params): string[] {
  const t = clamp(b.event_time, 1, 4_102_444_800, 0)
  if (!t) throw new ApiError('bad_request', 'event_time (epoch seconds) is required', 400)
  const w = [`event_time = fromUnixTimestamp(${p.add('UInt32', t)})`]
  if (b.sequence_number != null && b.sequence_number !== '') {
    const sn = String(b.sequence_number)
    if (!/^\d{1,20}$/.test(sn)) throw new ApiError('bad_request', 'sequence_number must be an unsigned integer', 400)
    w.push(`sequence_number = ${p.add('UInt64', sn)}`)
  }
  if (b.session_id != null && b.session_id !== '') w.push(`session_id = ${p.add('UInt64', clamp(b.session_id, 0, Number.MAX_SAFE_INTEGER, 0))}`)
  for (const k of ['serial_number', 'src_ip', 'dst_ip'] as const) if (b[k]) w.push(`${q(k)} = ${p.str(String(b[k]))}`)
  void kind
  return w
}

export const eventDetail: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const kind = kindsOf(b.kind)[0]
  const p = new Params()
  const w = identityWhere(kind, b, p)
  const r = await tr.q(`${kind} event detail`, `SELECT * REPLACE (toString(sequence_number) AS sequence_number) FROM (SELECT * FROM ${TABLE[kind]} WHERE ${w.join(' AND ')} LIMIT 2)`, p.vals)
  if (!r.rows.length) throw new ApiError('bad_request', 'Event not found. It may have aged out of retention.', 404)
  const row = r.rows[0]
  const known = new Map<string, string>() // column -> normalized id
  for (const f of Object.values(FIELD)) if (f[kind]) known.set(f[kind]!, f.id)
  const fields: { id: string; label: string; group: string; value: unknown; column: string }[] = []
  const other: Record<string, unknown> = {}
  for (const [col, val] of Object.entries(row)) {
    const id = known.get(col)
    if (!id) { other[col] = val; continue }
    const d = FIELD[id]
    fields.push({ id, label: d.label, group: d.group, value: d.type === 'time' ? `${val}` : val, column: col })
  }
  return tr.reply({ kind, fields, other, ambiguous: r.rows.length > 1 })
}

// ---------------------------------------------------------------- CSV export (streamed)
export async function exportQuery(b: Body): Promise<{ sql: string; params: Record<string, string | number>; kind: Kind; rows: number }> {
  const s = scopeOf(b)
  const kind = kindsOf(b.kind)[0]
  const cols = listColumns(kind, b.columns)
  const c = compile(kind, s)
  if (c.impossible) throw new ApiError('bad_request', 'These filters cannot match any rows in this log type.', 400)
  const max = clamp(b.max, 1, 50_000, 10_000)
  const out = cols.map((x) => {
    const d = FIELD[x]
    return d.type === 'time' ? `formatDateTime(${q(colOf(x, kind)!)}, '%Y-%m-%dT%H:%i:%SZ', 'UTC') AS ${q(x)}` : sel(x, kind)
  })
  return { sql: `SELECT ${out.join(', ')} FROM ${TABLE[kind]} ${c.where} ${sortSql(kind, b.sort)} LIMIT ${max}`, params: c.params, kind, rows: max }
}
