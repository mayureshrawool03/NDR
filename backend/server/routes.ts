import { COLUMNS, COLUMN_MAP, VIRTUAL_FIELDS } from '../shared/schema.ts'
import type { Scope } from '../shared/filters.ts'
import { scoreEntity, type RiskFeatures } from '../shared/risk.ts'
import { ApiError, query, queryCsv, type Result } from './ch.ts'
import { T, config } from './config.ts'
import {
  ALLOWED, DENIED, EXTERNAL_DST, HIGH_RISK, SESSION_KEY, TUNNELED, UNKNOWN_APP, UNSANCT_SAAS,
  Params, compileScope,
} from './sql.ts'
import { runDetections, DETECTIONS } from './detections.ts'
import { health as ndrHealth, dataSources, threatEvents } from './ndr.ts'
import { cached } from './cache.ts'
import { v4Routes } from './v4/index.ts'
import { alertsAct, alertsGet, alertsList, docDelete, docList, docPut, incidentsCreate, incidentsGet, incidentsList, incidentsUpdate } from './soc.ts'

type Body = Record<string, any>
export interface Ctx { user: string; permissions: ReadonlySet<string> }
export type Handler = (body: Body, ctx: Ctx) => Promise<{ data: unknown; meta: unknown }>

const SESS = `uniqCombined(${SESSION_KEY})`
const clampInt = (v: unknown, lo: number, hi: number, d: number) => {
  const n = Math.floor(Number(v))
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d
}
const ok = (r: Result, data: unknown = r.rows) => ({ data, meta: r.meta })
const scopeOf = (b: Body): Scope => b.scope as Scope

// ---------- schema / health / freshness ----------
let schemaCache: { at: number; cols: string[] } | null = null
async function liveColumns(): Promise<string[]> {
  if (schemaCache && Date.now() - schemaCache.at < 300_000) return schemaCache.cols
  const r = await query<{ name: string }>(`DESCRIBE TABLE ${T}`)
  schemaCache = { at: Date.now(), cols: r.rows.map((x) => x.name) }
  return schemaCache.cols
}

const schema: Handler = async () => {
  const live = new Set(await liveColumns())
  return {
    data: {
      columns: COLUMNS.filter((c) => live.has(c.name)),
      missing: COLUMNS.filter((c) => !live.has(c.name)).map((c) => c.name),
      virtual: VIRTUAL_FIELDS,
      table: `${config.database}.${config.table}`,
    },
    meta: [],
  }
}

const health: Handler = async () => {
  const r = await query(`SELECT version() AS version, now() AS server_time`)
  return ok(r, { ...r.rows[0], table: `${config.database}.${config.table}` })
}

const freshness: Handler = async () => {
  let r = await query(
    `SELECT toUnixTimestamp(max(event_time)) AS latest_event, toUnixTimestamp(max(ingest_time)) AS latest_ingest, toUnixTimestamp(now()) AS now
     FROM ${T} WHERE event_time >= now() - INTERVAL 2 DAY`,
  )
  if (!r.rows[0]?.latest_event) {
    r = await query(`SELECT toUnixTimestamp(max(event_time)) AS latest_event, toUnixTimestamp(max(ingest_time)) AS latest_ingest, toUnixTimestamp(now()) AS now FROM ${T}`)
  }
  return ok(r, r.rows[0])
}

// ---------- KPIs ----------
const KPI_SELECT = (nowExpr: string) => `
  count() AS events,
  ${SESS} AS sessions,
  uniqCombinedIf(${SESSION_KEY}, event_time >= ${nowExpr} - 300) AS active_sessions,
  uniqCombinedIf(${SESSION_KEY}, log_subtype = 'start') AS new_sessions,
  uniqCombinedIf(${SESSION_KEY}, ${DENIED}) AS denied_sessions,
  uniqCombinedIf(${SESSION_KEY}, ${ALLOWED}) AS allowed_sessions,
  uniqCombined(src_ip) AS src_ips,
  uniqCombined(dst_ip) AS dst_ips,
  sum(bytes) AS bytes, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received,
  sum(packets) AS packets, sum(packets_sent) AS packets_sent, sum(packets_received) AS packets_received,
  sumIf(bytes, ${ALLOWED}) AS allowed_bytes,
  countIf(${DENIED}) AS denied_events,
  countIf(${ALLOWED}) AS allowed_events,
  countIf(${HIGH_RISK}) AS high_risk_events,
  uniqCombinedIf(application, ${HIGH_RISK}) AS high_risk_apps,
  uniqCombinedIf(application, ${UNSANCT_SAAS}) AS unsanct_saas_apps,
  countIf(${UNSANCT_SAAS}) AS unsanct_saas_events,
  uniqCombinedIf(src_user, src_user != '') AS users,
  uniqCombinedIf(src_user, src_user != '' AND event_time >= ${nowExpr} - 900) AS active_users,
  uniqCombinedIf(dst_ip, ${EXTERNAL_DST}) AS external_dsts,
  uniqCombinedIf(application, application != '') AS apps_total,
  uniqCombinedIf(application, app_is_saas = 1) AS apps_saas,
  uniqCombinedIf(application, ${TUNNELED}) AS apps_tunneled,
  uniqCombinedIf(application, ${UNKNOWN_APP}) AS apps_unknown,
  uniqCombinedIf(src_user, src_user != '' AND ${HIGH_RISK}) AS users_high_risk_apps,
  uniqCombinedIf(src_user, src_user != '' AND ${UNSANCT_SAAS}) AS users_unsanct_saas,
  uniqCombined(firewall_host, serial_number) AS firewalls,
  uniqCombinedIf(rule_name, rule_name != '') AS rules,
  uniqCombined(dst_port) AS ports,
  toUnixTimestamp(min(event_time)) AS first_seen,
  toUnixTimestamp(max(event_time)) AS last_seen`

const kpis: Handler = async (b) => {
  const s = scopeOf(b)
  const cur = compileScope(s)
  const metas = []
  const now = `fromUnixTimestamp(${cur.p.add('UInt32', Math.ceil(s.to))})`
  const r = await query(`SELECT ${KPI_SELECT(now)}\nFROM ${T}\n${cur.where}`, cur.params)
  metas.push(r.meta)
  let prev: Record<string, number> | null = null
  if (b.compare) {
    const span = s.to - s.from
    const pc = compileScope({ ...s, from: s.from - span, to: s.from })
    const pn = `fromUnixTimestamp(${pc.p.add('UInt32', Math.ceil(s.from))})`
    const pr = await query(`SELECT ${KPI_SELECT(pn)}\nFROM ${T}\n${pc.where}`, pc.params)
    prev = pr.rows[0]
    metas.push(pr.meta)
  }
  return { data: { current: r.rows[0], previous: prev }, meta: metas }
}

// ---------- time series ----------
const NICE = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400]
export function bucketFor(span: number, target = 120): number {
  const raw = span / target
  return NICE.find((n) => n >= raw) ?? 86400
}

const timeseries: Handler = async (b) => {
  const s = scopeOf(b)
  const iv = b.interval ? clampInt(b.interval, 1, 86400, 60) : bucketFor(s.to - s.from)
  const c = compileScope(s)
  const ivp = c.p.add('UInt32', iv)
  const bucket = `toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${ivp} SECOND))`

  // Split mode: one series per top-N value of a dimension (e.g. traffic over time by application).
  if (b.splitBy) {
    const dim = topDimExpr(String(b.splitBy))
    const metric = METRIC_SQL[b.metric ?? 'bytes'] ?? 'sum(bytes)'
    const n = clampInt(b.topN, 1, 10, 5)
    const keysQ = await query<{ key: string }>(
      `SELECT ${dim.key} AS key FROM ${T} ${c.where} AND ${dim.nonEmpty} GROUP BY key ORDER BY ${metric} DESC LIMIT ${n}`,
      c.params,
    )
    const keys = keysQ.rows.map((r) => r.key)
    if (!keys.length) return { data: { interval: iv, from: s.from, to: s.to, keys, points: [] }, meta: [keysQ.meta] }
    const kp = keys.map((k) => c.p.str(k)).join(',')
    const r = await query(
      `SELECT ${bucket} AS t, ${dim.key} AS key, count() AS events, ${SESS} AS sessions, sum(bytes) AS bytes, sum(packets) AS packets
       FROM ${T} ${c.where} AND ${dim.key} IN (${kp})
       GROUP BY t, key ORDER BY t`,
      c.params,
    )
    return { data: { interval: iv, from: s.from, to: s.to, keys, points: r.rows }, meta: [keysQ.meta, r.meta] }
  }

  const r = await query(
    `SELECT ${bucket} AS t,
       count() AS events, ${SESS} AS sessions,
       sum(bytes) AS bytes, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received,
       sum(packets) AS packets, sum(packets_sent) AS packets_sent, sum(packets_received) AS packets_received,
       countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied, countIf(${HIGH_RISK}) AS high_risk,
       uniqCombinedIf(${SESSION_KEY}, log_subtype = 'start') AS new_sessions
     FROM ${T}
     ${c.where}
     GROUP BY t ORDER BY t`,
    c.params,
  )
  return ok(r, { interval: iv, from: s.from, to: s.to, points: r.rows })
}

// ---------- top-N ----------
// bytes/packets are spelled as aggregates in ORDER BY: with prefer_column_name_to_alias the bare names would resolve to raw columns
const METRIC_SQL: Record<string, string> = { events: 'count()', sessions: SESS, bytes: 'sum(bytes)', packets: 'sum(packets)', denied: `countIf(${DENIED})`, max_risk: 'max(app_risk)' }
const topDimExpr = (dim: string): { key: string; nonEmpty: string } => {
  const col = COLUMN_MAP[dim]
  if (!col || col.kind === 'array' || col.kind === 'time') throw new ApiError('bad_request', `Cannot group by ${dim}`, 400)
  const q = `\`${col.name}\``
  if (col.kind === 'uint' || col.kind === 'bool') return { key: `toString(${q})`, nonEmpty: '1' }
  if (col.kind === 'uuid') return { key: `toString(${q})`, nonEmpty: `${q} != toUUID('00000000-0000-0000-0000-000000000000')` }
  return { key: q, nonEmpty: `${q} != ''` }
}

const top: Handler = async (b) => {
  const dim = topDimExpr(String(b.dim))
  const metric = METRIC_SQL[b.metric ?? 'bytes'] ?? 'sum(bytes)'
  const limit = clampInt(b.limit, 1, 200, 10)
  const c = compileScope(scopeOf(b), [dim.nonEmpty])
  const r = await query(
    `SELECT ${dim.key} AS key, count() AS events, ${SESS} AS sessions,
       sum(bytes) AS bytes, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received,
       sum(packets) AS packets, countIf(${DENIED}) AS denied, max(app_risk) AS max_risk,
       toUnixTimestamp(max(event_time)) AS last_seen
     FROM ${T}
     ${c.where}
     GROUP BY key ORDER BY ${metric} DESC, events DESC LIMIT ${limit}`,
    c.params,
  )
  return ok(r)
}

// ---------- event / session lists ----------
const LIST_DEFAULT = [
  'event_time', 'firewall_host', 'device_name', 'log_type', 'log_subtype', 'src_ip', 'src_user', 'src_port', 'dst_ip', 'dst_user', 'dst_port',
  'protocol', 'src_zone', 'dst_zone', 'application', 'app_risk', 'url_category', 'bytes', 'packets', 'action', 'rule_name', 'session_id',
  'serial_number', 'start_time', 'elapsed_sec', 'session_end_reason', 'sequence_number',
]

async function listColumns(requested: unknown): Promise<string[]> {
  const live = new Set(await liveColumns())
  const want = Array.isArray(requested) && requested.length ? (requested as string[]) : LIST_DEFAULT
  const cols = want.filter((c) => COLUMN_MAP[c] && live.has(c))
  // always include identifiers needed for row identity / drill-down
  for (const k of ['event_time', 'session_id', 'serial_number', 'sequence_number', 'start_time', 'src_ip', 'dst_ip']) if (!cols.includes(k) && live.has(k)) cols.push(k)
  return [...new Set(cols)]
}

/** UInt64 values above 2^53 (sequence_number is ~7.6e18) cannot survive JSON numbers, so they travel as strings. */
const sel = (name: string) => (name === 'sequence_number' ? 'toString(`sequence_number`) AS `sequence_number`' : `\`${name}\``)

function orderBy(sort: any, cols: string[]): string {
  const f = sort?.field
  const dir = sort?.dir === 'asc' ? 'ASC' : 'DESC'
  if (f && COLUMN_MAP[f] && cols.includes(f)) return `ORDER BY \`${f}\` ${dir}, event_time DESC`
  return 'ORDER BY event_time DESC'
}

/** Keyset cursor for the default order (event_time DESC): "<epoch>:<rows already shown at that second>". Digits only, so it is safe to inline. */
export function parseCursor(raw: unknown): { t: number; skip: number } | null {
  const m = typeof raw === 'string' ? /^(\d{1,10}):(\d{1,6})$/.exec(raw) : null
  return m ? { t: Number(m[1]), skip: Number(m[2]) } : null
}

const isDefaultOrder = (sort: any, cols: string[]) => orderBy(sort, cols) === 'ORDER BY event_time DESC'
const TIE = ', sequence_number DESC, session_id DESC'

function buildList(b: Body, cols: string[]) {
  const extra = b.sessionsOnly ? [`log_subtype != 'start'`] : []
  const limit = clampInt(b.limit, 1, 1000, 100)
  const dflt = isDefaultOrder(b.sort, cols)
  const cursor = dflt ? parseCursor(b.cursor) : null
  if (dflt && b.cursor != null && !cursor) throw new ApiError('bad_request', 'Invalid cursor', 400)
  if (cursor) extra.push(`event_time <= fromUnixTimestamp(${cursor.t})`)
  const c = compileScope(scopeOf(b), extra)
  const offset = cursor ? cursor.skip : clampInt(b.offset, 0, 100_000, 0)
  const order = dflt ? `ORDER BY event_time DESC${TIE}` : orderBy(b.sort, cols)
  const sql = `SELECT ${cols.map(sel).join(', ')}
     FROM ${T}
     ${c.where}
     ${order}
     LIMIT ${limit + 1} OFFSET ${offset}`
  return { c, sql, limit, offset, cursor }
}

/** Cursor for the page after `rows` (null when the order is not the default one or the last row has no usable time). */
export function nextCursor(rows: any[], cursor: { t: number; skip: number } | null, dflt: boolean): string | null {
  if (!dflt || !rows.length) return null
  const raw = rows[rows.length - 1].event_time
  const str = String(raw)
  const t = typeof raw === 'number' ? raw : Math.floor(Date.parse(str.replace(' ', 'T') + (/[zZ]|[+-]\d\d:?\d\d$/.test(str) ? '' : 'Z')) / 1000)
  if (!Number.isFinite(t) || t <= 0) return null
  const same = rows.filter((r) => r.event_time === raw).length
  const skip = cursor && cursor.t === t && same === rows.length ? cursor.skip + same : same
  return `${t}:${skip}`
}

const events: Handler = async (b) => {
  const cols = await listColumns(b.columns)
  const { c, sql, limit, cursor } = buildList(b, cols)
  const r = await query(sql, c.params)
  const hasMore = r.rows.length > limit
  const page = r.rows.slice(0, limit)
  return ok(r, { rows: page, hasMore, columns: cols, nextCursor: hasMore ? nextCursor(page, cursor, isDefaultOrder(b.sort, cols)) : null })
}

/** Capped count, so a broad filter on a huge table cannot turn a pager into a full scan. */
const count: Handler = async (b) => {
  const cap = clampInt(b.cap, 1000, 5_000_000, 1_000_000)
  const c = compileScope(scopeOf(b), b.sessionsOnly ? [`log_subtype != 'start'`] : [])
  const r = await query<{ n: number }>(`SELECT count() AS n FROM (SELECT 1 FROM ${T} ${c.where} LIMIT ${cap + 1})`, c.params)
  const n = r.rows[0].n
  return ok(r, { count: Math.min(n, cap), capped: n > cap })
}

const event: Handler = async (b) => {
  const live = await liveColumns()
  const cols = COLUMNS.filter((c) => live.includes(c.name)).map((c) => sel(c.name))
  const p = new Params()
  const t = clampInt(b.event_time, 0, 4_102_444_800, 0)
  if (!t) throw new ApiError('bad_request', 'event_time (epoch seconds) is required', 400)
  const conds = [`event_time = fromUnixTimestamp(${p.add('UInt32', t)})`]
  if (b.session_id !== undefined) conds.push(`session_id = ${p.add('UInt64', clampInt(b.session_id, 0, Number.MAX_SAFE_INTEGER, 0))}`)
  if (b.sequence_number !== undefined) {
    const sn = String(b.sequence_number)
    if (!/^\d{1,20}$/.test(sn)) throw new ApiError('bad_request', 'sequence_number must be an unsigned integer', 400)
    conds.push(`sequence_number = ${p.add('UInt64', sn)}`)
  }
  for (const k of ['serial_number', 'src_ip', 'dst_ip', 'log_subtype'] as const) if (b[k]) conds.push(`${k} = ${p.str(String(b[k]))}`)
  const r = await query(`SELECT ${cols.join(', ')} FROM ${T} WHERE ${conds.join(' AND ')} LIMIT 1`, p.vals)
  if (!r.rows[0]) throw new ApiError('bad_request', 'Event not found (it may have aged out)', 404)
  return ok(r, r.rows[0])
}

/** All log lines of one session: start / end / deny etc., used for the session timeline. */
const session: Handler = async (b) => {
  const live = await liveColumns()
  const cols = COLUMNS.filter((c) => live.includes(c.name) && c.name !== 'raw_message').map((c) => sel(c.name))
  const p = new Params()
  const id = clampInt(b.session_id, 0, Number.MAX_SAFE_INTEGER, -1)
  if (id < 0) throw new ApiError('bad_request', 'session_id required', 400)
  const around = clampInt(b.around, 0, 4_102_444_800, 0)
  const from = around ? around - 7 * 86400 : clampInt(scopeOf(b)?.from, 0, 4_102_444_800, 0)
  const to = around ? around + 7 * 86400 : clampInt(scopeOf(b)?.to, 0, 4_102_444_800, 0)
  if (!from || !to) throw new ApiError('bad_request', 'around or scope required', 400)
  const conds = [
    `event_time >= fromUnixTimestamp(${p.add('UInt32', from)})`,
    `event_time < fromUnixTimestamp(${p.add('UInt32', to)})`,
    `session_id = ${p.add('UInt64', id)}`,
  ]
  if (b.serial_number) conds.push(`serial_number = ${p.str(String(b.serial_number))}`)
  if (b.start_time) conds.push(`start_time = fromUnixTimestamp(${p.add('UInt32', clampInt(b.start_time, 0, 4_102_444_800, 0))})`)
  const r = await query(`SELECT ${cols.join(', ')} FROM ${T} WHERE ${conds.join(' AND ')} ORDER BY event_time, sequence_number LIMIT 50`, p.vals)
  return ok(r)
}

// ---------- export ----------
async function exportCsv(b: Body): Promise<Response> {
  const cols = await listColumns(b.columns)
  const bb = { ...b, limit: 1000, offset: 0 }
  const { c } = buildList(bb, cols)
  const max = clampInt(b.max, 1, 100_000, 10_000)
  const sql = `SELECT ${cols.map(sel).join(', ')} FROM ${T} ${c.where} ${orderBy(b.sort, cols)} LIMIT ${max}`
  return queryCsv(sql, c.params)
}

// ---------- graph ----------
const graph: Handler = async (b) => {
  const metric = METRIC_SQL[b.metric ?? 'bytes'] ?? 'sum(bytes)'
  const limit = clampInt(b.limit, 10, 1500, 300)
  const c = compileScope(scopeOf(b), [`src_ip != ''`, `dst_ip != ''`])
  const r = await query(
    `SELECT src_zone, src_user, src_ip, firewall_host, dst_ip, application, dst_zone,
       count() AS events, ${SESS} AS sessions, sum(bytes) AS bytes, sum(packets) AS packets,
       countIf(${DENIED}) AS denied, max(app_risk) AS max_risk, countIf(${TUNNELED}) AS tunneled,
       max(toUInt8(${EXTERNAL_DST})) AS external
     FROM ${T}
     ${c.where}
     GROUP BY src_zone, src_user, src_ip, firewall_host, dst_ip, application, dst_zone
     ORDER BY ${metric} DESC LIMIT ${limit}`,
    c.params,
  )
  return ok(r)
}

// ---------- entity tables ----------
const RISK_COLS = `
  max(app_risk) AS max_risk, countIf(${HIGH_RISK}) AS high_risk_events, countIf(${DENIED}) AS denied,
  countIf(${UNSANCT_SAAS}) AS unsanct_saas_events, countIf(${TUNNELED}) AS tunneled_events,
  sumIf(bytes_sent, ${EXTERNAL_DST}) AS ext_out_bytes, max(elapsed_sec) AS max_elapsed, countIf(${UNKNOWN_APP}) AS unknown_events`

function withRisk(rows: any[]) {
  return rows.map((r) => {
    const f: RiskFeatures = {
      events: r.events, sessions: r.sessions, max_risk: r.max_risk, high_risk_events: r.high_risk_events, denied: r.denied,
      unsanct_saas_events: r.unsanct_saas_events, tunneled_events: r.tunneled_events, ext_out_bytes: r.ext_out_bytes,
      max_elapsed: r.max_elapsed, unknown_events: r.unknown_events,
    }
    return { ...r, risk: scoreEntity(f) }
  })
}

const SORT_EXPR: Record<string, string> = { bytes: 'sum(bytes)', packets: 'sum(packets)' }
const SORTABLE = new Set(['allowed', 'rules', 'events', 'sessions', 'bytes', 'packets', 'denied', 'last_seen', 'first_seen', 'hosts', 'users', 'apps', 'dsts', 'max_risk', 'hits', 'high_risk_events', 'key'])
function tableTail(b: Body, def = 'bytes') {
  const f = SORTABLE.has(b.sort?.field) ? b.sort.field : def
  const dir = b.sort?.dir === 'asc' ? 'ASC' : 'DESC'
  return `ORDER BY ${SORT_EXPR[f] ?? f} ${dir} LIMIT ${clampInt(b.limit, 1, 500, 100)} OFFSET ${clampInt(b.offset, 0, 50_000, 0)}`
}
const search = (b: Body, p: Params, exprs: string[]) => {
  const q = String(b.q ?? '').trim().slice(0, 100)
  if (!q) return ''
  const ph = p.str(q)
  return `HAVING ${exprs.map((e) => `positionCaseInsensitive(toString(${e}), ${ph}) > 0`).join(' OR ')}`
}

const apps: Handler = async (b) => {
  const c = compileScope(scopeOf(b), [`application != ''`])
  const r = await query(
    `SELECT application AS key, any(app_category) AS category, any(app_subcategory) AS subcategory, any(app_technology) AS technology,
       any(app_container) AS container, groupUniqArrayArray(12)(app_characteristics) AS characteristics, any(tunneled_app) AS tunneled_app,
       max(app_is_saas) AS saas, max(app_sanctioned) AS sanctioned,
       uniqCombinedIf(src_user, src_user != '') AS users, uniqCombined(src_ip) AS hosts, uniqCombined(dst_ip) AS dsts,
       count() AS events, ${SESS} AS sessions, sum(bytes) AS bytes, sum(packets) AS packets,
       toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen,
       ${RISK_COLS}
     FROM ${T}
     ${c.where}
     GROUP BY key ${search(b, c.p, ['key', 'any(app_category)', 'any(app_technology)'])}
     ${tableTail(b)}`,
    c.params,
  )
  return ok(r, withRisk(r.rows))
}

const users: Handler = async (b) => {
  const c = compileScope(scopeOf(b), [`src_user != ''`])
  const r = await query(
    `SELECT src_user AS key, uniqCombined(src_ip) AS hosts, uniqCombined(application) AS apps, uniqCombined(dst_ip) AS dsts,
       count() AS events, ${SESS} AS sessions, sum(bytes) AS bytes, sum(packets) AS packets,
       toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen,
       ${RISK_COLS}
     FROM ${T}
     ${c.where}
     GROUP BY key ${search(b, c.p, ['key'])}
     ${tableTail(b)}`,
    c.params,
  )
  return ok(r, withRisk(r.rows))
}

const assets: Handler = async (b) => {
  const side = b.side === 'dst' ? 'dst' : 'src'
  const c = compileScope(scopeOf(b), [`${side}_ip != ''`])
  const r = await query(
    `SELECT ${side}_ip AS key, uniqCombinedIf(src_user, src_user != '') AS users, uniqCombined(application) AS apps, uniqCombined(${side === 'src' ? 'dst_ip' : 'src_ip'}) AS dsts,
       any(${side}_zone) AS zone, any(${side}_location) AS location,
       count() AS events, ${SESS} AS sessions, sum(bytes) AS bytes, sum(packets) AS packets,
       toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen,
       ${RISK_COLS}
     FROM ${T}
     ${c.where}
     GROUP BY key ${search(b, c.p, ['key'])}
     ${tableTail(b)}`,
    c.params,
  )
  return ok(r, withRisk(r.rows))
}

const firewalls: Handler = async (b) => {
  const c = compileScope(scopeOf(b))
  const r = await query(
    `SELECT firewall_host, serial_number, device_name, vsys,
       count() AS events, ${SESS} AS sessions, sum(bytes) AS bytes, sum(packets) AS packets,
       countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied,
       topK(3)(application) AS top_apps, topKIf(3)(src_user, src_user != '') AS top_users,
       uniqCombined(rule_name) AS rules, toUnixTimestamp(max(event_time)) AS last_seen
     FROM ${T}
     ${c.where}
     GROUP BY firewall_host, serial_number, device_name, vsys
     ${tableTail(b, 'events')}`,
    c.params,
  )
  return ok(r)
}

const rules: Handler = async (b) => {
  const c = compileScope(scopeOf(b))
  const r = await query(
    `SELECT rule_name, toString(rule_uuid) AS rule_uuid, count() AS hits, ${SESS} AS sessions, sum(bytes) AS bytes, sum(packets) AS packets,
       countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied,
       topK(1)(src_ip)[1] AS top_src, topK(1)(dst_ip)[1] AS top_dst, topK(1)(application)[1] AS top_app, topKIf(1)(src_user, src_user != '')[1] AS top_user,
       toUnixTimestamp(max(event_time)) AS last_seen
     FROM ${T}
     ${c.where}
     GROUP BY rule_name, rule_uuid
     ${tableTail(b, 'hits')}`,
    c.params,
  )
  return ok(r)
}

// ---------- hunting (same row shape as events) ----------
const hunt = events

// ---------- global search ----------
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/
const search_: Handler = async (b) => {
  const q = String(b.q ?? '').trim().slice(0, 100)
  if (q.length < 2) return { data: {}, meta: [] }
  const s = scopeOf(b)
  const base = { from: s.from, to: s.to }
  const isNum = /^\d+$/.test(q)
  const isIp = IPV4.test(q) || (q.includes(':') && /^[0-9a-fA-F:]+$/.test(q))
  const group = async (name: string, sql: (p: Params) => string) => {
    const p = new Params('x')
    const c = compileScope(base)
    Object.assign(p.vals, c.params)
    const text = sql(p).replace(/%WHERE%/g, c.where)
    try {
      const r = await query(text, { ...c.params, ...p.vals })
      return [name, { rows: r.rows, meta: r.meta }] as const
    } catch (e) {
      return [name, { rows: [], error: (e as Error).message }] as const
    }
  }
  const tasks = [
    group('applications', (p) => `SELECT application AS key, sum(bytes) AS bytes, max(app_risk) AS risk FROM ${T} %WHERE% AND application != '' AND positionCaseInsensitive(application, ${p.str(q)}) > 0 GROUP BY key ORDER BY sum(bytes) DESC LIMIT 6`),
    group('users', (p) => `SELECT src_user AS key, count() AS events FROM ${T} %WHERE% AND src_user != '' AND positionCaseInsensitive(src_user, ${p.str(q)}) > 0 GROUP BY key ORDER BY events DESC LIMIT 6`),
    group('rules', (p) => `SELECT rule_name AS key, count() AS events FROM ${T} %WHERE% AND rule_name != '' AND positionCaseInsensitive(rule_name, ${p.str(q)}) > 0 GROUP BY key ORDER BY events DESC LIMIT 5`),
    group('firewalls', (p) => `SELECT firewall_host, serial_number, device_name, vsys, count() AS events FROM ${T} %WHERE% AND (positionCaseInsensitive(firewall_host, ${p.str(q)}) > 0 OR positionCaseInsensitive(serial_number, ${p.str(q)}) > 0 OR positionCaseInsensitive(device_name, ${p.str(q)}) > 0 OR positionCaseInsensitive(vsys, ${p.str(q)}) > 0) GROUP BY firewall_host, serial_number, device_name, vsys ORDER BY events DESC LIMIT 5`),
  ]
  if (isIp || q.includes('.')) {
    tasks.push(group('assets', (p) => `SELECT ip AS key, count() AS events FROM (SELECT src_ip AS ip FROM ${T} %WHERE% AND startsWith(src_ip, ${p.str(q)}) UNION ALL SELECT dst_ip FROM ${T} %WHERE% AND startsWith(dst_ip, ${p.str(q)})) GROUP BY key ORDER BY events DESC LIMIT 8`))
  }
  if (isNum) {
    const n = Number(q)
    tasks.push(group('sessions', (p) => `SELECT session_id AS key, any(src_ip) AS src_ip, any(dst_ip) AS dst_ip, any(application) AS application, toUnixTimestamp(max(event_time)) AS last_seen, serial_number, toUnixTimestamp(start_time) AS start_time FROM ${T} %WHERE% AND session_id = ${p.add('UInt64', n)} GROUP BY session_id, serial_number, start_time LIMIT 5`))
    if (n <= 65535) tasks.push(group('ports', (p) => `SELECT dst_port AS key, count() AS events, topK(2)(application) AS apps FROM ${T} %WHERE% AND dst_port = ${p.add('UInt32', n)} GROUP BY key`))
  }
  const results = Object.fromEntries(await Promise.all(tasks))
  return { data: { q, ...results }, meta: [] }
}

// ---------- derived detections ----------
const threats: Handler = async (b) => {
  const out = await runDetections(scopeOf(b), b.only as string[] | undefined)
  return { data: out, meta: out.map((d) => d.meta).filter(Boolean) }
}
const detectionCatalog: Handler = async () => ({ data: DETECTIONS.map(({ run: _r, ...d }) => d), meta: [] })

export const routes: Record<string, Handler> = {
  'GET /api/health': health,
  'GET /api/schema': schema,
  'GET /api/freshness': freshness,
  'GET /api/detections/catalog': detectionCatalog,
  'POST /api/kpis': cached('kpis', kpis),
  'POST /api/timeseries': cached('timeseries', timeseries),
  'POST /api/top': cached('top', top),
  'POST /api/events': events,
  'POST /api/count': cached('count', count),
  'POST /api/event': event,
  'POST /api/session': session,
  'POST /api/graph': cached('graph', graph),
  'POST /api/apps': cached('apps', apps),
  'POST /api/user-activity': cached('users', users),
  'POST /api/assets': cached('assets', assets),
  'POST /api/firewalls': cached('firewalls', firewalls),
  'POST /api/rules': cached('rules', rules),
  'POST /api/hunt': hunt,
  'POST /api/search': search_,
  'POST /api/threats': cached('threats', threats),
  'GET /api/ndr/health': ndrHealth,
  'GET /api/ndr/data-sources': dataSources,
  'POST /api/ndr/threat-events': threatEvents,
  'POST /api/alerts/list': alertsList,
  'POST /api/alerts/get': alertsGet,
  'POST /api/alerts/act': alertsAct,
  'POST /api/incidents/list': incidentsList,
  'POST /api/incidents/get': incidentsGet,
  'POST /api/incidents/create': incidentsCreate,
  'POST /api/incidents/update': incidentsUpdate,
  'POST /api/workflow/list': docList,
  'POST /api/workflow/put': docPut,
  'POST /api/workflow/delete': docDelete,
  ...v4Routes,
}
export { exportCsv }
