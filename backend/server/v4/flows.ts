// Source -> Destination IPs: which destination IPs each source IP talked to in the selected scope.
// Everything is aggregated in ClickHouse (GROUP BY src_ip, dst_ip, then per source); the browser only ever receives one page of sources.
import { ApiError, query, queryRaw } from '../ch.ts'
import { audit } from '../auth/audit.ts'
import { hit } from '../auth/rateLimit.ts'
import { Params } from '../sql.ts'
import { Trace, num, record } from './common.ts'
import type { H } from './explore.ts'
import { FlowPdf, type PdfGroup } from './pdf.ts'
import { analyze, reportDestinations, type Pair } from './flowReport.ts'
import { renderReport } from './flowReportPdf.ts'
import { enrich } from './flowDns.ts'
import { loadIndex } from '../inventory/store.ts'
import { inventoryOf } from './flowInventory.ts'
import { openAlerts } from './flowAlerts.ts'
import { TABLE, clamp, compile, condSql, type Scope } from './model.ts'

type Body = Record<string, any>
/** Destinations returned inline per source on a page. The rest load on demand (srcDstDetail). */
export const TOP_DSTS = 50
const EXPORT_MAX_ROWS = Number(process.env.NDR_FLOW_EXPORT_MAX_ROWS ?? 5_000_000)
const PDF_MAX_ROWS = Number(process.env.NDR_FLOW_PDF_MAX_ROWS ?? 2_000_000)
// The analysis report holds every pair in memory while it aggregates, so its limit is much lower and only one is built at a time.
const REPORT_MAX_ROWS = Number(process.env.NDR_FLOW_REPORT_MAX_ROWS ?? 500_000)
let reportRunning = false
const EXPORT_TIMEOUT_SEC = String(Number(process.env.NDR_EXPORT_TIMEOUT_SEC ?? 300))
const SRC_SORT: Record<string, string> = {
  events: 'events', destinations: 'destinations', first_seen: 'first_seen', last_seen: 'last_seen',
  src_ip: 'IPv4StringToNumOrDefault(src_ip), src_ip',
}
const bad = (m: string) => new ApiError('invalid_filter', m, 400)

export const scopeOf = (b: Body): Scope => {
  if (!b?.scope) throw new ApiError('bad_request', 'scope is required', 400)
  return b.scope as Scope
}

/** The panel's own source-IP search: partial IP ("10.40.20"), exact IP, CIDR ("10.40.0.0/16") or prefix ("10.10.*"). Parameterised like every other filter. */
export function searchCond(raw: unknown, p: Params): string[] {
  const s = String(raw ?? '').trim().slice(0, 64)
  if (!s) return []
  if (s.includes('/') || s.endsWith('*')) return [condSql('traffic', 'src_ip', '=', s, p)]
  if (!/^[0-9a-fA-F:.]+$/.test(s)) throw bad('Search by source IP: enter an IP address, part of one, a CIDR range (10.1.0.0/16) or a prefix (10.1.*)')
  return [condSql('traffic', 'src_ip', 'contains', s, p)]
}

export interface Built { where: string; params: Record<string, string | number>; impossible: boolean }
export function build(b: Body, extra: (p: Params) => string[] = () => []): Built {
  const sp = new Params('s')
  const ex = ["src_ip != ''", "dst_ip != ''", ...searchCond(b.search, sp), ...extra(sp)]
  const c = compile('traffic', scopeOf(b), ex)
  return { where: c.where, params: { ...c.params, ...sp.vals }, impossible: c.impossible }
}

const PAIRS = (where: string) => `SELECT src_ip, dst_ip, count() AS n, min(event_time) AS fs, max(event_time) AS ls FROM ${TABLE.traffic} ${where} GROUP BY src_ip, dst_ip`

async function totals(tr: Trace | null, x: Built) {
  const sql = `SELECT uniqExact(src_ip) AS sources, uniqCombined64(src_ip, dst_ip) AS pairs, count() AS events FROM ${TABLE.traffic} ${x.where}`
  const r = tr ? await tr.q('source/destination totals', sql, x.params) : await query(sql, x.params, { heavy: true })
  const t = r.rows[0] ?? {}
  return { sources: num(t.sources), pairs: num(t.pairs), events: num(t.events) }
}

// ---------------------------------------------------------------- one page of sources
export const srcDst: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const x = build(b)
  const pageSize = clamp(b.pageSize, 5, 200, 25)
  const page = clamp(b.page, 0, 1_000_000, 0)
  const sf = SRC_SORT[String(b.sort?.field)] ?? SRC_SORT.events
  const dir = b.sort?.dir === 'asc' ? 'ASC' : 'DESC'
  if (x.impossible) return tr.reply({ rows: [], hasMore: false, applicable: false, totals: { sources: 0, pairs: 0, events: 0 }, page, pageSize, top_limit: TOP_DSTS })
  const order = sf.includes(',') ? sf.split(',').map((e) => `${e.trim()} ${dir}`).join(', ') : `${sf} ${dir}, src_ip`
  const [rows, t] = await Promise.all([
    tr.q('sources page', `
      SELECT src_ip, count() AS destinations, sum(n) AS events, toUnixTimestamp(min(fs)) AS first_seen, toUnixTimestamp(max(ls)) AS last_seen,
        arraySlice(arrayReverseSort(x -> (x.2, x.1), groupArray((dst_ip, n))), 1, ${TOP_DSTS}) AS top
      FROM (${PAIRS(x.where)})
      GROUP BY src_ip ORDER BY ${order} LIMIT ${pageSize + 1} OFFSET ${page * pageSize}`, x.params, { heavy: true }),
    totals(tr, x),
  ])
  const out = rows.rows.slice(0, pageSize).map((r: any) => ({
    src_ip: r.src_ip, destinations: num(r.destinations), events: num(r.events), first_seen: num(r.first_seen), last_seen: num(r.last_seen),
    top: (r.top as any[]).map((d) => (Array.isArray(d) ? { dst_ip: d[0], events: num(d[1]) } : { dst_ip: d.dst_ip ?? d['1'], events: num(d.events ?? d['2']) })),
  }))
  return tr.reply({ rows: out, hasMore: rows.rows.length > pageSize, applicable: true, totals: t, page, pageSize, top_limit: TOP_DSTS })
}

// ---------------------------------------------------------------- all destinations of one source (the "show all" for a row)
export const srcDstDetail: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const ip = String(b.src_ip ?? '').trim()
  if (!ip) throw new ApiError('bad_request', 'src_ip is required', 400)
  const x = build({ ...b, search: '' }, (p) => [condSql('traffic', 'src_ip', '=', ip, p)])
  const pageSize = clamp(b.pageSize, 10, 500, 200)
  const page = clamp(b.page, 0, 100_000, 0)
  if (x.impossible) return tr.reply({ rows: [], hasMore: false, page, pageSize })
  const r = await tr.q('destinations of one source', `
    SELECT dst_ip, count() AS events, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
    FROM ${TABLE.traffic} ${x.where} GROUP BY dst_ip ORDER BY events DESC, dst_ip LIMIT ${pageSize + 1} OFFSET ${page * pageSize}`, x.params, { heavy: true })
  return tr.reply({ rows: r.rows.slice(0, pageSize).map((d: any) => ({ dst_ip: d.dst_ip, events: num(d.events), first_seen: num(d.first_seen), last_seen: num(d.last_seen) })), hasMore: r.rows.length > pageSize, page, pageSize })
}

// ---------------------------------------------------------------- export (full result set, not the visible page)
const ISO = (c: string) => `formatDateTime(${c}, '%Y-%m-%dT%H:%i:%SZ', 'UTC')`
const EXPORT_ORDER = 'ORDER BY IPv4StringToNumOrDefault(src_ip), src_ip, n DESC, dst_ip'

export interface Download { type: string; filename: string; body?: ReadableStream<Uint8Array> | null; buffer?: Buffer }

/** One line of the report query. Anything else (for example a ClickHouse error appended to a half-sent result) fails the report. */
export function parsePairLine(line: string): Pair {
  const f = line.split('\t')
  const events = Number(f[2]), first = Number(f[3]), last = Number(f[4])
  if (f.length !== 5 || !f[0] || !f[1] || ![events, first, last].every((n) => Number.isInteger(n) && n > 0)) {
    throw new ApiError('query_error', 'The report data was incomplete or malformed, so no report was produced. Try again or narrow the time range.', 502)
  }
  return { src: f[0], dst: f[1], events, first, last }
}

const tooLarge = (pairs: number) => new ApiError('bad_request', `This selection has about ${pairs.toLocaleString('en-US')} source-destination pairs, more than an analysis report allows (${REPORT_MAX_ROWS.toLocaleString('en-US')}). Narrow the time range or filters, or use the CSV export.`, 413)

/** The analysis report is aggregated here from the full grouped result, then enriched with DNS and laid out as one PDF. */
async function buildReport(s: Scope, search: unknown, x: Built, settings: Record<string, string>, canInventory = false): Promise<Buffer> {
  if (reportRunning) throw new ApiError('rate_limited', 'Another analysis report is being prepared. Try again in a minute.', 429)
  reportRunning = true
  try {
    const res = await queryRaw(`
      SELECT src_ip, dst_ip, n, toUnixTimestamp(fs), toUnixTimestamp(ls)
      FROM (${PAIRS(x.where)})`, x.params, 'TabSeparated', settings)
    const pairs: Pair[] = []
    // Keep one flat copy of each address: a substring would keep the whole network chunk it was cut from alive.
    const ips = new Map<string, string>()
    const intern = (ip: string) => { let v = ips.get(ip); if (v === undefined) { v = Buffer.from(ip, 'latin1').toString('latin1'); ips.set(v, v) } return v }
    for await (const line of lines_(res.body)) {
      if (!line) continue
      const r = parsePairLine(line)
      pairs.push({ src: intern(r.src), dst: intern(r.dst), events: r.events, first: r.first, last: r.last })
      if (pairs.length > REPORT_MAX_ROWS) throw tooLarge(pairs.length)
    }
    ips.clear()
    if (!pairs.length) throw new ApiError('bad_request', 'There is no traffic in this selection, so there is nothing to report.', 400)
    const analysis = analyze(pairs)
    const dns = await enrich(reportDestinations(analysis))
    const alerts = canInventory ? await openAlerts() : undefined
    const ix = canInventory ? await loadIndex() : null // inventory names need assets.view, the same permission as the Assets page
    const lines = describeScope(s, search)
    const filtered = lines.slice(2).join('') !== 'Filters: none'
    return renderReport(analysis, dns, { scopeLines: lines.slice(2), from: s.from, to: s.to, generated: Math.floor(Date.now() / 1000), table: TABLE.traffic.replace(/`/g, ''), filtered }, ix ? (ip) => inventoryOf(ix, ip) : undefined, alerts)
  } finally {
    reportRunning = false
  }
}

/** CSV and PDF both stream: CSV straight from ClickHouse, PDF page by page as rows arrive. Past NDR_FLOW_EXPORT_MAX_ROWS / NDR_FLOW_PDF_MAX_ROWS pairs the export is refused up front, never truncated. */
export async function flowExport(b: Body, user: string, canInventory = false): Promise<Download> {
  const format = b.format === 'pdf' ? 'pdf' : b.format === 'csv' ? 'csv' : b.format === 'report' ? 'report' : null
  if (!format) throw new ApiError('bad_request', 'format must be "csv", "pdf" or "report"', 400)
  const g = hit(`v4xf:${user}`, 10, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many exports. Try again in ${g.retryAfter} s.`, 429)
  const t0 = Date.now()
  const route = `POST /api/v4/flows/export (${format})`
  try {
    const s = scopeOf(b)
    const x = build(b)
    if (x.impossible) throw new ApiError('bad_request', 'These filters cannot match any traffic rows.', 400)
    const t = await totals(null, x)
    const limit = format === 'pdf' ? PDF_MAX_ROWS : EXPORT_MAX_ROWS
    if (format === 'report') {
      if (t.pairs > REPORT_MAX_ROWS * 1.02) throw tooLarge(t.pairs)
    } else if (t.pairs > limit * 1.02) {
      throw new ApiError('bad_request', `This selection has about ${t.pairs.toLocaleString('en-US')} source-destination pairs, more than a ${format.toUpperCase()} export allows (${limit.toLocaleString('en-US')}).${format === 'pdf' ? ' Use the CSV export, or' : ' Please'} narrow the time range or filters.`, 413)
    }
    audit({ type: 'DATA_EXPORTED', loginId: user, meta: { kind: `src_dst_flows_${format}`, from: s.from, to: s.to, search: String(b.search ?? '') || null, pairs: t.pairs } }).catch((e) => console.warn('audit failed:', (e as Error).message))
    const stamp = new Date(s.from * 1000).toISOString().slice(0, 10) + '_' + new Date(s.to * 1000).toISOString().slice(0, 10)
    const settings = { max_result_rows: '0', max_execution_time: EXPORT_TIMEOUT_SEC, result_overflow_mode: 'throw' }
    if (format === 'report') {
      const buffer = await buildReport(s, b.search, x, settings, canInventory)
      record(route, Date.now() - t0, undefined, user)
      return { type: 'application/pdf', filename: `source-destination-analysis_${stamp}.pdf`, buffer }
    }
    if (format === 'csv') {
      const res = await queryRaw(`
        SELECT src_ip AS \`Source IP\`, dst_ip AS \`Destination IP\`, n AS \`Event Count\`, ${ISO('fs')} AS \`First Seen (UTC)\`, ${ISO('ls')} AS \`Last Seen (UTC)\`
        FROM (${PAIRS(x.where)}) ${EXPORT_ORDER}`, x.params, 'CSVWithNames', settings)
      record(route, Date.now() - t0, undefined, user)
      return { type: 'text/csv; charset=utf-8', filename: `source-destination-ips_${stamp}.csv`, body: res.body }
    }
    const res = await queryRaw(`
      SELECT src_ip, dst_ip, n, ${ISO('fs')}, ${ISO('ls')}
      FROM (${PAIRS(x.where)}) ${EXPORT_ORDER}`, x.params, 'TabSeparated', settings)
    const lines = describeScope(s, b.search)
    const pdf = new FlowPdf({ title: 'Source to Destination IPs', lines, sources: t.sources, pairs: t.pairs, events: t.events })
    const body = (ReadableStream as any).from((async function* () {
      let group: PdfGroup | null = null, rows = 0
      try {
        for await (const line of lines_(res.body)) {
          const f = line.split('\t')
          if (f.length < 5) continue
          if (++rows > PDF_MAX_ROWS * 1.02 + 100) throw new ApiError('bad_request', 'The PDF grew past its size limit while streaming. Use the CSV export, or narrow the time range or filters.', 413)
          if (!group || group.src !== f[0]) { if (group) { pdf.addGroup(group); yield* pdf.drain() } group = { src: f[0], pairs: [] } }
          group.pairs.push({ dst: f[1], events: Number(f[2]), first: f[3], last: f[4] })
        }
        if (group) pdf.addGroup(group)
        yield* pdf.drain()
        yield* pdf.finish()
        record(route, Date.now() - t0, undefined, user)
      } catch (e) {
        record(route, Date.now() - t0, { kind: 'stream', message: (e as Error).message }, user)
        throw e // aborts the download so a half-written PDF is never mistaken for a complete one
      }
    })()) as ReadableStream<Uint8Array>
    return { type: 'application/pdf', filename: `source-destination-ips_${stamp}.pdf`, body }
  } catch (e) {
    const err = e instanceof ApiError ? e : new ApiError('internal', (e as Error).message, 500)
    record(route, Date.now() - t0, { kind: err.kind, message: err.message }, user)
    throw e
  }
}

export async function* lines_(body: ReadableStream<Uint8Array> | null): AsyncGenerator<string> {
  if (!body) return
  const dec = new TextDecoder()
  let buf = ''
  for await (const chunk of body as any as AsyncIterable<Uint8Array>) {
    buf += dec.decode(chunk, { stream: true })
    let i: number
    while ((i = buf.indexOf('\n')) >= 0) { yield buf.slice(0, i); buf = buf.slice(i + 1) }
  }
  buf += dec.decode()
  if (buf) yield buf
}

const utc = (sec: number) => new Date(sec * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
/** Human-readable statement of what the export covers: time range, filters, search. Wrapped for the PDF header. */
export function describeScope(s: Scope, search: unknown): string[] {
  const out = [`Time range: ${utc(s.from)}  to  ${utc(s.to)}`, `Generated: ${utc(Math.floor(Date.now() / 1000))}`]
  const { not, ...eq } = (s.filters ?? {}) as Record<string, any>
  const val = (v: unknown) => (Array.isArray(v) ? v.join('|') : typeof v === 'object' ? JSON.stringify(v) : String(v))
  const f = Object.entries(eq).filter(([, v]) => v != null && v !== '' && !(Array.isArray(v) && !v.length)).map(([k, v]) => `${k} = ${val(v)}`)
  for (const [k, v] of Object.entries((not ?? {}) as Record<string, unknown>)) if (v != null && v !== '' && !(Array.isArray(v) && !v.length)) f.push(`${k} != ${val(v)}`)
  if (s.tree) f.push('(advanced query)')
  const flt = f.length ? `Filters (all must match): ${f.join('; ')}` : 'Filters: none'
  const srch = String(search ?? '').trim()
  const full = srch ? `${flt}   |   Source IP search: ${srch}` : flt
  for (let i = 0; i < full.length; i += 170) out.push(full.slice(i, i + 170))
  return out
}
