// Thin read-only ClickHouse HTTP client. Every query is a SELECT/DESCRIBE with bound parameters.
import { config } from './config.ts'
import type { ApiErrorKind, QueryMeta } from '../shared/types.ts'

export class ApiError extends Error {
  kind: ApiErrorKind
  status: number
  constructor(kind: ApiErrorKind, message: string, status = 400) {
    super(message)
    this.kind = kind
    this.status = status
  }
}

export type ParamMap = Record<string, string | number>

/** ClickHouse query-parameter values use escaped-TSV syntax for strings. */
const escParam = (v: string | number) =>
  String(v).replace(/\\/g, '\\\\').replace(/\t/g, '\\t').replace(/\n/g, '\\n').replace(/\r/g, '\\r')

const sqlLiteral = (v: string | number) =>
  typeof v === 'number' ? String(v) : `'${v.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`

/** Human-readable SQL with parameters inlined (display only — never executed). */
export function renderSql(sql: string, params: ParamMap): string {
  return sql.replace(/\{(\w+):[^}]+\}/g, (m, name) => (name in params ? sqlLiteral(params[name]) : m)).replace(/\s+\n/g, '\n').trim()
}

function classify(status: number, body: string): ApiError {
  const code = /Code:\s*(\d+)/.exec(body)?.[1]
  const msg = body.replace(/\s+/g, ' ').slice(0, 400)
  if (code === '159' || code === '160') return new ApiError('query_timeout', 'Query exceeded the time limit. Narrow the time range or add filters.', 504)
  if (code === '62' || code === '47' || code === '46' || code === '43' || code === '53' || code === '36' || code === '27' || code === '117' || code === '70' || code === '38' || code === '131')
    return new ApiError('invalid_filter', msg, 400)
  if (code === '241') return new ApiError('query_error', 'ClickHouse ran out of memory for this query. Narrow the time range or add filters; the server may also be under load from other queries.', 503)
  if (code === '516' || code === '194') return new ApiError('clickhouse_unavailable', 'ClickHouse rejected the credentials.', 502)
  return new ApiError('query_error', msg, status >= 500 ? 502 : 400)
}

/**
 * Counting semaphores. The dashboard fans out many queries at once; ClickHouse should see at most CH_MAX_CONCURRENCY interactive ones from
 * this API. Heavy background aggregations (the detection engine) have their own small pool, so they can never starve the interactive widgets.
 */
class Pool {
  active = 0
  waiting: (() => void)[] = []
  size: () => number
  constructor(size: () => number) { this.size = size }
  async run<T>(fn: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (this.active >= this.size()) await new Promise<void>((r, rej) => { this.waiting.push(r); signal?.addEventListener('abort', () => rej(new ApiError('bad_request', 'Request cancelled', 499)), { once: true }) })
    this.active++
    try { return await fn() } finally { this.active--; this.waiting.shift()?.() }
  }
}
const interactive = new Pool(() => config.maxConcurrency)
const heavy = new Pool(() => config.heavyConcurrency)

async function post(sql: string, params: ParamMap, extra: Record<string, string>, signal?: AbortSignal, isHeavy = false): Promise<Response> {
  const q = new URLSearchParams({
    database: config.database,
    readonly: '2', // read-only, but per-query settings below are still allowed
    max_execution_time: String(config.timeoutSec),
    max_result_rows: String(config.maxResultRows),
    result_overflow_mode: 'break',
    max_memory_usage: String(config.maxMemoryBytes),
    max_bytes_before_external_group_by: String(Math.floor(config.maxMemoryBytes / 2)),
    max_bytes_before_external_sort: String(Math.floor(config.maxMemoryBytes / 2)),
    ...(config.maxThreads ? { max_threads: String(config.maxThreads) } : {}),
    prefer_column_name_to_alias: '1',
    output_format_json_quote_64bit_integers: '0',
    output_format_json_quote_denormals: '1',
    ...extra,
  })
  for (const [k, v] of Object.entries(params)) q.set(`param_${k}`, escParam(v))
  const headers: Record<string, string> = { 'Content-Type': 'text/plain; charset=utf-8' }
  if (config.chUser) headers['X-ClickHouse-User'] = config.chUser
  if (config.chPassword) headers['X-ClickHouse-Key'] = config.chPassword
  try {
    return await (isHeavy ? heavy : interactive).run(() => fetch(`${config.chUrl}/?${q}`, { method: 'POST', body: sql, headers, signal }), signal)
  } catch (e) {
    throw new ApiError('clickhouse_unavailable', `ClickHouse unreachable at ${config.chUrl}: ${(e as Error).message}`, 502)
  }
}

export interface Result<T = Record<string, any>> {
  rows: T[]
  meta: QueryMeta
}

export async function query<T = Record<string, any>>(sql: string, params: ParamMap = {}, opts: { heavy?: boolean } = {}): Promise<Result<T>> {
  const t0 = Date.now()
  const res = await post(sql, params, { default_format: 'JSON' }, undefined, opts.heavy)
  const text = await res.text()
  if (!res.ok) throw classify(res.status, text)
  let j: any
  try {
    j = JSON.parse(text)
  } catch {
    throw new ApiError('internal', 'Unparseable ClickHouse response', 502)
  }
  return {
    rows: j.data as T[],
    meta: {
      sql: renderSql(sql, params),
      elapsed_ms: Date.now() - t0,
      rows_read: j.statistics?.rows_read,
      bytes_read: j.statistics?.bytes_read,
    },
  }
}

/** Streams a CSV export straight through without buffering. */
export async function queryCsv(sql: string, params: ParamMap): Promise<Response> {
  const res = await post(sql, params, { default_format: 'CSVWithNames' })
  if (!res.ok) throw classify(res.status, await res.text())
  return res
}

/** Streams any ClickHouse output format. `settings` override the interactive defaults (row cap, time limit); the query runs in the heavy pool. */
export async function queryRaw(sql: string, params: ParamMap, format: string, settings: Record<string, string> = {}): Promise<Response> {
  const res = await post(sql, params, { default_format: format, ...settings }, undefined, true)
  if (!res.ok) throw classify(res.status, await res.text())
  return res
}
