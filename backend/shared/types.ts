// API response envelopes.
export interface QueryMeta {
  sql: string
  elapsed_ms: number
  rows_read?: number
  bytes_read?: number
  truncated?: boolean
}

export interface ApiOk<T> {
  data: T
  meta: QueryMeta | QueryMeta[]
}

export type ApiErrorKind =
  | 'clickhouse_unavailable'
  | 'query_timeout'
  | 'invalid_filter'
  | 'bad_request'
  | 'query_error'
  | 'internal'
  | 'unauthorized'
  | 'forbidden'
  | 'rate_limited'
  | 'conflict'
  | 'not_found'

export interface ApiErrorBody {
  error: { kind: ApiErrorKind; message: string }
}
