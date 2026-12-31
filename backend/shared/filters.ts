// Filter / scope contract shared by the UI and the API.

export type Op =
  | '=' | '!=' | '>' | '<' | '>=' | '<='
  | 'in' | 'not_in' | 'like' | 'not_like' | 'regex'
  | 'exists' | 'not_exists' | 'between'

export const OPS: { op: Op; label: string; arity: 0 | 1 | 2 | 'list' }[] = [
  { op: '=', label: '=', arity: 1 },
  { op: '!=', label: '!=', arity: 1 },
  { op: '>', label: '>', arity: 1 },
  { op: '<', label: '<', arity: 1 },
  { op: '>=', label: '>=', arity: 1 },
  { op: '<=', label: '<=', arity: 1 },
  { op: 'in', label: 'IN', arity: 'list' },
  { op: 'not_in', label: 'NOT IN', arity: 'list' },
  { op: 'like', label: 'LIKE', arity: 1 },
  { op: 'not_like', label: 'NOT LIKE', arity: 1 },
  { op: 'regex', label: 'REGEX', arity: 1 },
  { op: 'exists', label: 'EXISTS', arity: 0 },
  { op: 'not_exists', label: 'NOT EXISTS', arity: 0 },
  { op: 'between', label: 'BETWEEN', arity: 2 },
]

export type Scalar = string | number
export type FilterValue = Scalar | Scalar[] | undefined

export interface Filter {
  field: string
  op: Op
  value?: FilterValue
}

export type QueryNode =
  | ({ type: 'cond' } & Filter)
  | { type: 'group'; op: 'AND' | 'OR'; not?: boolean; children: QueryNode[] }

/** Everything the server needs to scope a query. Times are epoch seconds (UTC). */
export interface Scope {
  from: number
  to: number
  filters?: Filter[]
  tree?: QueryNode
  /** Advanced mode: a bare WHERE expression (validated server-side, executed read-only). */
  where?: string
}

export type Metric = 'events' | 'sessions' | 'bytes' | 'packets'

export const RISK_LABELS: Record<number, string> = { 1: 'Very low', 2: 'Low', 3: 'Medium', 4: 'High', 5: 'Critical' }
