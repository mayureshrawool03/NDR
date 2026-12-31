import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import { AlertTriangle, ChevronLeft, ChevronRight, Inbox, RefreshCw, X, Code2 } from 'lucide-react'
import type { UseQueryResult } from '@tanstack/react-query'
import type { ApiError, Reply } from '@/lib/api'
import { delta, fmtInt, SEV_COLOR, SEV_ORDER, fmtDur } from '@/lib/format'

// ---------- states ----------
export const Skel = ({ w = '100%', h = 14, style }: { w?: number | string; h?: number; style?: CSSProperties }) => <div className="skel" style={{ width: w, height: h, ...style }} />
export function SkelBlock({ rows = 5, h = 14 }: { rows?: number; h?: number }) {
  return <div style={{ display: 'flex', flexDirection: 'column', gap: 9, padding: '6px 0' }}>{Array.from({ length: rows }, (_, i) => <Skel key={i} w={`${92 - ((i * 13) % 40)}%`} h={h} />)}</div>
}
export const Empty = ({ title = 'No data for this selection', hint, action }: { title?: string; hint?: ReactNode; action?: ReactNode }) => (
  <div className="empty"><Inbox size={22} className="dim" /><b>{title}</b>{hint && <div style={{ maxWidth: '56ch' }}>{hint}</div>}{action}</div>
)
export function ErrorBox({ error, onRetry, what }: { error: unknown; onRetry?: () => void; what?: string }) {
  const e = error as ApiError
  const timeout = e?.kind === 'query_timeout'
  return (
    <div className="errbox" role="alert">
      <AlertTriangle size={22} style={{ color: 'var(--sev-medium)' }} />
      <b>{timeout ? 'The query timed out' : `Could not load ${what ?? 'this data'}`}</b>
      <div className="m">{e?.message ?? 'Unknown error'}</div>
      {timeout && <div className="m">Narrow the time range or add a filter, then retry.</div>}
      {onRetry && <button className="btn sm" onClick={onRetry}><RefreshCw size={13} /> Retry</button>}
    </div>
  )
}

/** Loading → skeleton, failure → error with retry, empty → explanation, else the content. Keeps stale content visible while refetching. */
export function Async<T>({ q, children, empty, isEmpty, rows = 5, what, minH }: { q: UseQueryResult<Reply<T>, ApiError>; children: (d: T, r: Reply<T>) => ReactNode; empty?: ReactNode; isEmpty?: (d: T) => boolean; rows?: number; what?: string; minH?: number }) {
  if (q.isPending) return <div style={{ minHeight: minH }}><SkelBlock rows={rows} /></div>
  if (q.isError && !q.data) return <ErrorBox error={q.error} onRetry={() => void q.refetch()} what={what} />
  const d = q.data!.data
  if (isEmpty?.(d)) return <>{empty ?? <Empty />}</>
  return <>{q.isError && <div className="note warn" style={{ marginBottom: 6 }}>Showing the last successful result. Refresh failed: {q.error.message} <button className="btn sm ghost" onClick={() => void q.refetch()}>Retry</button></div>}{children(d, q.data!)}</>
}

// ---------- panel ----------
export function Panel({ title, sub, actions, children, flush, q, footer, className, hint }: { title?: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean; q?: UseQueryResult<Reply<any>, ApiError>; footer?: ReactNode; className?: string; hint?: string }) {
  const [sql, setSql] = useState(false)
  const meta = q?.data?.meta
  return (
    <section className={`panel ${q?.isFetching && !q.isPending ? 'refreshing' : ''} ${className ?? ''}`}>
      {(title || actions) && (
        <header>
          <div><h3 title={hint}>{title}</h3>{sub && <div className="sub">{sub}</div>}</div><div className="grow" />
          {actions}
          {meta?.sql_visible && meta.queries.length > 0 && <button className="btn sm ghost icon" title="Show the ClickHouse queries behind this panel" onClick={() => setSql((s) => !s)}><Code2 size={14} /></button>}
        </header>
      )}
      <div className={`body ${flush ? 'flush' : ''}`}>
        {children}
        {sql && meta && <div className="stack" style={{ marginTop: 8 }}>{meta.queries.map((x, i) => <div key={i}><div className="dim" style={{ fontSize: 11 }}>{x.label} · {x.ms} ms{x.rowsRead != null ? ` · ${fmtInt(x.rowsRead)} rows read` : ''}</div>{x.sql && <div className="sqlbox">{x.sql}</div>}</div>)}</div>}
      </div>
      {footer && <footer>{footer}</footer>}
    </section>
  )
}

export function PageHead({ title, sub, actions, className }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; className?: string }) {
  return <div className={`page-head ${className ?? ''}`}><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div><div className="grow" />{actions}</div>
}

// ---------- KPI ----------
export function Kpi({ label, value, unit, sub, cur, prev, prevLabel, tone, onClick, loading, hint, upIsBad }: {
  label: string; value?: ReactNode; unit?: string; sub?: ReactNode; cur?: number | null; prev?: number | null; prevLabel?: string; tone?: 'crit' | 'warn'; onClick?: () => void; loading?: boolean; hint?: string; upIsBad?: boolean
}) {
  const d = prev !== undefined || cur !== undefined ? delta(cur, prev) : null
  const body = (
    <>
      <div className="l"><span title={hint} className={hint ? 'hint' : ''}>{label}</span></div>
      <div className="v">{loading ? <Skel w={90} h={24} /> : <>{value}{unit && <small>{unit}</small>}</>}</div>
      <div className="s">
        {d && !loading && <span className={`delta ${d.dir} ${upIsBad && d.dir === 'up' ? 'hot' : ''}`} title={prevLabel ? `Compared with ${prevLabel}` : undefined}>{d.dir === 'up' ? '▲ ' : d.dir === 'down' ? '▼ ' : ''}{d.text}{prevLabel && d.dir !== 'na' ? ` vs ${prevLabel}` : ''}</span>}
        {sub}
      </div>
    </>
  )
  return onClick ? <button className={`kpi ${tone ?? ''}`} onClick={onClick}>{body}</button> : <div className={`kpi ${tone ?? ''}`}>{body}</div>
}

// ---------- badges ----------
export const SevBadge = ({ s }: { s?: string }) => (s ? <span className={`badge ${s}`}>{s === 'informational' ? 'info' : s}</span> : <span className="dim">Not available</span>)
export function ActionBadge({ a, kind }: { a?: string; kind: 'traffic' | 'threat' }) {
  if (!a) return <span className="dim">Not available</span>
  const deny = kind === 'traffic' ? a !== 'allow' : a !== 'alert'
  return <span className={`badge ${deny ? 'deny' : kind === 'traffic' ? 'allow' : 'neutral'}`} title={kind === 'threat' ? (a === 'alert' ? 'Detected and logged only' : 'The firewall took an enforcement action on the session') : undefined}>{a}</span>
}
export const StatusBadge = ({ s }: { s: string }) => {
  const m: Record<string, [string, string]> = { flowing: ['ok', 'Flowing'], quiet: ['warn', 'Quiet'], suspect: ['bad', 'Suspect'], unknown: ['neutral', 'Unknown'], ok: ['ok', 'OK'], down: ['bad', 'Down'] }
  const [c, t] = m[s] ?? ['neutral', s]
  return <span className={`badge ${c}`}>{t}</span>
}

// ---------- controls ----------
export function Segmented<T extends string>({ value, onChange, items }: { value: T; onChange: (v: T) => void; items: { id: T; label: ReactNode; title?: string }[] }) {
  return <div className="seg" role="group">{items.map((i) => <button key={i.id} className={value === i.id ? 'on' : ''} title={i.title} onClick={() => onChange(i.id)} aria-pressed={value === i.id}>{i.label}</button>)}</div>
}
export function Tabs<T extends string>({ value, onChange, items }: { value: T; onChange: (v: T) => void; items: { id: T; label: ReactNode; count?: number | string }[] }) {
  return <div className="tabs" role="tablist">{items.map((i) => <button key={i.id} role="tab" aria-selected={value === i.id} className={value === i.id ? 'on' : ''} onClick={() => onChange(i.id)}>{i.label}{i.count != null && <span className="count">{i.count}</span>}</button>)}</div>
}
export const Tag = ({ kind, children, title }: { kind: 'evidence' | 'inferred' | 'rule' | 'stat'; children: ReactNode; title?: string }) => <span className={`tag ${kind}`} title={title}>{children}</span>
export const CLASS_TAG = (c: string) => c === 'observed' ? <Tag kind="evidence" title="A fact read directly from the logs">Observed</Tag> : c === 'rule' ? <Tag kind="rule" title="A fixed, visible threshold applied to observed facts">Rule-based</Tag> : c === 'statistical' ? <Tag kind="stat" title="A deviation from a baseline computed from the same data">Statistical</Tag> : <Tag kind="inferred">Threat intel</Tag>

// ---------- rank list (HTML bars) ----------
export interface RankItem { key: string; label?: ReactNode; value: number; text?: string; color?: string; sub?: ReactNode }
export function Rank({ items, onSelect, format = fmtInt, max, empty = 'Nothing to show for this selection.' }: { items: RankItem[]; onSelect?: (k: string) => void; format?: (n: number) => string; max?: number; empty?: string }) {
  if (!items.length) return <div className="dim" style={{ padding: '10px 4px' }}>{empty}</div>
  const m = max ?? Math.max(...items.map((i) => i.value), 1)
  return (
    <div className="rank">{items.map((i) => {
      return (
        <div key={i.key} role={onSelect ? 'button' : undefined} tabIndex={onSelect ? 0 : undefined} onKeyDown={onSelect ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(i.key) } } : undefined} className={`it ${onSelect ? 'click' : ''}`} onClick={onSelect ? () => onSelect(i.key) : undefined} title={`${i.key}: ${i.text ?? format(i.value)}`} style={{ ['--bar' as string]: i.color ?? 'var(--accent)' }}>
          <span className="fill" style={{ width: `${Math.max(1.5, (i.value / m) * 100)}%` }} />
          <span className="k trunc">{i.label ?? i.key}{i.sub && <span className="dim" style={{ marginLeft: 8 }}>{i.sub}</span>}</span>
          <span className="n">{i.text ?? format(i.value)}</span>
        </div>
      )
    })}</div>
  )
}

export function SevStack({ counts, onSelect }: { counts: Record<string, number>; onSelect?: (sev: string) => void }) {
  const total = SEV_ORDER.reduce((a, s) => a + (counts[s] || 0), 0)
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="stackbar" role="img" aria-label="Severity distribution">
        {SEV_ORDER.filter((s) => counts[s]).map((s) => <button key={s} onClick={() => onSelect?.(s)} title={`${s}: ${fmtInt(counts[s])}`} style={{ width: `${(counts[s] / total) * 100}%`, background: SEV_COLOR[s] }} aria-label={`${s} ${counts[s]}`} />)}
      </div>
      <div className="legend">{SEV_ORDER.map((s) => <button key={s} onClick={() => onSelect?.(s)}><i style={{ background: SEV_COLOR[s] }} />{s === 'informational' ? 'info' : s}<b className="num" style={{ color: 'var(--text)', fontWeight: 600 }}>{fmtInt(counts[s] || 0)}</b></button>)}</div>
    </div>
  )
}

// ---------- table ----------
export interface Col<T> { key: string; header: ReactNode; render?: (r: T) => ReactNode; r?: boolean; sort?: string; width?: number; wrap?: boolean }
export function DataTable<T>({ cols, rows, rowKey, onRow, selected, sort, onSort, dense, loading, maxHeight, empty }: {
  cols: Col<T>[]; rows: T[]; rowKey: (r: T, i: number) => string; onRow?: (r: T) => void; selected?: string | null; sort?: { field: string; dir: 'asc' | 'desc' }; onSort?: (field: string) => void; dense?: boolean; loading?: boolean; maxHeight?: number | string; empty?: ReactNode
}) {
  return (
    <div className="tbl-wrap" style={{ ['--tbl-max' as string]: typeof maxHeight === 'number' ? `${maxHeight}px` : maxHeight }}>
      <table className={`tbl ${dense ? 'dense' : ''}`}>
        <thead><tr>{cols.map((c) => (
          <th key={c.key} className={`${c.r ? 'r' : ''} ${c.sort && onSort ? 'sortable' : ''}`} style={c.width ? { width: c.width } : undefined} onClick={c.sort && onSort ? () => onSort(c.sort!) : undefined} aria-sort={sort && c.sort === sort.field ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
            {c.header}{sort && c.sort === sort.field ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : ''}
          </th>))}</tr></thead>
        <tbody>
          {loading && !rows.length ? Array.from({ length: 8 }, (_, i) => <tr key={i}>{cols.map((c) => <td key={c.key}><Skel h={12} w="70%" /></td>)}</tr>) :
            rows.map((r, i) => { const k = rowKey(r, i); return (
              <tr key={k} className={`${onRow ? 'click' : ''} ${selected === k ? 'sel' : ''}`} onClick={onRow ? () => onRow(r) : undefined}>
                {cols.map((c) => <td key={c.key} className={`${c.r ? 'r' : ''} ${c.wrap ? 'wrap' : ''}`}>{c.render ? c.render(r) : String((r as any)[c.key] ?? '')}</td>)}
              </tr>) })}
        </tbody>
      </table>
      {!loading && !rows.length && (empty ?? <Empty />)}
    </div>
  )
}

export function Pager({ page, pageSize, hasMore, total, capped, onPage, onSize, busy }: { page: number; pageSize: number; hasMore: boolean; total?: number | null; capped?: boolean; onPage: (p: number) => void; onSize?: (n: number) => void; busy?: boolean }) {
  const from = page * pageSize + 1
  return (
    <div className="pager">
      <button className="btn sm icon" disabled={page === 0 || busy} onClick={() => onPage(page - 1)} aria-label="Previous page"><ChevronLeft size={14} /></button>
      <button className="btn sm icon" disabled={!hasMore || busy || (page + 1) * pageSize >= 10_000} onClick={() => onPage(page + 1)} aria-label="Next page"><ChevronRight size={14} /></button>
      <span className="num">Rows {fmtInt(from)}–{fmtInt(from + pageSize - 1)}{total != null ? ` of ${capped ? '≥ ' : ''}${fmtInt(total)}` : ''}</span>
      {(page + 1) * pageSize >= 10_000 && hasMore && <span className="dim">Paging stops at 10,000 rows. Narrow the filters to see more.</span>}
      <div className="grow" />
      {onSize && <><span className="dim">Rows per page</span><select className="select" value={pageSize} onChange={(e) => onSize(Number(e.target.value))}>{[50, 100, 250, 500].map((n) => <option key={n}>{n}</option>)}</select></>}
    </div>
  )
}

// ---------- misc ----------
export function Drawer({ title, onClose, children, actions, full }: { title: ReactNode; onClose: () => void; children: ReactNode; actions?: ReactNode; full?: boolean }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => { const h = (e: KeyboardEvent) => e.key === 'Escape' && onClose(); window.addEventListener('keydown', h); ref.current?.focus(); return () => window.removeEventListener('keydown', h) }, [onClose])
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className={`drawer ${full ? 'full' : ''}`} role="dialog" aria-modal="true" tabIndex={-1} ref={ref}>
        <header><div className="grow" style={{ minWidth: 0 }}>{title}</div>{actions}<button className="btn sm icon ghost" onClick={onClose} aria-label="Close"><X size={15} /></button></header>
        <div className="body">{children}</div>
      </aside>
    </>
  )
}

export function Updated({ q }: { q: UseQueryResult<unknown> }) {
  if (!q.dataUpdatedAt) return null
  const age = Math.round((Date.now() - q.dataUpdatedAt) / 1000)
  return <span className="dim" title="When this panel's data was last fetched">{q.isFetching ? 'updating…' : `updated ${fmtDur(age)} ago`}</span>
}
