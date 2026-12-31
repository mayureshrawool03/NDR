// Source -> Destination IPs: for each source IP, the destination IPs it talked to in the dashboard's time range and filters.
// A separate page from Live Traffic. It shares only the global time range and filters (the URL scope); its search, sort, paging and exports are its own.
// All grouping happens in ClickHouse: the browser receives one page of sources at a time, and exports are produced by the server for the whole result set.
import { useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, Download, Search } from 'lucide-react'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Segmented, type Col } from '@/ui'
import { Ent, useDebounced } from '@/ui/entity'
import { downloadCsv } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { fmtCompact, fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { NotApplicable } from './shared'
import { DestinationDns } from './DestinationDns'
import { AwsAddresses } from './AwsAddresses'
import { AwsTraffic } from './AwsTraffic'

interface Dst { dst_ip: string; events: number }
interface SrcRow { src_ip: string; destinations: number; events: number; first_seen: number; last_seen: number; top: Dst[] }
interface D { rows: SrcRow[]; hasMore: boolean; applicable: boolean; totals: { sources: number; pairs: number; events: number }; page: number; pageSize: number; top_limit: number }
interface DstRow extends Dst { first_seen: number; last_seen: number }
type SortField = 'events' | 'destinations' | 'src_ip' | 'last_seen'

const Chip = ({ d }: { d: Dst }) => <span className="tag" style={{ display: 'inline-flex', gap: 5, margin: '0 4px 4px 0' }}><Ent type="ip" value={d.dst_ip} /><span className="dim num" title="Events from this source to this destination">×{fmtInt(d.events)}</span></span>

/** One 200-destination page of a source's full destination list. Renders a "load more" while the server says there is more. */
function DstPage({ src, page, last, onMore }: { src: string; page: number; last: boolean; onMore: () => void }) {
  const q = useScoped<{ rows: DstRow[]; hasMore: boolean }>('/api/v4/flows/src-dst/destinations', { src_ip: src, page, pageSize: 200 }, { stale: 60_000 })
  if (q.isPending) return <span className="dim">Loading destinations…</span>
  if (q.isError && !q.data) return <span style={{ color: 'var(--sev-medium)' }}>{q.error.message} <button className="btn sm ghost" onClick={() => void q.refetch()}>Retry</button></span>
  const d = q.data!.data
  return <>{d.rows.map((r) => <Chip key={r.dst_ip} d={r} />)}{last && d.hasMore && <button className="btn sm" onClick={onMore}>Load more</button>}</>
}

function Destinations({ r, topLimit }: { r: SrcRow; topLimit: number }) {
  const [all, setAll] = useState(false); const [pages, setPages] = useState(1)
  useEffect(() => { setAll(false); setPages(1) }, [r.src_ip])
  const more = r.destinations - r.top.length
  if (all) return <div><div style={{ lineHeight: 1.7 }}>{Array.from({ length: pages }, (_, i) => <DstPage key={i} src={r.src_ip} page={i} last={i === pages - 1} onMore={() => setPages(pages + 1)} />)}</div><button className="btn sm ghost" onClick={() => setAll(false)}>Show top {fmtInt(topLimit)} only</button></div>
  return <div style={{ lineHeight: 1.7 }}>{r.top.map((d) => <Chip key={d.dst_ip} d={d} />)}{more > 0 && <button className="btn sm" onClick={() => setAll(true)}>Show all {fmtInt(r.destinations)} destinations (+{fmtInt(more)} more)</button>}</div>
}

/** CSV, PDF and analysis report of the FULL result for the current time range, filters and search: the server rebuilds the query, the page's rows are not used. */
type ExportFormat = 'csv' | 'pdf' | 'report'
const EXPORTS: { format: ExportFormat; label: string; file: string; what: string }[] = [
  { format: 'csv', label: 'CSV', file: 'source-destination-ips.csv', what: 'every source and destination as CSV' },
  { format: 'pdf', label: 'PDF', file: 'source-destination-ips.pdf', what: 'every source and destination as a PDF listing' },
  { format: 'report', label: 'Analysis report', file: 'source-destination-analysis.pdf', what: 'a summary PDF with charts, observations for review and DNS names' },
]
function Exports({ search }: { search: string }) {
  const { can } = useAuth(); const { scope } = useScope(); const [busy, setBusy] = useState<ExportFormat | null>(null); const [err, setErr] = useState<string | null>(null)
  if (!can('evidence.export') && !can('report.export')) return null
  const run = async (format: ExportFormat, file: string) => {
    setBusy(format); setErr(null)
    try { await downloadCsv('/api/v4/flows/export', { scope, search, format }, file) } catch (e) { setErr((e as Error).message) } finally { setBusy(null) }
  }
  return (
    <span className="row" style={{ gap: 6 }}>
      {EXPORTS.map((f) => <button key={f.format} className="btn sm" disabled={!!busy} onClick={() => void run(f.format, f.file)} title={`Downloads ${f.what} for the selected time range, filters and search, not only this page. Exports are logged.`}><Download size={13} />{busy === f.format ? 'Preparing…' : f.label}</button>)}
      {err && <span style={{ color: 'var(--sev-medium)', fontSize: 12, maxWidth: 420 }} role="alert">{err}</span>}
    </span>
  )
}

type View = 'sources' | 'dns' | 'aws' | 'traffic'

export default function SourceDestinations() {
  const s = useScope()
  const [view, setView] = useState<View>('sources')
  const [text, setText] = useState(''); const search = useDebounced(text.trim(), 400)
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(25)
  const [sort, setSort] = useState<{ field: SortField; dir: 'asc' | 'desc' }>({ field: 'events', dir: 'desc' })
  // a new search, sort, page size or filter set starts again at the first page; a time tick on the same selection does not
  useEffect(() => setPage(0), [search, pageSize, sort.field, sort.dir, s.sp.toString()]) // eslint-disable-line react-hooks/exhaustive-deps
  const q = useScoped<D>('/api/v4/flows/src-dst', { search, page, pageSize, sort })
  const d = q.data?.data
  useEffect(() => { if (d && d.applicable && !d.rows.length && page > 0) setPage(0) }, [d, page])
  const onSort = (f: string) => setSort((c) => (c.field === f ? { field: c.field, dir: c.dir === 'desc' ? 'asc' : 'desc' } : { field: f as SortField, dir: f === 'src_ip' ? 'asc' : 'desc' }))
  const cols: Col<SrcRow>[] = [
    { key: 'src_ip', header: 'Source IP', sort: 'src_ip', width: 190, render: (r) => <Ent type="ip" value={r.src_ip} /> },
    { key: 'destinations', header: 'Destination IPs', sort: 'destinations', r: true, width: 110, render: (r) => fmtInt(r.destinations) },
    { key: 'events', header: 'Events', sort: 'events', r: true, width: 100, render: (r) => fmtInt(r.events) },
    { key: 'last_seen', header: 'Last seen', sort: 'last_seen', width: 130, render: (r) => fmtTime(r.last_seen) },
    { key: 'top', header: 'Destination IPs contacted (each listed once, × = events)', wrap: true, render: (r) => <Destinations r={r} topLimit={d?.top_limit ?? 50} /> },
  ]
  const total = d?.totals.sources ?? 0
  const from = page * pageSize + 1, to = page * pageSize + (d?.rows.length ?? 0)
  return (
    <div className="page">
      <PageHead className="wide-actions" title="Source → Destination IPs" sub="Which destination IPs each source IP communicated with in the selected time range and filters. Each destination is listed once per source." actions={<div className="head-actions"><Segmented<View> value={view} onChange={setView} items={[{ id: 'sources', label: 'By source' }, { id: 'dns', label: 'Destinations & DNS' }, { id: 'aws', label: 'AWS addresses' }, { id: 'traffic', label: 'AWS and Non-AWS traffic' }]} /><Exports search={search} /></div>} />
      <div className="stack">
        <div className="row wrap">
          <div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 9, top: 8, color: 'var(--text-3)' }} /><input className="input" style={{ paddingLeft: 28, width: 340 }} placeholder="Filter by source IP: 10.40.201.210, 10.40.2, 10.40.0.0/16, 10.10.*" value={text} onChange={(e) => setText(e.target.value)} aria-label="Filter by source IP" /></div>
          {text && <button className="btn sm ghost" onClick={() => setText('')}>Clear</button>}
        </div>
        {view === 'traffic' ? <AwsTraffic search={search} /> : view === 'aws' ? <AwsAddresses search={search} /> : view === 'dns' ? <DestinationDns search={search} /> : <>
        <div className="grid g-kpi">
          <Kpi label="Source IPs" value={d ? fmtCompact(d.totals.sources) : '—'} loading={q.isPending} />
          <Kpi label="Source → destination pairs" value={d ? `${d.totals.pairs >= 1000 ? '≈ ' : ''}${fmtCompact(d.totals.pairs)}` : '—'} hint="Distinct (source IP, destination IP) pairs. Approximate above a few thousand." loading={q.isPending} />
          <Kpi label="Events" value={d ? fmtCompact(d.totals.events) : '—'} loading={q.isPending} />
        </div>
        <Panel flush q={q} footer={<><span>Window: {fmtFull(s.from)} → {s.custom ? fmtFull(s.to) : 'now'}</span><span>Grouped and counted in ClickHouse; this page holds {fmtInt(d?.rows.length ?? 0)} sources.</span></>}>
          <Async q={q} rows={8} what="source and destination IPs" isEmpty={(x) => x.applicable && !x.rows.length && page === 0}
            empty={<Empty title={search ? `No source IP matches "${search}"` : 'No traffic in this selection'} hint="Widen the time range or remove a filter. This describes the stored logs only." />}>
            {(x) => !x.applicable ? <div style={{ padding: 12 }}><NotApplicable what="traffic" /></div> : (
              <>
                <DataTable dense cols={cols} rows={x.rows} rowKey={(r) => r.src_ip} sort={sort} onSort={onSort} loading={q.isPending} maxHeight="calc(100vh - 430px)" />
                <div className="pager">
                  <button className="btn sm icon" disabled={page === 0 || q.isFetching} onClick={() => setPage(page - 1)} aria-label="Previous page"><ChevronLeft size={14} /></button>
                  <button className="btn sm icon" disabled={!x.hasMore || q.isFetching} onClick={() => setPage(page + 1)} aria-label="Next page"><ChevronRight size={14} /></button>
                  <span className="num">Sources {fmtInt(from)}–{fmtInt(to)} of {fmtInt(total)}</span>
                  <div className="grow" />
                  <span className="dim">Sources per page</span>
                  <select className="select" value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} aria-label="Sources per page">{[10, 25, 50, 100, 200].map((n) => <option key={n}>{n}</option>)}</select>
                </div>
              </>)}
          </Async>
        </Panel>
        </>}
      </div>
    </div>
  )
}
