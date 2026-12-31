// Destinations with DNS names: one row per destination IP in the selected time range, filters and source search.
// DNS names are chosen by whoever holds the address block; React renders them as text only.
import { useEffect, useState } from 'react'
import { Download, Search } from 'lucide-react'
import { Async, DataTable, Empty, Kpi, Pager, Panel, type Col } from '@/ui'
import { Ent, useDebounced } from '@/ui/entity'
import { downloadCsv } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { NotApplicable } from './shared'

type Status = 'found' | 'none' | 'failed' | 'pending' | 'unavailable'
interface Dns { status: Status; record_type: string; names: string[]; forward: 'yes' | 'no' | 'unverified' | ''; source: string; looked_up: number | null }
interface Src { src_ip: string; events: number; first_seen: number; last_seen: number }
type Mapping = 'matched' | 'none' | 'ambiguous'
interface Inv { status: Mapping; name: string | null; hostname: string | null; environment: string | null; criticality: string | null; confidence: 'high' | 'medium' | null; candidates: string[]; reason: string | null; source: string }
interface Row { dst_ip: string; cls: string; inventory: Inv; denied: number; open_alerts: number; repeated_denied: boolean; events: number; sources: number; first_seen: number; last_seen: number; dns: Dns; top_sources: Src[] }
interface D { rows: Row[]; matched: number; total: number; truncated: boolean; applicable?: boolean; page: number; pageSize: number; top_sources_limit: number; dns: { enabled: boolean; looked_up: number; pending: number }; inventory?: { servers: number; available: boolean; restricted: boolean } }
type SortField = 'dst_ip' | 'inventory' | 'name' | 'status' | 'denied' | 'events' | 'sources' | 'last_seen'

const STATUS: Record<Status, string> = { found: 'Name found', none: 'No DNS name found', failed: 'Lookup failed', pending: 'Not looked up yet', unavailable: 'DNS lookup unavailable' }
const MAPPING: Record<Mapping, string> = { matched: 'Matched', none: 'No server inventory match', ambiguous: 'Ambiguous' }
const FORWARD = { yes: 'Yes', no: 'No', unverified: 'Unverified', '': '' }

/** Server inventory name (from Assets > Server (inventory)). Kept apart from the DNS name column; never filled from DNS. */
function Server({ v }: { v: Inv }) {
  return (
    <div style={{ overflowWrap: 'anywhere', lineHeight: 1.5 }}>
      {v.status === 'matched' && <div style={{ fontWeight: 600 }} title={v.hostname ?? undefined}>{v.name}</div>}
      {v.status === 'none' && <span className="dim" title={v.reason ?? undefined}>No server inventory match</span>}
      {v.status === 'ambiguous' && <div title={v.reason ?? undefined}>Review needed: {v.candidates.length ? v.candidates.join(' / ') : 'several servers'}</div>}
      <div><span className="tag">{MAPPING[v.status]}</span> <span className="dim" style={{ fontSize: 11 }}>Server inventory{v.status === 'matched' && v.confidence === 'medium' ? ' · medium confidence' : ''}</span></div>
    </div>
  )
}

function Names({ d }: { d: Dns }) {
  const [all, setAll] = useState(false)
  if (d.status !== 'found') return <span className="dim">{STATUS[d.status]}</span>
  return (
    <div style={{ overflowWrap: 'anywhere' }}>
      {(all ? d.names : d.names.slice(0, 2)).map((n) => <div key={n}>{n}</div>)}
      {d.names.length > 2 && <button className="btn sm ghost" onClick={() => setAll(!all)} aria-expanded={all}>{all ? 'Show fewer' : `+${d.names.length - 2} more`}</button>}
    </div>
  )
}

function Lookup({ d }: { d: Dns }) {
  if (!d.looked_up) return <span className="dim">{d.record_type} · {STATUS[d.status]}</span>
  return (
    <div style={{ lineHeight: 1.5 }}>
      <span className="tag">{STATUS[d.status]}</span> <span className="dim">{d.record_type}{d.forward ? ` · forward check: ${FORWARD[d.forward]}` : ''}</span>
      <div className="dim" style={{ fontSize: 11 }} title={fmtFull(d.looked_up)}>{fmtTime(d.looked_up)} · {d.source}</div>
    </div>
  )
}

export function DestinationDns({ search }: { search: string }) {
  const s = useScope(); const { can } = useAuth()
  const [text, setText] = useState(''); const q = useDebounced(text.trim(), 400)
  const [status, setStatus] = useState(''); const [mapping, setMapping] = useState(''); const [flag, setFlag] = useState(''); const [cls, setCls] = useState('')
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(25)
  const [sort, setSort] = useState<{ field: SortField; dir: 'asc' | 'desc' }>({ field: 'events', dir: 'desc' })
  const [poll, setPoll] = useState(false)
  const [busy, setBusy] = useState(false); const [err, setErr] = useState<string | null>(null)
  useEffect(() => setPage(0), [search, q, status, mapping, flag, cls, pageSize, sort.field, sort.dir, s.sp.toString()]) // eslint-disable-line react-hooks/exhaustive-deps
  const view = { search, q, status, mapping, flag, cls, sort }
  const query = useScoped<D>('/api/v4/flows/dns', { ...view, page, pageSize }, { refetchMs: poll ? 5000 : false })
  const d = query.data?.data
  // keep refreshing only while the server is still resolving names
  useEffect(() => setPoll(!!d && d.dns.pending > 0), [d])
  useEffect(() => { if (d && !d.rows.length && page > 0) setPage(0) }, [d, page])
  const onSort = (f: string) => setSort((c) => (c.field === f ? { field: c.field, dir: c.dir === 'desc' ? 'asc' : 'desc' } : { field: f as SortField, dir: f === 'dst_ip' || f === 'inventory' || f === 'name' || f === 'status' ? 'asc' : 'desc' }))
  const exportCsv = async () => {
    setBusy(true); setErr(null)
    try { await downloadCsv('/api/v4/flows/export', { scope: s.scope, ...view, format: 'dns' }, 'destination-dns.csv') } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const cols: Col<Row>[] = [
    { key: 'dst_ip', header: 'Destination IP', sort: 'dst_ip', width: 160, wrap: true, render: (r) => <div><Ent type="ip" value={r.dst_ip} /><div className="dim" style={{ fontSize: 11 }}>{r.cls}</div></div> },
    { key: 'inventory', header: 'Server inventory name', sort: 'inventory', width: 230, wrap: true, render: (r) => <Server v={r.inventory} /> },
    { key: 'name', header: 'DNS name (PTR)', sort: 'name', width: 260, wrap: true, render: (r) => <Names d={r.dns} /> },
    { key: 'status', header: 'Lookup (record, status, date, source)', sort: 'status', width: 250, wrap: true, render: (r) => <Lookup d={r.dns} /> },
    { key: 'events', header: 'Events', sort: 'events', r: true, width: 90, render: (r) => fmtInt(r.events) },
    { key: 'sources', header: 'Sources', sort: 'sources', r: true, width: 80, render: (r) => fmtInt(r.sources) },
    { key: 'context', header: `Top source IPs (up to ${d?.top_sources_limit ?? 5}, × = events)`, wrap: true, render: (r) => <div style={{ lineHeight: 1.7 }}>{r.top_sources.map((x) => <span key={x.src_ip} className="tag" style={{ display: 'inline-flex', gap: 5, margin: '0 4px 4px 0' }} title={`First seen ${fmtFull(x.first_seen)}, last seen ${fmtFull(x.last_seen)}`}><Ent type="ip" value={x.src_ip} /><span className="dim num">×{fmtInt(x.events)}</span></span>)}</div> },
    { key: 'denied', header: 'Alerts / denied', sort: 'denied', r: true, width: 130, wrap: true, render: (r) => <div style={{ lineHeight: 1.5 }}>
      {r.open_alerts > 0 ? <span className="tag" title="Open, unsuppressed alerts on this address">{fmtInt(r.open_alerts)} open alert{r.open_alerts === 1 ? '' : 's'}</span> : <span className="dim">No open alerts</span>}
      <div className="dim" style={{ fontSize: 11 }} title="Repeated denied access = at least 100 denied events from at least 2 sources. A lead, not proof of intrusion.">{fmtInt(r.denied)} denied{r.repeated_denied ? ' · repeated' : ''}</div></div> },
    { key: 'last_seen', header: 'Last seen', sort: 'last_seen', width: 130, render: (r) => <span title={fmtFull(r.last_seen)}>{fmtTime(r.last_seen)}</span> },
  ]
  return (
    <div className="stack">
      <div className="grid g-kpi">
        <Kpi label="Destination IPs" value={d ? `${d.truncated ? '≥ ' : ''}${fmtInt(d.total)}` : '—'} loading={query.isPending} />
        <Kpi label="Matching search and filters" value={d ? fmtInt(d.matched) : '—'} loading={query.isPending} />
        <Kpi label="DNS lookups completed" value={d ? (d.dns.enabled ? `${fmtInt(d.dns.looked_up)} of ${fmtInt(d.total)}` : 'Unavailable') : '—'} loading={query.isPending} />
      </div>
      <div className="note">Server inventory names come only from the imported server inventory and only by exact address match; they are shown separately from DNS names. “No server inventory match” means this address is not in the inventory, not that no server exists. If an address could belong to several servers it is marked Ambiguous and no name is chosen.</div>
      {d?.inventory?.restricted && <div className="note warn" role="status">Server inventory names are hidden: your role does not include inventory (Assets) access. “No server inventory match” on this page does not mean the address is absent from the inventory.</div>}
      {d?.inventory && d.inventory.available === false && !d.inventory.restricted && <div className="note warn" role="status">No server inventory has been imported, so every destination shows “No server inventory match”. Import one under Inventory.</div>}
      <div className="note">Reverse DNS can be missing, stale or incomplete, and is controlled by whoever holds the IP address block. A hostname, or the lack of one, does not show that traffic is safe or malicious, or which name a source asked for. Names are looked up now, not at the time of the events.</div>
      {d && !d.dns.enabled && <div className="note warn" role="status">DNS lookup is turned off on this server (NDR_REPORT_DNS=off). To show names, remove that setting and make sure the API server can reach a DNS resolver.</div>}
      {d && d.dns.pending > 0 && <div className="note warn" role="status">{fmtInt(d.dns.pending)} destinations are still being looked up. A DNS-name search or status filter only covers completed lookups, so results can grow while this runs.</div>}
      {d?.truncated && <div className="note warn">Only the {fmtInt(d.total)} destinations with the most events are listed. Narrow the time range or filters to see the rest.</div>}
      <div className="row wrap">
        <div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 9, top: 8, color: 'var(--text-3)' }} /><input className="input" style={{ paddingLeft: 28, width: 300 }} placeholder="Search IP, inventory name or DNS name" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search destination IP, server inventory name or DNS name" /></div>
        <select className="select" value={mapping} onChange={(e) => setMapping(e.target.value)} aria-label="Filter by server inventory mapping"><option value="">All inventory mappings</option>{(Object.keys(MAPPING) as Mapping[]).map((k) => <option key={k} value={k}>{MAPPING[k]}</option>)}</select>
        <select className="select" value={flag} onChange={(e) => setFlag(e.target.value)} aria-label="Filter by alerts or repeated denied access"><option value="">All alert states</option><option value="alerts">Has open alerts</option><option value="denied">Repeated denied access</option></select>
        <select className="select" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by DNS lookup status"><option value="">All lookup statuses</option>{(Object.keys(STATUS) as Status[]).map((k) => <option key={k} value={k}>{STATUS[k]}</option>)}</select>
        <select className="select" value={cls} onChange={(e) => setCls(e.target.value)} aria-label="Filter by address type"><option value="">All address types</option>{['Public', 'Private', 'Special'].map((k) => <option key={k}>{k}</option>)}</select>
        {(text || status || mapping || flag || cls) && <button className="btn sm ghost" onClick={() => { setText(''); setStatus(''); setMapping(''); setFlag(''); setCls('') }}>Clear</button>}
        <div className="grow" />
        {(can('evidence.export') || can('report.export')) && <button className="btn sm" disabled={busy} onClick={() => void exportCsv()} title="Downloads every destination matching the time range, filters and searches, with the DNS results available now. Exports are logged."><Download size={13} />{busy ? 'Preparing…' : 'DNS CSV'}</button>}
        {err && <span style={{ color: 'var(--sev-medium)', fontSize: 12, maxWidth: 420 }} role="alert">{err}</span>}
      </div>
      <Panel flush q={query} footer={<span>Window: {fmtFull(s.from)} → {s.custom ? fmtFull(s.to) : 'now'}. Counts and times come from ClickHouse.</span>}>
        <Async q={query} rows={8} what="destinations and DNS names" isEmpty={(x) => x.applicable !== false && !x.rows.length && page === 0}
          empty={<Empty title={q || status || mapping || flag || cls || search ? 'No destination matches this search' : 'No traffic in this selection'} hint={d && d.dns.pending > 0 ? 'DNS lookups are still running, so a name search may match later.' : 'Widen the time range or remove a filter.'} />}>
          {(x) => x.applicable === false ? <div style={{ padding: 12 }}><NotApplicable what="traffic" /></div> : (
            <>
              <DataTable dense cols={cols} rows={x.rows} rowKey={(r) => r.dst_ip} sort={sort} onSort={onSort} loading={query.isPending} maxHeight="calc(100vh - 480px)" />
              <Pager page={page} pageSize={pageSize} total={x.matched} hasMore={(page + 1) * pageSize < x.matched} onPage={setPage} busy={query.isPlaceholderData} />
              <div className="pager"><span className="dim">Destinations per page</span><select className="select" value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} aria-label="Destinations per page">{[10, 25, 50, 100].map((n) => <option key={n}>{n}</option>)}</select></div>
            </>)}
        </Async>
      </Panel>
    </div>
  )
}
