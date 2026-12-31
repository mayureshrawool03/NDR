// AWS addresses: source and destination IPs from the selected network events that fall inside the official AWS public ranges.
// "AWS address" says where an address is hosted. It is context for review, never a verdict: AWS hosts benign and abusive services alike.
// Names, hostnames and alert text come from third parties or traffic; React renders them as text only.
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

type AwsStatus = 'aws' | 'not_in_aws' | 'private' | 'reserved' | 'invalid' | 'feed_unavailable'
interface Aws { status: AwsStatus; label: string; ip: string | null; family: 4 | 6 | null; ipv4_mapped: boolean; range: string | null; service: string | null; services: string[]; region: string | null; network_border_group: string | null; feed: { create_date: string; sync_token: string } | null; feed_stale: boolean; looked_up_at: number; note: string }
interface Alert { id: string; category: string; severity: string; status: string }
interface Row { ip: string; role: 'source' | 'destination'; events: number; peers: number; first_seen: number; last_seen: number; last_protocol: string; last_port: number; last_direction: string; protocols: string[]; ports: number[]; directions: string[]; aws: Aws; alerts: Alert[]; hostname: string | null; reason: string; alert_context: 'shown' | 'hidden' }
interface Feed { state: 'ok' | 'stale' | 'unavailable' | 'disabled'; label: string; create_date: string | null; sync_token: string | null; v4_prefixes: number; v6_prefixes: number; last_checked_at: number | null; last_error: string | null }
interface Counts { public: number; private: number; reserved: number; invalid: number; events: number }
interface D {
  rows: Row[]; matched: number; page: number; pageSize: number; truncated: boolean; max_addresses: number; applicable?: boolean
  summary: { aws_addresses: number | null; public_addresses_checked: number | null; by_role: { source: Counts; destination: Counts }; private: number; reserved: number; invalid: number; aws_events: number }
  feed: Feed; looked_up_at: number; guidance: string; sni_note: string; alerts_hidden: boolean
}
type SortField = 'ip' | 'role' | 'service' | 'region' | 'alerts' | 'events' | 'last_seen'
const VIEWS: Record<string, string> = { aws: 'AWS addresses', not_in_aws: 'Not found in current AWS ranges', all_public: 'All public addresses', private: 'Private addresses', reserved: 'Reserved addresses', invalid: 'Invalid addresses' }
const DIRS = ['inbound', 'outbound', 'east_west', 'unknown']
const BUCKET = 300
const pretty = (s: string) => s.replace(/_/g, ' ')

function Result({ a }: { a: Aws }) {
  const aws = a.status === 'aws'
  return (
    <div style={{ overflowWrap: 'anywhere', lineHeight: 1.5 }} title={a.note}>
      <span className="tag">{a.label}</span>
      {aws && <>
        <div style={{ fontWeight: 600 }}>{a.service}{a.services.length > 1 && <span className="dim" style={{ fontWeight: 400 }}> · also {a.services.filter((s) => s !== a.service).join(', ')}</span>}</div>
        <div className="dim" style={{ fontSize: 11 }}>{a.range} · region {a.region ?? 'not published'} · border group {a.network_border_group ?? 'not published'}</div>
      </>}
      {a.family && <div className="dim" style={{ fontSize: 11 }}>IPv{a.family}{a.ipv4_mapped ? ' (IPv4-mapped)' : ''}</div>}
    </div>
  )
}

function Event({ r }: { r: Row }) {
  return (
    <div style={{ lineHeight: 1.5 }}>
      <div title={fmtFull(r.last_seen)}>{fmtTime(r.last_seen)}</div>
      <div className="dim" style={{ fontSize: 11 }}>{pretty(r.last_direction)} · {r.last_protocol || 'protocol n/a'}{r.last_port ? `:${r.last_port}` : ''}</div>
      {(r.protocols.length > 1 || r.ports.length > 1) && <div className="dim" style={{ fontSize: 11 }} title="Most frequent in this selection">{r.protocols.join(', ')} · ports {r.ports.join(', ')}</div>}
    </div>
  )
}

export function AwsAddresses({ search }: { search: string }) {
  const s = useScope(); const { can } = useAuth()
  const [text, setText] = useState(''); const q = useDebounced(text.trim(), 400)
  const [status, setStatus] = useState('aws'); const [role, setRole] = useState(''); const [direction, setDirection] = useState(''); const [flag, setFlag] = useState('')
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(25)
  const [sort, setSort] = useState<{ field: SortField; dir: 'asc' | 'desc' }>({ field: 'events', dir: 'desc' })
  const [busy, setBusy] = useState(false); const [err, setErr] = useState<string | null>(null)
  useEffect(() => setPage(0), [search, q, status, role, direction, flag, pageSize, sort.field, sort.dir, s.sp.toString()]) // eslint-disable-line react-hooks/exhaustive-deps
  const view = { search, q, status, role, direction, flag, sort }
  // This check scans every event in the window, so it does not follow the 15 s live clock: a live window ends at the last 5-minute mark, so the result is reused (here and on the server) instead of re-run every refresh.
  const end = s.custom ? s.scope.to : Math.floor(s.scope.to / BUCKET) * BUCKET, span = s.scope.to - s.scope.from
  const query = useScoped<D>('/api/v4/aws/addresses', { ...view, page, pageSize }, { scopeOverride: { from: s.custom ? s.scope.from : end - span, to: end }, stale: 300_000 })
  const d = query.data?.data
  useEffect(() => { if (d && !d.rows.length && page > 0) setPage(0) }, [d, page])
  const onSort = (f: string) => setSort((c) => (c.field === f ? { field: c.field, dir: c.dir === 'desc' ? 'asc' : 'desc' } : { field: f as SortField, dir: f === 'ip' || f === 'role' || f === 'service' || f === 'region' ? 'asc' : 'desc' }))
  const exportCsv = async () => {
    setBusy(true); setErr(null)
    try { await downloadCsv('/api/v4/flows/export', { scope: s.scope, ...view, format: 'aws' }, 'aws-addresses.csv') } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const cols: Col<Row>[] = [
    { key: 'ip', header: 'IP address', sort: 'ip', width: 170, wrap: true, render: (r) => <div><Ent type="ip" value={r.ip} /><div className="dim" style={{ fontSize: 11 }}>{r.role === 'source' ? 'Source' : 'Destination'} · {fmtInt(r.peers)} {r.role === 'source' ? 'destinations' : 'sources'}</div></div> },
    { key: 'service', header: 'AWS result, service, range, region', sort: 'service', width: 320, wrap: true, render: (r) => <Result a={r.aws} /> },
    { key: 'last_seen', header: 'Latest event (time, direction, protocol:port)', sort: 'last_seen', width: 210, wrap: true, render: (r) => <Event r={r} /> },
    { key: 'host', header: 'Hostname / TLS SNI', width: 190, wrap: true, render: (r) => <div style={{ overflowWrap: 'anywhere', lineHeight: 1.5 }}>{r.hostname ?? <span className="dim">No hostname recorded</span>}<div className="dim" style={{ fontSize: 11 }} title={d?.sni_note}>SNI: not collected</div></div> },
    { key: 'alerts', header: 'Why NDR flagged it', sort: 'alerts', wrap: true, render: (r) => <div style={{ overflowWrap: 'anywhere', lineHeight: 1.5 }}>{r.reason}{r.alerts.length > 0 && <div style={{ marginTop: 3 }}>{r.alerts.map((a) => <span key={a.id} className="tag" style={{ marginRight: 4 }} title={`${a.id} · ${a.status}`}>{pretty(a.category)} · {a.severity}</span>)}</div>}</div> },
    { key: 'events', header: 'Events', sort: 'events', r: true, width: 90, render: (r) => fmtInt(r.events) },
    { key: 'feed', header: 'Feed version / lookup time', width: 190, wrap: true, render: (r) => r.aws.feed
      ? <div className="dim" style={{ fontSize: 11, lineHeight: 1.5 }} title={`syncToken ${r.aws.feed.sync_token}`}>{r.aws.feed.create_date}{r.aws.feed_stale && <b> · stale</b>}<div title={fmtFull(r.aws.looked_up_at)}>{fmtTime(r.aws.looked_up_at)}</div></div>
      : <span className="dim" style={{ fontSize: 11 }}>No feed used</span> },
  ]
  const f = d?.feed
  const filtered = !!(q || role || direction || flag || status !== 'aws' || search)
  return (
    <div className="stack">
      <div className="grid g-kpi">
        <Kpi label="AWS addresses" value={d ? (d.summary.aws_addresses === null ? '—' : `${d.truncated ? '≥ ' : ''}${fmtInt(d.summary.aws_addresses)}`) : '—'} hint="Distinct IPs inside a published AWS range, as source or destination." loading={query.isPending} />
        <Kpi label="Events with an AWS address" value={d ? (d.summary.aws_addresses === null ? '—' : fmtInt(d.summary.aws_events)) : '—'} loading={query.isPending} />
        <Kpi label="Private / reserved / invalid" value={d ? `${fmtInt(d.summary.private)} / ${fmtInt(d.summary.reserved)} / ${fmtInt(d.summary.invalid)}` : '—'} hint="Never checked against AWS public ranges. Listed under their own views, not mixed with AWS matches. An address that is both a source and a destination counts once per role." loading={query.isPending} />
      </div>
      <div className="note">{d?.guidance ?? 'AWS ownership is context for review, not a verdict. AWS hosts benign and abusive services alike. Nothing is allowlisted, blocked or suppressed because of it.'}</div>
      {f && f.state === 'ok' && <div className="note">AWS range feed: <b>{f.label}</b>. createDate {f.create_date} (UTC) · syncToken {f.sync_token} · {fmtInt(f.v4_prefixes)} IPv4 + {fmtInt(f.v6_prefixes)} IPv6 prefixes · last confirmed {f.last_checked_at ? fmtFull(f.last_checked_at) : 'never'}. “Not found in current AWS ranges” means only that the address is not in this feed version; it does not mean the address is safe.</div>}
      {f && f.state === 'stale' && <div className="note warn" role="status">The AWS range feed could not be refreshed recently (last confirmed {f.last_checked_at ? fmtFull(f.last_checked_at) : 'never'}; createDate {f.create_date}). Matches below use that older copy, so recently added AWS ranges may show as “Not found”.{f.last_error ? ` Last error: ${f.last_error}` : ''}</div>}
      {f && (f.state === 'unavailable' || f.state === 'disabled') && <div className="note warn" role="status">{f.state === 'disabled' ? 'AWS range checking is turned off on this server (NDR_AWS_RANGES=off).' : 'No AWS range feed has been loaded yet.'} Public addresses are listed under “All public addresses” as “AWS range data unavailable (not checked)”; this is not a “not found” result.{f.last_error ? ` Last error: ${f.last_error}` : ''}</div>}
      {d?.alerts_hidden && <div className="note warn" role="status">Alert context is hidden: your role does not include alert access, so “Why NDR flagged it” cannot be shown.</div>}
      {d?.truncated && <div className="note warn">Only the {fmtInt(d.max_addresses)} addresses with the most events per role were checked. Narrow the time range or filters to see the rest.</div>}
      <div className="row wrap">
        <div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 9, top: 8, color: 'var(--text-3)' }} /><input className="input" style={{ paddingLeft: 28, width: 320 }} placeholder="Search IP, range, service, region, hostname, alert" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search AWS addresses by IP, range, service, region, hostname or alert" /></div>
        <select className="select roomy" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Which addresses to list">{Object.entries(VIEWS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <select className="select roomy" value={role} onChange={(e) => setRole(e.target.value)} aria-label="Filter by source or destination"><option value="">Source and destination</option><option value="source">Source only</option><option value="destination">Destination only</option></select>
        <select className="select roomy" value={direction} onChange={(e) => setDirection(e.target.value)} aria-label="Filter by direction"><option value="">All directions</option>{DIRS.map((k) => <option key={k} value={k}>{pretty(k)}</option>)}</select>
        <select className="select roomy" value={flag} onChange={(e) => setFlag(e.target.value)} aria-label="Filter by NDR alerts"><option value="">With or without alerts</option><option value="alerted">Referenced by an alert</option><option value="unalerted">No alert</option></select>
        {(text || role || direction || flag || status !== 'aws') && <button className="btn sm ghost" onClick={() => { setText(''); setRole(''); setDirection(''); setFlag(''); setStatus('aws') }}>Clear</button>}
        <div className="grow" />
        {(can('evidence.export') || can('report.export')) && <button className="btn sm" disabled={busy} onClick={() => void exportCsv()} title="Downloads every address matching the time range, filters and searches, with feed version and lookup time. Exports are logged."><Download size={13} />{busy ? 'Preparing…' : 'AWS CSV'}</button>}
        {err && <span style={{ color: 'var(--sev-medium)', fontSize: 12, maxWidth: 420 }} role="alert">{err}</span>}
      </div>
      <Panel flush q={query} footer={<span>Window: {fmtFull(s.from)} → {s.custom ? fmtFull(s.to) : 'now'}; this check refreshes every 5 minutes. Events from ClickHouse; ranges from the AWS feed version shown on each row. TLS SNI is not collected by the firewall log feed.</span>}>
        <Async q={query} rows={8} what="AWS address checks" isEmpty={(x) => x.applicable !== false && !x.rows.length && page === 0}
          empty={<Empty title={filtered ? 'No address matches this search' : 'No AWS addresses in this selection'} hint={f && f.state !== 'ok' && f.state !== 'stale' ? 'The AWS range feed is not loaded, so nothing could be checked. Choose “All public addresses” to see what was not checked.' : 'Widen the time range or remove a filter. Not finding an AWS address does not mean the traffic is safe.'} />}>
          {(x) => x.applicable === false ? <div style={{ padding: 12 }}><NotApplicable what="traffic" /></div> : (
            <>
              <DataTable dense cols={cols} rows={x.rows} rowKey={(r) => `${r.ip}/${r.role}`} sort={sort} onSort={onSort} loading={query.isPending} maxHeight="calc(100vh - 520px)" />
              <Pager page={page} pageSize={pageSize} total={x.matched} hasMore={(page + 1) * pageSize < x.matched} onPage={setPage} busy={query.isPlaceholderData} />
              <div className="pager"><span className="dim">Addresses per page</span><select className="select roomy" value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} aria-label="Addresses per page">{[10, 25, 50, 100].map((n) => <option key={n}>{n}</option>)}</select></div>
            </>)}
        </Async>
      </Panel>
    </div>
  )
}
