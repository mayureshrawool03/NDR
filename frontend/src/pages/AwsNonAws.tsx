// Non-AWS IP traffic: confirmed inbound / confirmed outbound flows whose far endpoint is not in the AWS ranges, plus "Unknown" for flows the NDR cannot place.
// "Non-AWS" only means the address is outside the AWS ranges (or private, reserved, invalid): it is not a verdict that the traffic is malicious or safe.
// Nothing here allows, blocks or suppresses traffic.
import { useEffect, useState } from 'react'
import { Download, Search } from 'lucide-react'
import { Async, DataTable, Empty, Pager, Panel, Segmented, type Col } from '@/ui'
import { Ent, useDebounced } from '@/ui/entity'
import { downloadCsv } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { NotApplicable } from './shared'
import { Tag } from './awsLabels'

type Mode = 'inbound' | 'outbound' | 'unknown'
interface NonAws { view: Mode | null; endpoint: 'source' | 'destination' | null; ip: string | null; ip_class: 'public' | 'private' | 'reserved' | 'invalid' | null; asset: string | null; asset_name: string | null; reason: string }
interface Row { src_ip: string; dst_ip: string; asset: string; dst_port: number; protocol: string; direction: string; events: number; allowed: number; denied: number; first_seen: number; last_seen: number; non_aws: NonAws; inventory: { name: string | null } | null; src: { status: string; label: string }; dst: { status: string; label: string } }
interface D {
  rows: Row[]; matched: number; truncated: boolean; max_flows: number; applicable?: boolean; nonaws: Mode | null
  feed: { state: 'ok' | 'stale' | 'unavailable' | 'disabled'; label: string; create_date: string | null; sync_token: string | null; last_error: string | null }
  guidance: string; inventory: { restricted: boolean; servers: number }
}
type SortField = 'src_ip' | 'dst_ip' | 'asset' | 'dst_port' | 'events' | 'last_seen'
const BUCKET = 300
const MODES: { id: Mode; label: string; help: string }[] = [
  { id: 'inbound', label: 'Inbound — non-AWS source', help: 'Inbound by the flow records to a configured asset, and the source IP is not in a current AWS range.' },
  { id: 'outbound', label: 'Outbound — non-AWS destination', help: 'Outbound by the flow records from a configured asset, and the destination IP is not in a current AWS range.' },
  { id: 'unknown', label: 'Unknown', help: 'Direction, or whether the flow reached or left a configured asset, cannot be confirmed. Never counted as inbound or outbound.' },
]
const CLASS_WORD = { public: 'Public', private: 'Private', reserved: 'Reserved', invalid: 'Invalid' } as const
const flowId = (r: Row) => [r.src_ip, r.dst_ip, r.asset, r.dst_port, r.protocol, r.direction].join('|')

export function AwsNonAws({ search }: { search: string }) {
  const s = useScope(); const { can } = useAuth()
  const [mode, setMode] = useState<Mode>('inbound')
  const [text, setText] = useState(''); const q = useDebounced(text.trim(), 400)
  const [portText, setPortText] = useState(''); const port = useDebounced(portText.trim(), 400)
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(25)
  const [sort, setSort] = useState<{ field: SortField; dir: 'asc' | 'desc' }>({ field: 'events', dir: 'desc' })
  const [busy, setBusy] = useState(false); const [err, setErr] = useState<string | null>(null)
  const term = q || search // the same search applies in all three views; switching view keeps it, and the time range
  useEffect(() => { setPage(0) }, [term, port, mode, pageSize, sort.field, sort.dir, s.sp.toString()]) // eslint-disable-line react-hooks/exhaustive-deps
  const view = { q: term, port, nonaws: mode, sort }
  // Scans the whole window, so it does not follow the 15 s live clock: a live window ends at the last 5-minute mark.
  const end = s.custom ? s.scope.to : Math.floor(s.scope.to / BUCKET) * BUCKET, span = s.scope.to - s.scope.from
  const query = useScoped<D>('/api/v4/aws/traffic', { ...view, page, pageSize }, { scopeOverride: { from: s.custom ? s.scope.from : end - span, to: end }, stale: 300_000 })
  const d = query.data?.data
  useEffect(() => { if (d && !d.rows.length && page > 0) setPage(0) }, [d, page])
  const onSort = (f: string) => setSort((c) => (c.field === f ? { field: c.field, dir: c.dir === 'desc' ? 'asc' : 'desc' } : { field: f as SortField, dir: f === 'events' || f === 'last_seen' ? 'desc' : 'asc' }))
  const exportCsv = async (gzip = false) => {
    setBusy(true); setErr(null)
    try { await downloadCsv('/api/v4/flows/export', { scope: s.scope, ...view, format: 'awstraffic', gzip }, `non-aws-${mode}.csv${gzip ? '.gz' : ''}`) } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const cols: Col<Row>[] = [
    { key: 'src_ip', header: 'Source IP', sort: 'src_ip', width: 200, wrap: true, render: (r) => <div><Ent type="ip" value={r.src_ip} /><Tag l={r.src} /></div> },
    { key: 'dst_ip', header: 'Destination IP', sort: 'dst_ip', width: 200, wrap: true, render: (r) => <div><Ent type="ip" value={r.dst_ip} /><Tag l={r.dst} /></div> },
    { key: 'nonaws', header: 'Non-AWS IP', width: 170, wrap: true, render: (r) => r.non_aws.ip ? <div style={{ lineHeight: 1.5 }}><span className="tag">{r.non_aws.ip_class ? CLASS_WORD[r.non_aws.ip_class] : '—'}</span><div className="dim" style={{ fontSize: 11 }}>{r.non_aws.endpoint} · {r.non_aws.ip}</div></div> : <span className="dim">—</span> },
    { key: 'dir', header: 'Direction', width: 200, wrap: true, render: (r) => <div style={{ lineHeight: 1.5 }}><span className="tag" title={r.non_aws.reason}>{r.non_aws.view === 'unknown' ? 'Unknown' : r.non_aws.view === 'inbound' ? 'Inbound' : 'Outbound'}</span><div className="dim" style={{ fontSize: 11 }}>flow records: {r.direction.replace('_', '-')}</div></div> },
    { key: 'asset', header: 'Configured asset : port', sort: 'asset', width: 230, wrap: true, render: (r) => r.non_aws.asset ? <div style={{ overflowWrap: 'anywhere', lineHeight: 1.5 }}><div style={{ fontWeight: 600 }}>{r.non_aws.asset_name ?? <span className="dim" style={{ fontWeight: 400 }}>{d?.inventory.restricted ? 'Inventory hidden' : 'Unnamed in inventory'}</span>}</div><div className="dim" style={{ fontSize: 11 }}>{r.non_aws.asset}{r.non_aws.view === 'inbound' ? ` : ${r.dst_port} ${r.protocol}` : ` → port ${r.dst_port} ${r.protocol}`}</div></div> : <div className="dim" style={{ fontSize: 11.5, lineHeight: 1.5 }}>Not confirmed<div>port {r.dst_port} {r.protocol}</div></div> },
    { key: 'events', header: 'Events', sort: 'events', r: true, width: 110, render: (r) => <div><b>{fmtInt(r.events)}</b><div className="dim" style={{ fontSize: 11 }}>{fmtInt(r.allowed)} allowed · {fmtInt(r.denied)} denied</div></div> },
    { key: 'last_seen', header: 'First / last seen', sort: 'last_seen', width: 150, render: (r) => <div className="dim" style={{ fontSize: 11.5, lineHeight: 1.5 }}><div title={fmtFull(r.first_seen)}>{fmtTime(r.first_seen)}</div><div title={fmtFull(r.last_seen)}>{fmtTime(r.last_seen)}</div></div> },
    ...(mode === 'unknown' ? [{ key: 'why', header: 'Why unknown', width: 280, wrap: true, render: (r: Row) => <span className="dim" style={{ fontSize: 11.5 }}>{r.non_aws.reason}</span> } as Col<Row>] : []),
  ]
  const f = d?.feed, help = MODES.find((m) => m.id === mode)!.help
  return (
    <div className="stack">
      <div className="note">“Non-AWS” only means the address is not in a current AWS range (or is private, reserved or invalid). It is not a verdict that the traffic is malicious or safe, and nothing is allowed, blocked or suppressed because of it. Direction comes from the flow records and the configured assets (server inventory), never from AWS ownership.</div>
      {f && f.state === 'ok' && <div className="note">AWS range feed: <b>{f.label}</b>. createDate {f.create_date} (UTC) · syncToken {f.sync_token}. This view refreshes every 5 minutes.</div>}
      {f && f.state === 'stale' && <div className="note warn" role="status">The AWS range feed could not be refreshed recently (createDate {f.create_date}). Newly added AWS ranges may read as non-AWS.{f.last_error ? ` Last error: ${f.last_error}` : ''}</div>}
      {f && (f.state === 'unavailable' || f.state === 'disabled') && <div className="note warn" role="status">No AWS range data is available, so public addresses cannot be called non-AWS: those flows are Unknown. Private, reserved and invalid addresses are still shown.</div>}
      {d?.inventory.restricted && <div className="note">Your role cannot read the server inventory, so configured assets cannot be confirmed: flows appear under Unknown.</div>}
      {d && !d.inventory.restricted && d.inventory.servers === 0 && <div className="note warn">No server inventory is imported, so no asset is configured: nothing can be confirmed inbound or outbound and flows appear under Unknown.</div>}
      {d?.truncated && <div className="note warn">Only the {fmtInt(d.max_flows)} busiest matching flows were analysed. Narrow the time range or search.</div>}
      <div className="row wrap">
        <Segmented<Mode> value={mode} onChange={setMode} items={MODES.map((m) => ({ id: m.id, label: m.label, title: m.help }))} />
        <div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 9, top: 8, color: 'var(--text-3)' }} /><input className="input" style={{ paddingLeft: 28, width: 360 }} placeholder="Source IP, destination IP, CIDR, hostname or asset" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search non-AWS traffic" /></div>
        <input className="input" style={{ width: 150 }} placeholder="Port: 443, 8443" value={portText} onChange={(e) => setPortText(e.target.value)} aria-label="Filter by destination port" title="Destination port. One port or a comma-separated list (up to 10)." inputMode="numeric" />
        <div className="grow" />
        <span className="dim" style={{ fontSize: 12 }} title={help}>{d ? `${fmtInt(d.matched)} ${mode} flows` : ''}</span>
        {(can('evidence.export') || can('report.export')) && <><button className="btn sm" disabled={busy} onClick={() => void exportCsv()} title="Downloads every flow in this view for the time range and search, with feed version and lookup time. Exports are logged."><Download size={13} />{busy ? 'Preparing…' : 'Export CSV'}</button>
        <button className="btn sm" disabled={busy} onClick={() => void exportCsv(true)} title="Same file, compressed about 15 times smaller (.csv.gz, opens with any unzip tool). Downloads every flow in this view for the time range and search, with feed version and lookup time. Exports are logged.">{busy ? '…' : 'Zipped (.gz)'}</button></>}
        {err && <span style={{ color: 'var(--sev-medium)', fontSize: 12, maxWidth: 420 }} role="alert">{err}</span>}
      </div>
      <div className="dim" style={{ fontSize: 12 }}>{help}</div>
      <Panel flush q={query} footer={<span>Window: {fmtFull(s.from)} → {s.custom ? fmtFull(s.to) : 'now'}. One row per source, destination, port, protocol and direction. The time range and search stay active when you switch view.</span>}>
        <Async q={query} rows={8} what="non-AWS traffic" isEmpty={(x) => x.applicable !== false && !x.rows.length && page === 0}
          empty={<Empty title={`No ${mode} flows`} hint="Widen the time range or clear the search. Confirmed flows need a server inventory that names your configured assets." />}>
          {(x) => x.applicable === false ? <div style={{ padding: 12 }}><NotApplicable what="traffic" /></div> : (
            <>
              <DataTable dense cols={cols} rows={x.rows} rowKey={flowId} sort={sort} onSort={onSort} loading={query.isPending} maxHeight="calc(100vh - 460px)" />
              <Pager page={page} pageSize={pageSize} total={x.matched} hasMore={(page + 1) * pageSize < x.matched} onPage={setPage} busy={query.isPlaceholderData} />
              <div className="pager"><span className="dim">Flows per page</span><select className="select roomy" value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} aria-label="Flows per page">{[10, 25, 50, 100].map((n) => <option key={n}>{n}</option>)}</select></div>
            </>)}
        </Async>
      </Panel>
    </div>
  )
}
