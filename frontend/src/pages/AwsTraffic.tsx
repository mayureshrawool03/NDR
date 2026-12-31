// AWS traffic: flows in the selected time range with AWS membership checked on both endpoints, plus a separate ingress-source filter.
// AWS ownership shows where an address is hosted, not whether a request is genuine or authorised. Nothing here allows, blocks or suppresses traffic.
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
import { AwsNonAws } from './AwsNonAws'

interface Look { ip: string; status: string; label: string; range: string | null; service: string | null; services: string[]; region: string | null; network_border_group: string | null; feed: { create_date: string; sync_token: string } | null; feed_stale: boolean; looked_up_at: number }
interface Inv { status: string; name: string | null; hostname: string | null }
interface Row { src_ip: string; dst_ip: string; asset: string; dst_port: number; protocol: string; direction: string; events: number; allowed: number; denied: number; first_seen: number; last_seen: number; last_src_port: number; applications: string[]; src: Look; dst: Look; inventory: Inv | null; ingress: { state: 'confirmed' | 'unknown'; label: string; reason: string; source_class: 'aws' | 'non_aws' | 'unknown' | null } }
interface Cnt { events: number; flows: number }
interface D {
  rows: Row[]; matched: number; truncated: boolean; max_flows: number; applicable?: boolean
  counts: { all: Cnt; to_aws: Cnt; from_aws: Cnt; both: Cnt; neither: Cnt }; aws_addresses: { total: number; truncated: boolean }
  feed: { state: 'ok' | 'stale' | 'unavailable' | 'disabled'; label: string; create_date: string | null; sync_token: string | null; last_checked_at: number | null; last_error: string | null }
  looked_up_at: number; guidance: string; inventory: { restricted: boolean; servers: number }
}
type SortField = 'src_ip' | 'dst_ip' | 'asset' | 'dst_port' | 'events' | 'last_seen'
const BUCKET = 300
const DIRS: { id: string; label: string; key: keyof D['counts']; help: string }[] = [
  { id: 'to_aws', label: 'To AWS IPs', key: 'to_aws', help: 'The destination IP is in a current AWS public range.' },
  { id: 'from_aws', label: 'From AWS IPs', key: 'from_aws', help: 'The source IP is in a current AWS public range.' },
  { id: 'both', label: 'AWS source and destination', key: 'both', help: 'Both IPs are in AWS ranges.' },
  { id: 'neither', label: 'Neither endpoint is AWS', key: 'neither', help: 'Neither IP is in an AWS range (needs the AWS feed, unless both are private or reserved).' },
  { id: 'all', label: 'All traffic', key: 'all', help: 'No AWS filter.' },
]
const flowId = (r: Row) => [r.src_ip, r.dst_ip, r.asset, r.dst_port, r.protocol, r.direction].join('|')

function Ep({ l }: { l: Look }) {
  return (
    <div style={{ overflowWrap: 'anywhere', lineHeight: 1.5 }}>
      <div><Ent type="ip" value={l.ip} /></div><Tag l={l} />
      {l.status === 'aws' && <div className="dim" style={{ fontSize: 11 }}>{l.service}{l.services.length > 1 ? ` (+${l.services.length - 1})` : ''} · {l.region ?? 'no region'} · {l.range}</div>}
    </div>
  )
}

function AwsDirectionTraffic({ search }: { search: string }) {
  const s = useScope(); const { can } = useAuth()
  const [text, setText] = useState(''); const q = useDebounced(text.trim(), 400)
  const [portText, setPortText] = useState(''); const port = useDebounced(portText.trim(), 400)
  const [direction, setDirection] = useState('to_aws'); const [ingress, setIngress] = useState('')
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(25)
  const [sort, setSort] = useState<{ field: SortField; dir: 'asc' | 'desc' }>({ field: 'events', dir: 'desc' })
  const [busy, setBusy] = useState(false); const [err, setErr] = useState<string | null>(null)
  const term = q || search // this tab's own box wins over the page search box; one term is sent
  useEffect(() => { setPage(0) }, [term, port, direction, ingress, pageSize, sort.field, sort.dir, s.sp.toString()]) // eslint-disable-line react-hooks/exhaustive-deps
  const view = { q: term, port, direction, ingress, sort }
  // The analysis scans the whole window, so it does not follow the 15 s live clock: a live window ends at the last 5-minute mark.
  const end = s.custom ? s.scope.to : Math.floor(s.scope.to / BUCKET) * BUCKET, span = s.scope.to - s.scope.from
  const query = useScoped<D>('/api/v4/aws/traffic', { ...view, page, pageSize }, { scopeOverride: { from: s.custom ? s.scope.from : end - span, to: end }, stale: 300_000 })
  const d = query.data?.data
  useEffect(() => { if (d && !d.rows.length && page > 0) setPage(0) }, [d, page])
  const onSort = (f: string) => setSort((c) => (c.field === f ? { field: c.field, dir: c.dir === 'desc' ? 'asc' : 'desc' } : { field: f as SortField, dir: f === 'events' || f === 'last_seen' ? 'desc' : 'asc' }))
  const exportCsv = async (gzip = false) => {
    setBusy(true); setErr(null)
    try { await downloadCsv('/api/v4/flows/export', { scope: s.scope, ...view, format: 'awstraffic', gzip }, gzip ? 'aws-traffic.csv.gz' : 'aws-traffic.csv') } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const cols: Col<Row>[] = [
    { key: 'src_ip', header: 'Source IP : port', sort: 'src_ip', width: 280, wrap: true, render: (r) => <div><Ep l={r.src} /><div className="dim" style={{ fontSize: 11 }}>latest port {r.last_src_port || '—'}</div></div> },
    { key: 'dst_ip', header: 'Destination IP', sort: 'dst_ip', width: 280, wrap: true, render: (r) => <Ep l={r.dst} /> },
    { key: 'asset', header: 'Destination asset : port', sort: 'asset', width: 220, wrap: true, render: (r) => <div style={{ overflowWrap: 'anywhere', lineHeight: 1.5 }}>
      <div style={{ fontWeight: 600 }}>{r.inventory?.name ?? <span className="dim" style={{ fontWeight: 400 }}>{d?.inventory.restricted ? 'Inventory hidden' : 'Not in server inventory'}</span>}</div>
      <div className="dim" style={{ fontSize: 11 }}>{r.asset} : {r.dst_port} {r.protocol}</div></div> },
    { key: 'events', header: 'Events', sort: 'events', r: true, width: 110, render: (r) => <div><b>{fmtInt(r.events)}</b><div className="dim" style={{ fontSize: 11 }}>{fmtInt(r.allowed)} allowed · {fmtInt(r.denied)} denied</div></div> },
    { key: 'last_seen', header: 'First / last seen', sort: 'last_seen', width: 150, render: (r) => <div className="dim" style={{ fontSize: 11.5, lineHeight: 1.5 }}><div title={fmtFull(r.first_seen)}>{fmtTime(r.first_seen)}</div><div title={fmtFull(r.last_seen)}>{fmtTime(r.last_seen)}</div></div> },
    { key: 'dir', header: 'Direction and ingress', width: 230, wrap: true, render: (r) => <div style={{ lineHeight: 1.5 }}>
      <div className="dim" style={{ fontSize: 11.5 }}>{r.direction.replace('_', '-')} (flow records)</div>
      <span className="tag" title={r.ingress.reason}>{r.ingress.label}</span>
      {r.ingress.source_class && <span className="dim" style={{ fontSize: 11 }}> · {r.ingress.source_class === 'aws' ? 'AWS source' : r.ingress.source_class === 'non_aws' ? 'non-AWS source' : 'source unknown'}</span>}</div> },
    { key: 'feed', header: 'Feed and lookup', width: 190, wrap: true, render: (r) => <div className="dim" style={{ fontSize: 11, lineHeight: 1.5 }}>{r.src.feed ? `createDate ${r.src.feed.create_date}${r.src.feed_stale ? ' (stale)' : ''}` : 'No feed used'}<div>looked up {fmtTime(r.src.looked_up_at)}</div></div> },
  ]
  const f = d?.feed
  return (
    <div className="stack">
      <div className="note">{d?.guidance ?? 'AWS ownership is context for review, not a verdict.'} Direction comes from the flow records (zones, then address ranges). “Ingress path unknown” means the records cannot confirm the flow was inbound to a configured server.</div>
      {f && f.state === 'ok' && <div className="note">AWS range feed: <b>{f.label}</b>. createDate {f.create_date} (UTC) · syncToken {f.sync_token} · last confirmed {f.last_checked_at ? fmtFull(f.last_checked_at) : 'never'}. This view refreshes every 5 minutes.</div>}
      {f && f.state === 'stale' && <div className="note warn" role="status">The AWS range feed could not be refreshed recently (createDate {f.create_date}). Newly added AWS ranges may read as “not found”.{f.last_error ? ` Last error: ${f.last_error}` : ''}</div>}
      {f && (f.state === 'unavailable' || f.state === 'disabled') && <div className="note warn" role="status">{f.state === 'disabled' ? 'AWS range checking is turned off on this server.' : 'No AWS range feed is loaded.'} The AWS direction filters cannot be applied; public addresses read “AWS range data unavailable (not checked)”.</div>}
      {d?.aws_addresses.truncated && <div className="note warn">Only the busiest {fmtInt(4000)} of {fmtInt(d.aws_addresses.total)} AWS addresses are used for filtering. Narrow the time range.</div>}
      {d?.truncated && <div className="note warn">Only the {fmtInt(d.max_flows)} busiest flows were analysed. Narrow the time range or filters.</div>}
      {d?.inventory.restricted && <div className="note">Your role cannot read the server inventory, so destination assets are not named and the ingress filter cannot confirm configured servers.</div>}
      {d && !d.inventory.restricted && d.inventory.servers === 0 && <div className="note warn">No server inventory is imported, so no destination is a configured server and every flow reads “Ingress path unknown”.</div>}

      <div className="row wrap" role="group" aria-label="AWS direction">
        {DIRS.map((x) => (
          <button key={x.id} className={`btn sm ${direction === x.id ? 'primary' : ''}`} aria-pressed={direction === x.id} title={x.help} onClick={() => setDirection(x.id)}>
            {x.label}{d ? <span className="dim num"> {fmtInt(d.counts[x.key].flows)}</span> : null}
          </button>))}
      </div>
      <div className="row wrap">
        <div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 9, top: 8, color: 'var(--text-3)' }} /><input className="input" style={{ paddingLeft: 28, width: 380 }} placeholder="Source IP, destination IP, CIDR, service, region, hostname or asset" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search AWS traffic" /></div>
        <label className="dim" style={{ fontSize: 12 }} htmlFor="ing">Firewall ingress source</label>
        <select id="ing" className="select roomy" value={ingress} onChange={(e) => setIngress(e.target.value)} aria-label="Firewall ingress source" title="Applies only to inbound flows to a configured server (server inventory).">
          <option value="">Off (all flows)</option><option value="aws">AWS IPs</option><option value="non_aws">Non-AWS IPs</option><option value="either">Either</option><option value="unknown">Unknown</option>
        </select>
        <input className="input" style={{ width: 150 }} placeholder="Port: 443, 8443" value={portText} onChange={(e) => setPortText(e.target.value)} aria-label="Filter by destination port" title="Destination port. One port or a comma-separated list (up to 10)." inputMode="numeric" />
        {(text || portText || ingress || direction !== 'to_aws') && <button className="btn sm ghost" onClick={() => { setText(''); setPortText(''); setIngress(''); setDirection('to_aws') }}>Reset</button>}
        <div className="grow" />
        <span className="dim" style={{ fontSize: 12 }}>{d ? `${fmtInt(d.matched)} flows match · ${fmtInt(d.counts[(direction as keyof D['counts'])]?.events ?? d.counts.all.events)} events in this AWS filter` : ''}</span>
        {(can('evidence.export') || can('report.export')) && <><button className="btn sm" disabled={busy} onClick={() => void exportCsv()} title="Downloads every flow matching the time range, filters and search, with feed version and lookup time. Exports are logged."><Download size={13} />{busy ? 'Preparing…' : 'Export CSV'}</button>
        <button className="btn sm" disabled={busy} onClick={() => void exportCsv(true)} title="Same file, compressed about 15 times smaller (.csv.gz, opens with any unzip tool). Downloads every flow matching the time range, filters and search, with feed version and lookup time. Exports are logged.">{busy ? '…' : 'Zipped (.gz)'}</button></>}
        {err && <span style={{ color: 'var(--sev-medium)', fontSize: 12, maxWidth: 420 }} role="alert">{err}</span>}
      </div>
      <Panel flush q={query} footer={<span>Window: {fmtFull(s.from)} → {s.custom ? fmtFull(s.to) : 'now'}. One row per source, destination, port, protocol and direction. The AWS filter, ingress filter, search and time range all stay active together.</span>}>
        <Async q={query} rows={8} what="AWS traffic" isEmpty={(x) => x.applicable !== false && !x.rows.length && page === 0}
          empty={<Empty title="No flow matches these filters" hint="Widen the time range, choose another AWS filter, or clear the ingress filter and search." />}>
          {(x) => x.applicable === false ? <div style={{ padding: 12 }}><NotApplicable what="traffic" /></div> : (
            <>
              <DataTable dense cols={cols} rows={x.rows} rowKey={flowId} sort={sort} onSort={onSort} loading={query.isPending} maxHeight="calc(100vh - 480px)" />
              <Pager page={page} pageSize={pageSize} total={x.matched} hasMore={(page + 1) * pageSize < x.matched} onPage={setPage} busy={query.isPlaceholderData} />
              <div className="pager"><span className="dim">Flows per page</span><select className="select roomy" value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} aria-label="Flows per page">{[10, 25, 50, 100].map((n) => <option key={n}>{n}</option>)}</select></div>
            </>)}
        </Async>
      </Panel>
    </div>
  )
}

/** AWS traffic: the AWS direction filters, or the non-AWS IP traffic views (inbound / outbound / unknown). The page search and time range carry across. */
export function AwsTraffic({ search }: { search: string }) {
  const [part, setPart] = useState<'aws' | 'nonaws'>('aws')
  return (
    <div className="stack">
      <div className="row"><Segmented<'aws' | 'nonaws'> value={part} onChange={setPart} items={[{ id: 'aws', label: 'AWS IP traffic', title: 'Flows to, from or between AWS addresses' }, { id: 'nonaws', label: 'Non-AWS IP traffic', title: 'Inbound and outbound flows whose far endpoint is not in the AWS ranges' }]} /></div>
      {part === 'aws' ? <AwsDirectionTraffic search={search} /> : <AwsNonAws search={search} />}
    </div>
  )
}
