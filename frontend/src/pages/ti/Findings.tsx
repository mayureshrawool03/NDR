import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Async, DataTable, Drawer, Empty, Panel, Pager, SevBadge, type Col } from '@/ui'
import { Ent, useDebounced } from '@/ui/entity'
import { PAGE_CATEGORIES, STATUS_RULE_TONE, STATUS_TEXT, label, useTi } from '@/lib/ti'
import { fmtInt, fmtTime } from '@/lib/format'
import { FindingBody, Pill, TiHead } from './parts'

type Page = keyof typeof PAGE_CATEGORIES
const COPY: Record<Page, { title: string; sub: string; empty: string; rules: string[] }> = {
  matches: { title: 'IOC Matches', sub: 'Firewall sessions whose source or destination is an active imported indicator, and URLs or file names the firewall logged that equal one. Severity follows direction and the firewall action; who owns the address is never an input.', empty: 'No indicator match in the firewall telemetry for these filters.', rules: ['ioc_ip_match', 'ioc_url_match', 'ioc_filename_match'] },
  outbound: { title: 'Suspicious Outbound Traffic', sub: 'Repeated, unusual, new and refused outbound connections from internal hosts, judged against each host\'s own history. Ordinary web, DNS and NTP ports and established patterns are not alerted.', empty: 'No suspicious outbound pattern for these filters.', rules: ['outbound_repeated', 'unusual_port_outbound', 'new_destination_server', 'repeated_denied'] },
  c2: { title: 'Command-and-Control Detection', sub: 'The addendum\'s beaconing logic on firewall flow data (20+ outbound connections to at most two destinations on port 8080 in 10 minutes; 100+ to one is critical). Contact with the C2 infrastructure itself appears under IOC Matches.', empty: 'No beaconing pattern for these filters.', rules: ['c2_beacon_port'] },
  behavior: { title: 'Behavioral Anomalies', sub: 'Volume spikes, abnormal request rates to web and API services, off-list payment-host traffic and hosts with several independent findings. Each rule names its baseline and says when it does not have enough history.', empty: 'No behavioural anomaly for these filters.', rules: ['outbound_volume_spike', 'api_abuse_rate', 'payment_egress', 'payment_endpoint_access', 'multi_indicator_host'] },
}

export default function Findings({ page }: { page: Page }) {
  const c = COPY[page]
  const [f, setF] = useState({ min: 'low', status: 'actionable', q: '', rule: '' }), [pg, setPg] = useState(0), size = 50, [open, setOpen] = useState<number | null>(null)
  const dq = useDebounced(f.q, 350)
  const body = { category: PAGE_CATEGORIES[page], min_severity: f.min === 'informational' ? undefined : f.min, ...(f.status === 'actionable' ? { only_actionable: true } : f.status ? { status: f.status } : {}), q: dq || undefined, rule: f.rule || undefined, limit: size, offset: pg * size }
  const list = useTi<any>('detections', body, { refetchMs: 30_000 })
  const cov = useTi<any>('coverage', {}, { stale: 60_000 })
  const set = (k: string, v: string) => { setF((s) => ({ ...s, [k]: v })); setPg(0) }
  const cols: Col<any>[] = [
    { key: 'sev', header: 'Severity', render: (x) => <SevBadge s={x.severity} /> },
    { key: 'rule', header: 'Detection', render: (x) => <span><b>{label(x.rule)}</b>{x.indicator && <div className="mono dim" style={{ fontSize: 11.5 }}>{x.indicator}</div>}</span> },
    { key: 'host', header: 'Host', render: (x) => (x.host_ip ? <span><Ent type="ip" value={x.host_ip} />{x.host_name && <div className="dim" style={{ fontSize: 11.5 }}>{x.host_name}</div>}</span> : <span className="dim">several / none</span>) },
    { key: 'peer', header: 'Peer', render: (x) => (x.peer_ip ? <Ent type="ip" value={x.peer_ip} /> : '—') },
    { key: 'port', header: 'Port', render: (x) => x.dst_port ?? '—' }, { key: 'dir', header: 'Direction · action', render: (x) => `${x.direction ?? 'n/a'} · ${x.action ?? 'n/a'}` },
    { key: 'n', header: 'Events', r: true, render: (x) => fmtInt(x.events) }, { key: 'last', header: 'Last seen', render: (x) => fmtTime(x.last_seen) },
    { key: 'st', header: 'Status', render: (x) => <Pill tone={x.status === 'open' ? 'bad' : x.status === 'reviewing' ? 'warn' : 'neutral'}>{label(x.status)}</Pill> },
  ]
  const rules = (cov.data?.data.rules ?? []).filter((r: any) => c.rules.includes(r.id))
  return (
    <div className="page">
      <TiHead title={c.title} sub={c.sub} />
      <div className="stack">
        <Panel flush title="Detection status" sub="What ran in the last scan. A rule that could not run says why; it never reports a quiet result it did not measure.">
          <DataTable dense rows={rules} rowKey={(r: any) => r.id} empty={<Empty title="Loading rules" />} cols={[
            { key: 'n', header: 'Rule', render: (r: any) => <span title={r.description}>{r.name}</span> },
            { key: 's', header: 'Last run', render: (r: any) => (!r.enabled ? <Pill>Disabled</Pill> : r.last_run ? <Pill tone={STATUS_RULE_TONE[r.last_run.status]}>{STATUS_TEXT[r.last_run.status] ?? r.last_run.status}</Pill> : <Pill>Not yet run</Pill>) },
            { key: 'd', header: 'Detail', wrap: true, render: (r: any) => <span className="dim">{r.last_run?.detail ?? ''}</span> },
            { key: 't', header: 'Telemetry used', wrap: true, render: (r: any) => <span className="dim">{r.telemetry}</span> }] as Col<any>[]} />
        </Panel>
        <Panel flush title="Findings" sub={list.data ? `${fmtInt(list.data.data.total)} match` : undefined}
          actions={<span className="row wrap">
            <input className="input" style={{ width: 190 }} placeholder="Host, peer, indicator" value={f.q} onChange={(e) => set('q', e.target.value)} aria-label="Search findings" />
            <select className="input" value={f.rule} onChange={(e) => set('rule', e.target.value)} aria-label="Detection"><option value="">All detections</option>{c.rules.map((r) => <option key={r} value={r}>{label(r)}</option>)}</select>
            <select className="input" value={f.min} onChange={(e) => set('min', e.target.value)} aria-label="Minimum severity"><option value="informational">All severities</option><option value="low">Low and above</option><option value="medium">Medium and above</option><option value="high">High and above</option><option value="critical">Critical only</option></select>
            <select className="input" value={f.status} onChange={(e) => set('status', e.target.value)} aria-label="Status"><option value="actionable">Open and reviewing</option><option value="">Any status</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select>
          </span>}>
          <Async q={list} what="findings" rows={6}>{(d) => (
            <>
              <DataTable dense cols={cols} rows={d.rows} rowKey={(x: any) => String(x.id)} onRow={(x: any) => setOpen(x.id)} selected={open != null ? String(open) : null} maxHeight="calc(100vh - 560px)" empty={<Empty title={c.empty} hint="An empty list means nothing matched in the telemetry the NDR has. If the firewall feed is stale (see Threat Intelligence) it does not mean the network is clean." />} />
              <Pager page={pg} pageSize={size} hasMore={(pg + 1) * size < d.total} total={d.total} onPage={setPg} />
            </>)}</Async>
          {open != null && <Detail id={open} onClose={() => setOpen(null)} />}
        </Panel>
        {page === 'c2' && <Unsupported ids={['http_headers', 'http_uris', 'csb1', 'ja3s', 'tls_cert', 'dns_llm', 'panel_html', 'jarm']} />}
        {page === 'behavior' && <Unsupported ids={['txn_validation', 'api_endpoints', 'log_tampering', 'cloud_audit']} />}
      </div>
    </div>
  )
}

function Detail({ id, onClose }: { id: number; onClose: () => void }) {
  const r = useTi<any>('detection', { id })
  return (
    <Drawer title={`Finding #${id}`} onClose={onClose} actions={<Link className="btn sm" to="/ti/safety">Block safety</Link>}>
      <Async q={r} what="the finding" rows={6}>{(d) => <FindingBody d={d} onClose={onClose} />}</Async>
    </Drawer>
  )
}

/** Detections the advisories ask for that the telemetry cannot support, stated plainly. */
export function Unsupported({ ids }: { ids?: string[] }) {
  const cov = useTi<any>('coverage', {}, { stale: 60_000 })
  return (
    <Panel flush title="Not detectable with the current telemetry" sub="The advisories describe these, but they need data this platform does not ingest. They are NOT simulated, and Zeek or Suricata is not deployed.">
      <Async q={cov} what="coverage" rows={2}>{(d) => (
        <DataTable dense rows={ids ? d.unsupported.filter((u: any) => ids.includes(u.id)) : d.unsupported} rowKey={(u: any) => u.id} cols={[
          { key: 'd', header: 'Detection', wrap: true, render: (u: any) => u.detection }, { key: 'a', header: 'Advisory', wrap: true, render: (u: any) => <span className="dim">{u.advisory}</span> }, { key: 'r', header: 'Needs', wrap: true, render: (u: any) => u.requires }, { key: 't', header: 'Today', wrap: true, render: (u: any) => <span className="dim">{u.today}</span> }] as Col<any>[]} />)}</Async>
    </Panel>
  )
}
