import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, SevBadge, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart, type SeriesDef } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useDebounced } from '@/ui/entity'
import { STATUS_LABEL, STATUS_TONE, catLabel } from '@/lib/ml'
import { fmtBytes, fmtFull, fmtInt, fmtTime, show } from '@/lib/format'
import { cap, critTone } from '@/lib/inventory'
import { HostThreatPanel } from './ti/Hosts'
import { useAuth } from '@/lib/auth'

interface Row { server: { name: string; hostname: string; environment: string; criticality: string; role: string } | null; server_unknown_reason: string | null; asset: string; sessions: number; unique_sources: number; denied: number; ports: number; sample_ports: number[]; bytes: number; first_seen: number; last_seen: number; zone: string; open_alerts: number; max_risk: number | null; worst_severity: string | null; repeated_denied_access: boolean }
interface List { rows: Row[]; note: string; not_available: string[] }

export default function Assets() {
  const nav = useNavigate(); const [q, setQ] = useState(''); const dq = useDebounced(q, 350)
  const r = useScoped<List>('/api/v4/assets', { q: dq || undefined, limit: 100 })
  const cols: Col<Row>[] = [
    { key: 'asset', header: 'Asset (internal address)', render: (x) => <Ent type="ip" value={x.asset} /> },
    { key: 'server', header: 'Server (inventory)', render: (x) => (x.server ? <span title={`${x.server.hostname} · ${x.server.role}`}><b>{x.server.name}</b> <span className={`pill ${critTone(x.server.criticality) ?? ''}`}>{cap(x.server.environment)}</span></span> : <span className="dim" title={x.server_unknown_reason ?? ''}>Unknown</span>) },
    { key: 'zone', header: 'Zone', render: (x) => show(x.zone) },
    { key: 'sessions', header: 'Inbound sessions', r: true, render: (x) => fmtInt(x.sessions) },
    { key: 'sources', header: 'Unique sources', r: true, render: (x) => fmtInt(x.unique_sources) },
    { key: 'denied', header: 'Denied', r: true, render: (x) => <span style={{ color: x.repeated_denied_access ? 'var(--sev-high)' : undefined }}>{fmtInt(x.denied)}</span> },
    { key: 'ports', header: 'Ports', r: true, render: (x) => <span title={x.sample_ports.join(', ')}>{fmtInt(x.ports)}</span> },
    { key: 'alerts', header: 'Open alerts', r: true, render: (x) => (x.open_alerts ? <span><b>{x.open_alerts}</b> <SevBadge s={x.worst_severity ?? undefined} /></span> : <span className="dim">0</span>) },
    { key: 'flag', header: '', render: (x) => (x.repeated_denied_access ? <span className="badge high" title="At least 100 denied inbound sessions from at least 2 sources in this window">repeated denied access</span> : null) },
    { key: 'last', header: 'Last seen', render: (x) => fmtTime(x.last_seen) },
  ]
  return (
    <div className="page">
      <PageHead title="Assets" sub="Internal addresses that firewall logs show receiving inbound traffic, ranked by denied access. Server names, environments and criticality come from the server inventory (Servers); an address that is not listed is Unknown." />
      <Panel flush actions={<input className="input" style={{ width: 220 }} placeholder="Search by IP (or its start)" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search assets" />}>
        <Async q={r} what="assets" rows={8}>{(d) => (
          <>
            <DataTable dense cols={cols} rows={d.rows} rowKey={(x) => x.asset} onRow={(x) => nav(`/assets/${encodeURIComponent(x.asset)}${location.search}`)} maxHeight="calc(100vh - 280px)" empty={<Empty title="No inbound traffic to internal assets in this range" />} />
            <div className="dim" style={{ padding: '6px 12px' }}>{d.note}</div>
          </>)}</Async>
      </Panel>
    </div>
  )
}

const TL: SeriesDef[] = [{ key: 'sessions', name: 'Inbound sessions', color: (t) => t.allow, stack: 's' }, { key: 'denied', name: 'Denied', color: (t) => t.sev.medium, type: 'line' }]

export function AssetDetail() {
  const { ip = '' } = useParams(); const { can } = useAuth()
  const r = useScoped<any>('/api/v4/asset', { asset: ip }, { enabled: !!ip })
  return (
    <div className="page">
      <Async q={r} what="this asset" rows={10}>{(d) => {
        const i = d.inbound ?? {}, o = d.outbound ?? {}, t = d.threats ?? {}
        const timeline = (d.timeline?.rows ?? []).map((x: any) => ({ t: Number(x.t), sessions: Number(x.sessions) - Number(x.denied), denied: Number(x.denied) }))
        return (
          <div className="stack">
            <PageHead title={<span className="row" style={{ gap: 10 }}>Asset <span className="mono">{d.asset}</span>{d.alerts.open > 0 && <span className="badge high">{d.alerts.open} open alert{d.alerts.open === 1 ? '' : 's'}</span>}</span>}
              sub={<>Server {d.server?.status === 'resolved' ? <b>{d.server.name} ({cap(d.server.environment)}, {cap(d.server.criticality)} criticality)</b> : <span title={d.server?.reason}>Unknown</span>} · Zone {show(d.zone_inbound ?? d.zone_outbound)} · address-list environment {d.environments.length ? d.environments.join(', ') : 'not configured'} · first seen in retained history {d.history?.first_ever ? fmtFull(d.history.first_ever) : 'not available'} · last seen {d.history?.last_ever ? fmtFull(d.history.last_ever) : 'not available'}</>}
              actions={<span className="row"><Link className="btn sm" to={`/ip/${encodeURIComponent(d.asset)}`}>IP investigation</Link><Link className="btn sm" to={`/ml/baseline/${encodeURIComponent(d.asset)}`}>ML baseline</Link></span>} />
            <div className="grid g-kpi">
              <Kpi label="Inbound sessions" value={fmtInt(i.sessions)} sub={<span>{fmtInt(i.peers)} unique sources</span>} />
              <Kpi label="Denied inbound" value={fmtInt(i.denied)} sub={<span>{fmtInt(i.allowed)} allowed</span>} tone={Number(i.denied) >= 100 ? 'warn' : undefined} />
              <Kpi label="Outbound sessions" value={fmtInt(o.sessions)} sub={<span>{fmtInt(o.peers)} destinations · {fmtInt(o.denied)} denied</span>} />
              <Kpi label="Threat events (as target)" value={fmtInt(t.events)} sub={<span>{fmtInt(t.sources)} sources · {fmtInt(t.signatures)} signatures</span>} tone={Number(t.critical) ? 'crit' : undefined} />
              <Kpi label="Traffic in / out" value={`${fmtBytes(i.bytes)} / ${fmtBytes(o.bytes)}`} sub={<span>in the selected range</span>} />
            </div>
            {can('threat_intel.view') && can('investigation.view') && (
              <Panel title="Threat investigation (CSIRT-Fin)" sub="Classification with its evidence, indicator matches and behavioural findings for this address. Firewall logs only: the server's processes, files and users are not visible here." actions={<Link className="btn sm" to={`/ti/hosts/${encodeURIComponent(d.asset)}`}>Open full investigation</Link>}>
                <HostThreatPanel ip={d.asset} compact />
              </Panel>)}
            <Panel title="Inbound activity" sub="Sessions (allowed) and denied sessions per interval">{timeline.length ? <TimeChart points={timeline} series={TL} interval={d.timeline.interval_sec} from={d.window.from} to={d.window.to} label="Inbound activity" /> : <Empty title="No inbound traffic in this range" />}</Panel>
            <div className="grid g-2">
              <Panel title="Observed services" sub="Destination ports and firewall-identified applications seen inbound. This is what the logs show, not a service inventory." flush>
                <DataTable dense cols={[{ key: 'port', header: 'Port', render: (x: any) => `${x.port}/${x.protocol}` }, { key: 'application', header: 'Application', render: (x: any) => show(x.application) }, { key: 'sessions', header: 'Sessions', r: true, render: (x: any) => fmtInt(x.sessions) }, { key: 'denied', header: 'Denied', r: true, render: (x: any) => fmtInt(x.denied) }, { key: 'sources', header: 'Sources', r: true, render: (x: any) => fmtInt(x.sources) }]} rows={d.services} rowKey={(x: any, k: number) => `${x.port}${x.protocol}${x.application}${k}`} maxHeight={300} empty={<Empty title="No inbound sessions" />} />
              </Panel>
              <Panel title="Who is contacting it" sub="Sources ranked by denied sessions" flush>
                <DataTable dense cols={[{ key: 'src', header: 'Source', render: (x: any) => <Ent type="ip" value={x.src} /> }, { key: 'location', header: 'Location', render: (x: any) => show(x.location) }, { key: 'sessions', header: 'Sessions', r: true, render: (x: any) => fmtInt(x.sessions) }, { key: 'denied', header: 'Denied', r: true, render: (x: any) => fmtInt(x.denied) }, { key: 'ports', header: 'Ports', r: true, render: (x: any) => fmtInt(x.ports) }, { key: 'last', header: 'Last', render: (x: any) => fmtTime(x.last_seen) }]} rows={d.top_sources} rowKey={(x: any) => x.src} maxHeight={300} empty={<Empty title="No sources" />} />
              </Panel>
            </div>
            <div className="grid g-2">
              <Panel title="Firewall threat signatures against it" sub="An attempt indicator; it does not show compromise" flush>
                <DataTable dense cols={[{ key: 'name', header: 'Signature', wrap: true }, { key: 'severity', header: 'Severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'action', header: 'Action' }, { key: 'events', header: 'Events', r: true, render: (x: any) => fmtInt(x.events) }, { key: 'sources', header: 'Sources', r: true, render: (x: any) => fmtInt(x.sources) }]} rows={d.threat_signatures} rowKey={(x: any) => x.name} maxHeight={260} empty={<Empty title="No threat events against this asset" />} />
              </Panel>
              <Panel title="Outbound ports used by it" flush>
                <DataTable dense cols={[{ key: 'port', header: 'Port' }, { key: 'application', header: 'Application', render: (x: any) => show(x.application) }, { key: 'sessions', header: 'Sessions', r: true, render: (x: any) => fmtInt(x.sessions) }, { key: 'denied', header: 'Denied', r: true, render: (x: any) => fmtInt(x.denied) }]} rows={d.outbound_ports} rowKey={(x: any, k: number) => `${x.port}${x.application}${k}`} maxHeight={260} empty={<Empty title="No outbound sessions" />} />
              </Panel>
            </div>
            <Panel title="Alerts and incidents for this asset" flush>
              <DataTable dense cols={[{ key: 'severity', header: 'Severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'risk', header: 'Risk', r: true, render: (x: any) => Math.round(x.risk) }, { key: 'category', header: 'Category', render: (x: any) => catLabel(x.category) }, { key: 'status', header: 'Status', render: (x: any) => <span className={`badge ${STATUS_TONE[x.status] ?? 'neutral'}`}>{STATUS_LABEL[x.status] ?? x.status}</span> }, { key: 'assignee', header: 'Owner', render: (x: any) => x.assignee ?? <span className="dim">unassigned</span> }, { key: 'last', header: 'Last seen', render: (x: any) => fmtTime(x.last_seen) }]}
                rows={d.alerts.rows} rowKey={(x: any) => x.id} onRow={(x: any) => (location.href = `/ml/alerts/${x.id}`)} maxHeight={300} empty={<Empty title="No alerts for this asset" hint="No detection has been raised for it in the retained alert history." />} />
            </Panel>
            <Panel title="Historical risk (30 days)" sub="Highest alert risk per day. Missing days mean no alert was raised, not that risk was zero.">
              {d.risk_30d.length ? <table className="tbl dense"><thead><tr><th>Day (IST)</th><th className="r">Alerts</th><th className="r">Highest risk</th></tr></thead><tbody>{d.risk_30d.map((x: any) => <tr key={x.day}><td>{new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date(Number(x.day) * 1000))}</td><td className="r">{fmtInt(x.alerts)}</td><td className="r">{Math.round(x.max_risk)}</td></tr>)}</tbody></table> : <div className="dim">No alert history for this asset.</div>}
            </Panel>
            <div className="note"><b>Telemetry behind this page:</b> {d.telemetry.available.join(', ')}.<br /><b>Not available:</b> {d.telemetry.not_available.join('; ')}. {d.note}</div>
          </div>)
      }}</Async>
    </div>
  )
}
