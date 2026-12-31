import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, Panel, SevBadge, type Col } from '@/ui'
import { TimeChart, type SeriesDef } from '@/charts'
import { Ent } from '@/ui/entity'
import { useAuth } from '@/lib/auth'
import { useScope } from '@/lib/scope'
import { LEVEL_TONE, label, useTi, useTiPost } from '@/lib/ti'
import { fmtBytes, fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { Act, AiPanel, ErrorNote, Facts, FindingBody, Pill, TiHead } from './parts'

export default function Hosts() {
  const { ip } = useParams(); const nav = useNavigate(); const [v, setV] = useState(ip ?? '')
  const list = useTi<any>('hosts', { limit: 100, min_severity: 'low' }, { refetchMs: 30_000 })
  return (
    <div className="page">
      <TiHead title="Host Investigation" sub="What the firewall telemetry and this module's findings say about one address, with the evidence behind its classification. Firewall logs show sessions only: processes, files, users, cron jobs and persistence are not visible here." />
      <form className="row wrap" style={{ marginBottom: 12 }} onSubmit={(e) => { e.preventDefault(); if (v.trim()) nav(`/ti/hosts/${encodeURIComponent(v.trim())}`) }}>
        <input className="input" style={{ width: 260 }} placeholder="Investigate any address (10.1.2.3)" value={v} onChange={(e) => setV(e.target.value)} aria-label="Host address" />
        <button className="btn sm primary" type="submit" disabled={!v.trim()}>Investigate</button>
      </form>
      {ip ? <HostThreatPanel ip={ip} /> : (
        <Panel flush title="Hosts with open findings" sub="Highest severity first. A host that does not appear here has no open finding above informational: that is not the same as clean (see its page).">
          <Async q={list} what="hosts" rows={5} isEmpty={(d) => !d.rows.length} empty={<Empty title="No host has an open finding" hint="Findings appear here after indicators are imported and a scan has run." />}>{(d) => (
            <DataTable dense rows={d.rows} rowKey={(x: any) => x.host_ip} onRow={(x: any) => nav(`/ti/hosts/${encodeURIComponent(x.host_ip)}`)} cols={[
              { key: 'ip', header: 'Host', render: (x: any) => <span><Ent type="ip" value={x.host_ip} />{x.host_name && <div className="dim" style={{ fontSize: 11.5 }}>{x.host_name}</div>}</span> },
              { key: 'env', header: 'Environment', render: (x: any) => (x.host_env ? `${x.host_env}${x.host_criticality ? ` · ${x.host_criticality}` : ''}` : <span className="dim">not in inventory</span>) },
              { key: 'w', header: 'Worst', render: (x: any) => <SevBadge s={x.worst} /> }, { key: 'f', header: 'Findings', r: true, render: (x: any) => fmtInt(x.findings) }, { key: 'r', header: 'Rule types', r: true, render: (x: any) => fmtInt(x.rules) }, { key: 'i', header: 'Indicators', r: true, render: (x: any) => fmtInt(x.iocs) },
              { key: 'l', header: 'Last seen', render: (x: any) => fmtTime(x.last_seen) }, { key: 's', header: 'Workflow', render: (x: any) => `${label(x.workflow.status)}${x.workflow.assignee ? ` · ${x.workflow.assignee}` : ''}` }] as Col<any>[]} />)}</Async>
        </Panel>)}
    </div>
  )
}

const TL: SeriesDef[] = [
  { key: 'out_allowed', name: 'Outbound allowed', color: (t) => t.allow, stack: 's' }, { key: 'out_denied', name: 'Outbound denied', color: (t) => t.sev.high, stack: 's' },
  { key: 'in_allowed', name: 'Inbound allowed', color: (t) => t.sev.low, stack: 's' }, { key: 'in_denied', name: 'Inbound denied', color: (t) => t.sev.medium, stack: 's' },
]

/** The host threat panel. Also embedded in the existing asset page. */
export function HostThreatPanel({ ip, compact }: { ip: string; compact?: boolean }) {
  const { can } = useAuth(); const { scope, rangeLabel } = useScope()
  const r = useTi<any>('host', { ip, from: scope.from, to: scope.to }, { stale: 20_000 })
  return (
    <Async q={r} what="the host investigation" rows={8}>{(d) => {
      const c = d.classification
      return (
        <div className="stack">
          <div className="callout" style={{ borderLeft: `4px solid var(--sev-${c.level === 'NORMAL' ? 'low' : c.level === 'UNKNOWN' ? 'info' : c.level === 'SUSPICIOUS' ? 'medium' : c.level === 'HIGH_RISK' ? 'high' : 'critical'})` }}>
            <div className="row wrap" style={{ gap: 10 }}><b style={{ fontSize: 16 }}>{c.label.toUpperCase()}</b><Pill tone={LEVEL_TONE[c.level]}>{rangeLabel}</Pill><span className="dim">{ip}{d.inventory.name ? ` · ${d.inventory.name}` : ''}</span></div>
            <div style={{ margin: '4px 0' }}>{c.meaning}</div>
            <b>Evidence</b><ul style={{ margin: '2px 0 0 18px' }}>{c.evidence.map((e: string, i: number) => <li key={i}>{e}</li>)}</ul>
            <div className="dim" style={{ fontSize: 12, marginTop: 6 }}>{c.caveats.join(' ')}</div>
            {c.analyst && <div className="note" style={{ marginTop: 6 }}>Analyst verdict: <b>{label(c.analyst.verdict)}</b> by {c.analyst.by} on {fmtFull(c.analyst.at)}. {c.analyst.basis}</div>}
          </div>
          <div className="grid g-kpi">
            <Kpi label="Firewall events" value={fmtInt(d.telemetry.events)} sub={<span>{fmtInt(d.telemetry.sessions)} sessions</span>} />
            <Kpi label="First / last observed" value={d.telemetry.first_seen ? fmtTime(d.telemetry.first_seen) : 'None'} sub={<span>{d.telemetry.last_seen ? `last ${fmtTime(d.telemetry.last_seen)}` : 'no events in range'}</span>} />
            <Kpi label="Bytes sent / received" value={`${fmtBytes(d.telemetry.bytes_sent)} / ${fmtBytes(d.telemetry.bytes_received)}`} sub={<span>by this address</span>} />
            <Kpi label="Open findings" value={fmtInt(d.findings.filter((f: any) => ['open', 'reviewing'].includes(f.status) && f.role === 'host').length)} sub={<span>{fmtInt(d.volume_anomalies.length)} volume anomaly(ies)</span>} />
            <Kpi label="Inventory" value={d.inventory.name ?? 'Unknown'} sub={<span>{d.inventory.environment ?? 'not in the server inventory'}{d.inventory.criticality ? ` · ${d.inventory.criticality}` : ''}</span>} />
          </div>
          <Panel title="Connection timeline" sub="Sessions per interval, split by direction and the firewall's decision (from the traffic log)">
            {d.activity.timeline.length ? <TimeChart points={d.activity.timeline} series={TL} interval={d.bucket_sec} from={d.range.from} to={d.range.to} height={200} label="Connection timeline" /> : <Empty title="No sessions in this range" hint="This is not proof the host is idle: see the Unknown classification rules above." />}
          </Panel>
          <Panel flush title="Findings involving this address" sub="Where it is the host or the peer">
            <DataTable dense rows={d.findings} rowKey={(x: any) => String(x.id)} empty={<Empty title="No finding in this range" />} cols={[
              { key: 's', header: 'Severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'r', header: 'Detection', render: (x: any) => <span>{label(x.rule)}{x.indicator && <div className="mono dim" style={{ fontSize: 11.5 }}>{x.indicator}</div>}</span> },
              { key: 'role', header: 'Role', render: (x: any) => x.role }, { key: 'peer', header: 'Peer', render: (x: any) => (x.role === 'host' ? (x.peer_ip ? <Ent type="ip" value={x.peer_ip} /> : '—') : (x.host_ip ? <Ent type="ip" value={x.host_ip} /> : '—')) },
              { key: 'p', header: 'Port', render: (x: any) => x.dst_port ?? '—' }, { key: 'da', header: 'Dir · action', render: (x: any) => `${x.direction ?? 'n/a'} · ${x.action ?? 'n/a'}` }, { key: 'e', header: 'Events', r: true, render: (x: any) => fmtInt(x.events) },
              { key: 'st', header: 'Status', render: (x: any) => label(x.status) }, { key: 'l', header: 'Last', render: (x: any) => fmtTime(x.last_seen) }] as Col<any>[]} />
            {d.findings.slice(0, 5).map((x: any) => <FindingDrop key={x.id} id={x.id} summary={`#${x.id} ${label(x.rule)}`} />)}
          </Panel>
          {!compact && (
            <>
              <div className="grid g-2">
                <Panel flush title="Outbound peers" sub="External addresses this host contacted"><PeerTable rows={d.activity.outbound_peers} /></Panel>
                <Panel flush title="Inbound peers" sub="External addresses that contacted this host (translated address included)"><PeerTable rows={d.activity.inbound_peers} /></Panel>
              </div>
              <Panel flush title="Destination ports, protocols and applications" sub="Observed in the traffic log">
                <DataTable dense rows={d.activity.ports} rowKey={(x: any, i) => `${x.side}${x.port}${x.protocol}${i}`} empty={<Empty title="No traffic" />} cols={[
                  { key: 'side', header: 'Side', render: (x: any) => (x.side === 'out' ? 'outbound' : 'inbound') }, { key: 'p', header: 'Port', render: (x: any) => `${x.port}/${x.protocol}` }, { key: 'a', header: 'Applications', render: (x: any) => (x.applications ?? []).join(', ') || '—' },
                  { key: 'n', header: 'Events', r: true, render: (x: any) => fmtInt(x.events) }, { key: 'al', header: 'Allowed', r: true, render: (x: any) => fmtInt(x.allowed) }, { key: 'dn', header: 'Denied', r: true, render: (x: any) => fmtInt(x.events - x.allowed) }] as Col<any>[]} />
              </Panel>
              {d.activity.threat_events.length > 0 && <Panel flush title="Firewall threat events" sub="Signature matches the firewall itself logged (an attempt indicator, not proof of compromise)"><DataTable dense rows={d.activity.threat_events} rowKey={(_x: any, i) => String(i)} cols={[{ key: 't', header: 'Time', render: (x: any) => fmtTime(x.t) }, { key: 'n', header: 'Threat', render: (x: any) => x.threat_name }, { key: 's', header: 'Severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'a', header: 'Action', render: (x: any) => x.action }, { key: 'peer', header: 'Source → destination', render: (x: any) => `${x.src_ip} → ${x.dst_ip}:${x.dst_port}` }] as Col<any>[]} /></Panel>}
              {d.incidents.length > 0 && <Panel flush title="Related incidents"><DataTable dense rows={d.incidents} rowKey={(x: any) => `${x.source}${x.id}`} cols={[{ key: 'id', header: 'Incident', render: (x: any) => (x.source === 'ml' ? <Link to={`/ml/alerts/${encodeURIComponent(x.id)}`}>{x.id}</Link> : <span>{x.id}</span>) }, { key: 'c', header: 'What', render: (x: any) => x.title ?? label(x.category) }, { key: 's', header: 'Severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'st', header: 'Status', render: (x: any) => x.status }] as Col<any>[]} /></Panel>}
              <Panel flush title="Timeline of evidence and analyst actions"><DataTable dense rows={d.timeline_events} rowKey={(x: any, i) => `${x.kind}${x.ref}${i}`} empty={<Empty title="Nothing recorded yet" />} cols={[{ key: 't', header: 'Time', render: (x: any) => fmtTime(x.ts) }, { key: 'k', header: 'Kind', render: (x: any) => label(x.kind) }, { key: 's', header: 'Severity', render: (x: any) => (x.severity ? <SevBadge s={x.severity} /> : '—') }, { key: 'x', header: 'Detail', wrap: true, render: (x: any) => x.text }] as Col<any>[]} /></Panel>
              <div className="callout"><b>Not available for this host</b><ul style={{ margin: '4px 0 0 18px' }}>{d.not_available.map((s: string) => <li key={s}>{s}</li>)}</ul></div>
              <AiPanel kind="host" refId={ip} extra={{ from: scope.from, to: scope.to, ip }} />
              <Workflow ip={ip} d={d} can={can} />
            </>)}
        </div>)
    }}</Async>
  )
}

function FindingDrop({ id, summary }: { id: number; summary: string }) {
  const [open, setOpen] = useState(false)
  const r = useTi<any>('detection', { id }, { enabled: open })
  return <details onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)} style={{ padding: '4px 12px' }}><summary>{summary}: evidence and actions</summary>{open && <Async q={r} what="the finding" rows={3}>{(d) => <FindingBody d={d} />}</Async>}</details>
}

const PeerTable = ({ rows }: { rows: any[] }) => (
  <DataTable dense rows={rows} rowKey={(x: any) => x.peer} empty={<Empty title="None in this range" />} cols={[{ key: 'p', header: 'Address', render: (x: any) => <Ent type="ip" value={x.peer} /> }, { key: 'n', header: 'Events', r: true, render: (x: any) => fmtInt(x.events) }, { key: 'a', header: 'Allowed', r: true, render: (x: any) => fmtInt(x.allowed) },
    { key: 'po', header: 'Ports', render: (x: any) => x.ports.join(', ') }, { key: 'f', header: 'First', render: (x: any) => fmtTime(x.first_seen) }, { key: 'l', header: 'Last', render: (x: any) => fmtTime(x.last_seen) }] as Col<any>[]} />
)

function Workflow({ ip, d, can }: { ip: string; d: any; can: (p: string) => boolean }) {
  const st = useTiPost('host/status'), note = useTiPost('host/note'), ver = useTiPost('host/verdict'), clr = useTiPost('host/verdict/clear')
  const [text, setText] = useState(''), [basis, setBasis] = useState(''), [ev, setEv] = useState<number[]>([]), [kind, setKind] = useState('confirmed_compromise')
  const w = d.workflow, mine = d.findings.filter((f: any) => f.role === 'host')
  return (
    <Panel title="Analyst workflow" sub="Investigation status, notes and the verdict. CONFIRMED COMPROMISE can only come from a verdict recorded here by an authorised analyst, with a written basis and evidence.">
      <Facts rows={[['Status', label(w.status)], ['Assignee', w.assignee ?? 'Unassigned'], ['Verdict', w.verdict === 'none' ? 'None recorded' : `${label(w.verdict)} by ${w.verdict_by}, ${fmtFull(w.verdict_at)}`]]} />
      {can('incident.update') && <div className="row wrap" style={{ margin: '8px 0' }}>{['investigating', 'contained', 'closed', 'new'].filter((s) => s !== w.status).map((s) => <button key={s} className="btn sm" disabled={st.isPending} onClick={() => st.mutate({ ip, status: s })}>Set {label(s)}</button>)}</div>}
      {can('incident.comment') && <div className="row" style={{ margin: '8px 0' }}><input className="input" style={{ flex: 1 }} placeholder="Add an investigation note" value={text} onChange={(e) => setText(e.target.value)} aria-label="Note" /><button className="btn sm" disabled={!text.trim() || note.isPending} onClick={() => note.mutate({ ip, body: text }, { onSuccess: () => setText('') })}>Add note</button></div>}
      {d.notes.length > 0 && <table className="tbl dense" aria-label="Notes"><tbody>{d.notes.slice(0, 20).map((n: any) => <tr key={n.id}><td>{fmtTime(n.ts)}</td><td>{n.author}</td><td className="wrap">{n.body}</td></tr>)}</tbody></table>}
      {can('response.contain') ? (
        <div className="callout" style={{ marginTop: 8 }}><b>Record a verdict</b>
          <div className="row wrap" style={{ marginTop: 6 }}>
            <select className="input" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Verdict"><option value="confirmed_compromise">Confirmed compromise</option><option value="false_positive">False positive</option><option value="benign_activity">Benign activity</option></select>
            <input className="input" style={{ flex: 1, minWidth: 260 }} placeholder="Basis: what evidence establishes this (30+ characters)" value={basis} onChange={(e) => setBasis(e.target.value)} aria-label="Basis" />
          </div>
          {kind === 'confirmed_compromise' && <div className="row wrap" style={{ marginTop: 6 }}><span className="dim">Evidence findings:</span>{mine.length ? mine.map((f: any) => <label key={f.id} className="row" style={{ gap: 3 }}><input type="checkbox" checked={ev.includes(f.id)} onChange={(e) => setEv((s) => (e.target.checked ? [...s, f.id] : s.filter((x) => x !== f.id)))} />#{f.id} {label(f.rule)}</label>) : <span className="dim">no findings on this host to cite</span>}</div>}
          <div className="row wrap" style={{ marginTop: 6 }}>
            <Act primary confirm={kind === 'confirmed_compromise' ? `Record CONFIRMED COMPROMISE for ${ip}? This is a formal verdict, notifies the SOC and is audited.` : undefined} run={() => ver.mutate({ ip, verdict: kind, basis, evidence_ids: ev })} disabled={ver.isPending || basis.trim().length < 30 || (kind === 'confirmed_compromise' && !ev.length)}>Record verdict</Act>
            {w.verdict !== 'none' && <Act confirm="Withdraw the recorded verdict?" run={() => clr.mutate({ ip, reason: basis || 'withdrawn' })} disabled={clr.isPending || basis.trim().length < 10}>Withdraw verdict (reason in the box)</Act>}
          </div>
          <ErrorNote e={ver.error ?? clr.error} />
        </div>) : <div className="dim" style={{ marginTop: 8 }}>Recording a verdict needs the response.contain permission.</div>}
      <ErrorNote e={st.error ?? note.error} />
    </Panel>
  )
}
