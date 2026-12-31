import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, SevBadge, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useScoped } from '@/lib/queries'
import { catLabel } from '@/lib/ml'
import { cap, critTone, type TargetView } from '@/lib/inventory'
import { fmtInt, fmtTime } from '@/lib/format'

interface Target extends TargetView { sessions: number; allowed: number; denied: number; protocols: string[]; actions: string[]; applications: string[]; first_seen: number; last_seen: number; threat: { events: number; signatures: string[]; actions: string[]; max_severity: string } | null }
interface Profile {
  ip: string; totals: { sessions: number; allowed: number; denied: number; ports: number; first_seen: number; last_seen: number }; inventory_configured: boolean; threat_events_available: boolean; targets: Target[]
  summary: { destinations: number; servers_named: number; unresolved_destinations: number; first_target: { name: string | null; published_ip: string; internal_ip: string; first_seen: number } | null; production_servers: number; multi_server: boolean }
  incidents: { id: string; severity: string; original_severity: string; risk_score: number; first_seen: number; last_seen: number; detections: number; categories: string[]; alert: { status: string; risk: any } | null }[]
  ai: { incident_id: string; model: string; finished_at: number; assessment: any; warnings: string[]; disagreement: any }[]; note: string
}

/** Everything one source address did to the network: which servers it reached (in order), on which ports, what the firewall did, the correlated incidents and the stored AI analysis. */
export default function Attacker() {
  const { ip = '' } = useParams(); const nav = useNavigate(); const [q, setQ] = useState(ip)
  const r = useScoped<Profile>('/api/v4/attacker', { ip }, { enabled: !!ip })
  return (
    <div className="page">
      <PageHead title={ip ? <span>Attacker investigation <span className="mono">{ip}</span></span> : 'Attacker investigation'} sub="Search a source address to see every server it reached, in the order it reached them, with the firewall outcome for each." />
      <form className="row" style={{ marginBottom: 12 }} onSubmit={(e) => { e.preventDefault(); if (q.trim()) nav(`/attackers/${encodeURIComponent(q.trim())}${location.search}`) }}>
        <input className="input" style={{ width: 280 }} placeholder="Source IP address" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Source IP address" />
        <button className="btn sm primary" type="submit" disabled={!q.trim()}>Investigate</button>
        {ip && <Link className="btn sm" to={`/ip/${encodeURIComponent(ip)}`}>Full IP profile</Link>}
      </form>
      {!ip ? <Panel><Empty title="Enter a source IP address" hint="Use the Attack Overview to find the sources currently attacking the network." action={<Link className="btn sm" to="/attacks">Attack overview</Link>} /></Panel> : (
        <Async q={r} what="this source" rows={8}>{(d) => <Body d={d} />}</Async>)}
    </div>
  )
}

function Body({ d }: { d: Profile }) {
  const s = d.summary
  const cols: Col<Target>[] = [
    { key: 'first', header: 'First reached', render: (x) => fmtTime(x.first_seen) },
    { key: 'server', header: 'Server', render: (x) => (x.status === 'resolved' ? <span><Link to={`/servers?q=${encodeURIComponent(x.name ?? '')}`}><b>{x.name}</b></Link> <span className={`pill ${critTone(x.criticality) ?? ''}`}>{cap(x.environment)}</span></span> : <span className="dim" title={x.reason}>Unknown</span>) },
    { key: 'pub', header: 'Public address', render: (x) => (x.published_ip ? <Ent type="ip" value={x.published_ip} /> : <span className="dim">—</span>) },
    { key: 'priv', header: 'Private address', render: (x) => <Ent type="ip" value={x.internal_ip} /> },
    { key: 'ports', header: 'Ports / protocol', render: (x) => `${x.ports.join(', ') || '—'} ${x.protocols.join('/')}` },
    { key: 'sessions', header: 'Sessions', r: true, render: (x) => fmtInt(x.sessions) },
    { key: 'fw', header: 'Firewall outcome', render: (x) => <span title={x.actions.join(', ')}>{fmtInt(x.allowed)} allowed · {fmtInt(x.denied)} denied</span> },
    { key: 'threat', header: 'Threat signatures', wrap: true, render: (x) => (x.threat ? <span title={x.threat.signatures.join('; ')}>{fmtInt(x.threat.events)} events <SevBadge s={x.threat.max_severity} /> <span className="dim">{x.threat.actions.join(', ')}</span></span> : <span className="dim">none</span>) },
    { key: 'last', header: 'Last', render: (x) => fmtTime(x.last_seen) },
  ]
  return (
    <div className="stack">
      <div className="grid g-kpi">
        <Kpi label="Destinations reached" value={fmtInt(s.destinations)} sub={<span>{s.servers_named} named server{s.servers_named === 1 ? '' : 's'} · {s.unresolved_destinations} unknown</span>} tone={s.multi_server ? 'warn' : undefined} />
        <Kpi label="Production servers" value={fmtInt(s.production_servers)} tone={s.production_servers ? 'crit' : undefined} />
        <Kpi label="Sessions" value={fmtInt(d.totals.sessions)} sub={<span>{fmtInt(d.totals.allowed)} allowed · {fmtInt(d.totals.denied)} denied</span>} />
        <Kpi label="Ports probed" value={fmtInt(d.totals.ports)} />
        <Kpi label="First target" value={s.first_target ? (s.first_target.name ?? (s.first_target.published_ip || s.first_target.internal_ip)) : '—'} sub={<span>{s.first_target ? fmtTime(s.first_target.first_seen) : ''}</span>} />
      </div>
      {s.multi_server && <div className="note warn" role="note">This source reached {s.servers_named} different servers{s.production_servers ? `, ${s.production_servers} of them in production` : ''}. Activity against several servers is correlated into the incidents below.</div>}
      {!d.inventory_configured && <div className="note warn" role="note">No server inventory has been imported, so destinations cannot be named. <Link to="/servers">Import one</Link>.</div>}
      <Panel flush title="Targets in the order they were first reached" sub="Allowed and denied are firewall outcomes. Neither shows that an attack succeeded or failed.">
        <DataTable dense cols={cols} rows={d.targets} rowKey={(x) => `${x.published_ip}>${x.internal_ip}`} maxHeight={420} empty={<Empty title="This source has no sessions in the selected range" />} />
      </Panel>
      <div className="grid g-2">
        <Panel flush title="Correlated incidents" sub="One incident per episode; repeated events update it rather than creating new ones">
          <DataTable dense cols={[{ key: 'sev', header: 'Severity', render: (x: Profile['incidents'][number]) => <SevBadge s={x.severity} /> }, { key: 'risk', header: 'Risk', r: true, render: (x: Profile['incidents'][number]) => Math.round(x.alert?.risk?.score ?? x.risk_score) },
            { key: 'cat', header: 'Categories', wrap: true, render: (x: Profile['incidents'][number]) => x.categories.slice(0, 3).map(catLabel).join(', ') }, { key: 'last', header: 'Last activity', render: (x: Profile['incidents'][number]) => fmtTime(x.last_seen) },
            { key: 'open', header: '', render: (x: Profile['incidents'][number]) => <Link className="btn sm" to={`/ml/alerts/${x.id}`}>Open</Link> }]} rows={d.incidents} rowKey={(x: Profile['incidents'][number]) => x.id} empty={<Empty title="No incidents for this source" hint="Sessions alone do not create an incident." />} />
        </Panel>
        <Panel title="AI analysis" sub="Advisory. Facts come from the logs; the model's hypotheses are marked as not established.">
          {d.ai.length ? d.ai.map((a) => (
            <div key={a.incident_id} className="stack" style={{ gap: 6, marginBottom: 12 }}>
              <div className="dim">{a.model} · incident <Link to={`/ml/alerts/${a.incident_id}?tab=ai`} className="mono">{a.incident_id.slice(0, 8)}</Link> · {fmtTime(a.finished_at)}</div>
              <div>{a.assessment?.incident_summary}</div>
              {a.assessment?.observed_facts?.length > 0 && <div><b>Observed facts</b><ul>{a.assessment.observed_facts.slice(0, 4).map((f: string, k: number) => <li key={k}>{f}</li>)}</ul></div>}
              {a.assessment?.hypotheses?.length > 0 && <div><b>Hypotheses (not established)</b><ul>{a.assessment.hypotheses.slice(0, 3).map((f: string, k: number) => <li key={k} className="dim">{f}</li>)}</ul></div>}
              {a.warnings.length > 0 && <div className="note warn">Validation warnings: {a.warnings.join('; ')}</div>}
            </div>)) : <div className="dim">No AI analysis is stored for this source's incidents. Detection and alerting do not depend on it.</div>}
        </Panel>
      </div>
      <div className="dim">{d.note}</div>
    </div>
  )
}
