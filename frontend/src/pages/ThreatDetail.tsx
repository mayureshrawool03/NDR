import { useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowLeft } from 'lucide-react'
import { ActionBadge, Async, DataTable, Empty, Kpi, PageHead, Panel, SevBadge, Tabs, Tag, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart } from '@/charts'
import { useApi } from '@/lib/queries'
import { fmtBytes, fmtFull, fmtInt, fmtTime, NA } from '@/lib/format'
import { useApi as useIncApi } from '@/lib/queries'
import { colsFor, CountryCell, evParam, threatLinkParams, useOpenEvent, type Row } from './events'

interface Detail {
  event: { fields: { id: string; label: string; group: string; value: any }[]; other: Record<string, any>; raw: string }
  evidence: { correlated_session: Row[]; correlation_rule: string; host_pair_buckets: { t: number; events: number; denied: number; bytes: number }[]; host_pair_rows: Row[]; source_ports_around: any[]; same_signature: any; same_signature_rows: Row[]; other_threats: Row[] }
  context: { src: any; dst: any; rule: string; application: string; protocol: string; action: string }
  suggested: { title: string; kind: 'traffic' | 'threat'; around: number; span: number; filters: Record<string, any> }[]
}
const FILTER_KEY: Record<string, string> = { src_ip: 'src', dst_ip: 'dst', dst_port: 'dport', outcome: 'out', threat_id: 'tid', ip: 'ip' }

export default function ThreatDetail() {
  const [sp] = useSearchParams(); const nav = useNavigate(); const open = useOpenEvent()
  const ref = useMemo(() => ({ kind: 'threat', event_time: Number(sp.get('time')), sequence_number: sp.get('seq') ?? '', serial_number: sp.get('serial') ?? '', session_id: sp.get('tsid') ?? '', src_ip: sp.get('tsrc') ?? '', dst_ip: sp.get('tdst') ?? '' }), [sp])
  const q = useApi<Detail>('/api/v4/threats/detail', ref, { stale: 120_000, enabled: ref.event_time > 0 })
  const [tab, setTab] = useState<'evidence' | 'timeline' | 'raw'>('evidence')
  const f = (id: string) => q.data?.data.event.fields.find((x) => x.id === id)?.value
  const back = () => (history.length > 1 ? nav(-1) : nav('/threats'))

  const trafficCols = colsFor('traffic', ['event_time', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'application', 'action', 'rule', 'bytes', 'session_end_reason'])
  const threatCols = colsFor('threat', ['event_time', 'severity', 'threat_name', 'src_ip', 'dst_ip', 'dst_port', 'action'])

  const go = (s: Detail['suggested'][number]) => {
    const n = new URLSearchParams({ r: 'c', from: String(s.around - s.span), to: String(s.around + s.span) })
    for (const [k, v] of Object.entries(s.filters)) n.set(FILTER_KEY[k] ?? k, String(v))
    nav(`${s.kind === 'traffic' ? '/live' : '/threats'}?${n}`)
  }
  return (
    <div className="page">
      <PageHead title={<><button className="btn sm ghost icon" onClick={back} aria-label="Back"><ArrowLeft size={15} /></button> Threat investigation</>} sub={ref.event_time ? `Event at ${fmtFull(ref.event_time)}` : 'Missing event reference'} />
      {!ref.event_time && <Empty title="No event selected" hint={<>Open a threat from the <Link to="/threats">Threat Center</Link>.</>} />}
      <Async q={q} what="this threat" rows={10}>{(d, reply) => {
        const e = d.evidence, c = d.context
        const act = String(f('action') ?? '')
        const session = e.correlated_session[0]
        return (
          <div className="stack">
            <CorrelatedIncident ip={c.src.ip} />
            <Panel>
              <div className="row wrap" style={{ gap: 10, marginBottom: 6 }}><SevBadge s={f('severity')} /><ActionBadge a={act} kind="threat" /><Tag kind="evidence">Firewall detection</Tag><span className="dim">{f('log_subtype')} · {f('threat_category') || 'no category'}</span></div>
              <h2 style={{ fontSize: 18, lineHeight: 1.3, marginBottom: 10 }}>{f('threat_name') || NA}</h2>
              <div className="grid g-3" style={{ gap: 10 }}>
                <div><div className="dim" style={{ fontSize: 11 }}>SOURCE</div><div><Ent type="ip" value={c.src.ip} />{c.src.port ? <span className="dim mono">:{c.src.port}</span> : null}</div><div className="muted">{c.src.country} <span className="dim">({c.src.kind === 'internal' ? 'internal address' : 'firewall GeoIP'})</span></div><div className="dim">zone {c.src.zone || NA}</div></div>
                <div><div className="dim" style={{ fontSize: 11 }}>DESTINATION</div><div><Ent type="ip" value={c.dst.ip} /><span className="dim mono">:{c.dst.port}</span></div><div className="muted">{c.dst.country}</div><div className="dim">zone {c.dst.zone || NA}{c.dst.nat_ip && c.dst.nat_ip !== '0.0.0.0' ? ` · NAT → ${c.dst.nat_ip}:${c.dst.nat_port}` : ''}</div></div>
                <div><div className="dim" style={{ fontSize: 11 }}>POLICY</div><div>Rule <Ent type="rule" value={c.rule} mono={false} /></div><div>App <Ent type="application" value={c.application} mono={false} /> · {c.protocol}</div><div className="dim">Signature ID {f('threat_id') || NA} · content {f('content_version') || NA}</div></div>
              </div>
            </Panel>

            <div className="grid g-kpi">
              <Kpi label="Same signature (±7 days)" value={fmtInt(e.same_signature?.events)} sub={<span>{fmtInt(e.same_signature?.sources)} sources · {fmtInt(e.same_signature?.targets)} targets</span>} />
              <Kpi label="Other threats on these IPs" value={fmtInt(e.other_threats.length)} sub={<span>±7 days, shows up to 20</span>} />
              <Kpi label="Correlated traffic session" value={session ? 'Found' : 'None'} sub={<span>{session ? `${fmtBytes(session.bytes)} · ${session.session_end_reason || 'end reason n/a'}` : 'not in retained logs'}</span>} />
              <Kpi label="Host-pair traffic (±30 min)" value={fmtInt(e.host_pair_buckets.reduce((a, b) => a + b.events, 0))} sub={<span>{fmtInt(e.host_pair_buckets.reduce((a, b) => a + b.denied, 0))} denied</span>} />
            </div>

            <div className="note"><Tag kind="evidence">Observed</Tag> items below are log lines. <Tag kind="inferred">Inferred</Tag> items are conclusions drawn from them and may be wrong. This console does not know whether the attack succeeded, was contained, or was resolved.</div>

            <Tabs value={tab} onChange={setTab} items={[{ id: 'evidence', label: 'Evidence' }, { id: 'timeline', label: 'Timeline' }, { id: 'raw', label: 'All fields & raw log' }]} />
            {tab === 'evidence' && (
              <>
                <div className="grid g-main">
                  <Panel title="Traffic between the two hosts, 30 minutes either side" sub={<><Tag kind="evidence">Observed</Tag> one-minute buckets, either direction</>}>
                    {e.host_pair_buckets.length ? <TimeChart points={e.host_pair_buckets} series={[{ key: 'events', name: 'Events', color: (t) => t.allow, stack: 's' }, { key: 'denied', name: 'of which denied', color: (t) => t.sev.medium }]} interval={60} from={ref.event_time - 1800} to={ref.event_time + 1800} height={200} label="Host pair traffic around the threat" /> : <Empty title="No traffic between these two hosts in ±30 minutes" hint="Traffic logs are written when a session ends, and the pair may use other addresses after NAT." />}
                    <div className="dim" style={{ fontSize: 11.5 }}>Event time: {fmtTime(ref.event_time)} (centre of the chart).</div>
                  </Panel>
                  <Panel title="Inference" sub={<Tag kind="inferred">Inferred</Tag>}>
                    <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 6 }}>
                      <li>{act === 'alert' ? 'The firewall logged this as an alert only; no enforcement action is recorded in this log line.' : `The firewall recorded the action “${act}” on this session. Whether that stopped the attempt is not proven by the logs.`}</li>
                      {session ? <li>The matching traffic log ended with “{session.session_end_reason || 'unknown'}” after {fmtBytes(session.bytes)}.</li> : <li>No matching traffic log was found yet. It may be written later, or the session may have been reset before logging.</li>}
                      {e.same_signature?.events > 1 && <li>The same signature fired {fmtInt(e.same_signature.events)} times from {fmtInt(e.same_signature.sources)} source(s) within ±7 days. Repetition indicates scanning or automated attempts, not necessarily success.</li>}
                      <li>Country is the firewall’s GeoIP at log time. It does not identify the person or organisation behind the address.</li>
                    </ul>
                  </Panel>
                </div>
                <Panel title="Correlated traffic session" sub={<><Tag kind="evidence">Observed</Tag> {e.correlation_rule}</>} flush>
                  {e.correlated_session.length ? <DataTable dense cols={trafficCols} rows={e.correlated_session} rowKey={(r, i) => evParam('traffic', r) + i} onRow={(r) => open('traffic', r)} /> : <Empty title="No correlated session" hint="No traffic log with the same session identifiers has been stored." />}
                </Panel>
                <div className="grid g-2">
                  <Panel title="Same signature" sub={`Most recent ${e.same_signature_rows.length} of ${fmtInt(e.same_signature?.events)}`} flush><DataTable dense cols={threatCols} rows={e.same_signature_rows} rowKey={(r, i) => evParam('threat', r) + i} onRow={(r) => nav(`/threats/detail?${new URLSearchParams(threatLinkParams(r))}`)} maxHeight={320} /></Panel>
                  <Panel title="Other threats involving these IPs" flush>{e.other_threats.length ? <DataTable dense cols={threatCols} rows={e.other_threats} rowKey={(r, i) => evParam('threat', r) + i} onRow={(r) => nav(`/threats/detail?${new URLSearchParams(threatLinkParams(r))}`)} maxHeight={320} /> : <Empty title="No other threat events" />}</Panel>
                </div>
                <div className="grid g-2">
                  <Panel title="What the source did in the hour around the event" sub="By destination port" flush>
                    <DataTable dense cols={[{ key: 'port', header: 'Port', render: (r: any) => <Ent type="port" value={r.port} /> }, { key: 'protocol', header: 'Proto', render: (r: any) => r.protocol }, { key: 'apps', header: 'Applications', render: (r: any) => (r.apps as string[]).join(', ') }, { key: 'events', header: 'Events', r: true, render: (r: any) => fmtInt(r.events) }, { key: 'denied', header: 'Denied', r: true, render: (r: any) => fmtInt(r.denied) }, { key: 'targets', header: 'Targets', r: true, render: (r: any) => fmtInt(r.targets) }]} rows={e.source_ports_around} rowKey={(r: any) => String(r.port)} empty={<Empty title="The source has no other traffic in this window" />} />
                  </Panel>
                  <Panel title="Host-pair log lines" sub="Up to 100, oldest first" flush><DataTable dense cols={trafficCols.slice(0, 9)} rows={e.host_pair_rows} rowKey={(r, i) => evParam('traffic', r) + i} onRow={(r) => open('traffic', r)} maxHeight={320} empty={<Empty title="None" />} /></Panel>
                </div>
                <Panel title="Suggested investigative queries" sub={<Tag kind="inferred">Suggestions</Tag>}>
                  <div className="row wrap">{d.suggested.map((s) => <button key={s.title} className="btn" onClick={() => go(s)}>{s.title}</button>)}</div>
                </Panel>
              </>
            )}
            {tab === 'timeline' && <Timeline d={d} ref={ref} />}
            {tab === 'raw' && (
              <div className="grid g-side">
                <Panel title="All stored fields" flush><div style={{ padding: '0 12px 12px' }}><div className="kv">{d.event.fields.filter((x) => x.id !== 'raw_message').map((x) => <div key={x.id} style={{ display: 'contents' }}><div className="k">{x.label}</div><div className="v">{x.value === '' || x.value == null ? <span className="dim">{NA}</span> : String(x.value)}<span className="col">{x.id}</span></div></div>)}</div></div></Panel>
                <Panel title="Raw log"><div className="raw">{d.event.raw || NA}</div></Panel>
              </div>
            )}
            {void reply}{void CountryCell}{void (null as unknown as Col<Row>)}
          </div>
        )
      }}</Async>
    </div>
  )
}

function Timeline({ d, ref }: { d: Detail; ref: { event_time: number } }) {
  const nav = useNavigate(); const open = useOpenEvent()
  type Item = { t: number; type: string; text: string; onClick?: () => void; tone?: string }
  const items: Item[] = [{ t: ref.event_time, type: 'This threat', text: `${d.event.fields.find((x) => x.id === 'threat_name')?.value}`, tone: 'high' }]
  for (const r of d.evidence.same_signature_rows) if (r.event_time !== ref.event_time) items.push({ t: r.event_time, type: 'Same signature', text: `${r.src_ip} → ${r.dst_ip}:${r.dst_port} · ${r.action}`, onClick: () => nav(`/threats/detail?${new URLSearchParams(threatLinkParams(r))}`) })
  for (const r of d.evidence.other_threats) items.push({ t: r.event_time, type: 'Other threat', text: `${r.threat_name} · ${r.src_ip} → ${r.dst_ip}`, onClick: () => nav(`/threats/detail?${new URLSearchParams(threatLinkParams(r))}`) })
  for (const r of d.evidence.correlated_session) items.push({ t: r.event_time, type: 'Session log', text: `${r.log_subtype} · ${r.action} · ${fmtBytes(r.bytes)} · ${r.session_end_reason || ''}`, onClick: () => open('traffic', r) })
  for (const r of d.evidence.host_pair_rows.slice(0, 40)) items.push({ t: r.event_time, type: 'Host-pair traffic', text: `${r.src_ip}:${r.src_port} → ${r.dst_ip}:${r.dst_port} · ${r.application} · ${r.action}`, onClick: () => open('traffic', r) })
  items.sort((a, b) => a.t - b.t)
  return (
    <Panel title="Event timeline" sub={<><Tag kind="evidence">Observed</Tag> log lines ordered by event time. Order shows when lines were logged, not causality.</>} flush>
      <DataTable dense rows={items} rowKey={(r, i) => `${r.t}${i}`} onRow={(r) => r.onClick?.()} cols={[
        { key: 't', header: 'Time', render: (r: Item) => <span className="num">{fmtTime(r.t)}{r.t === ref.event_time && r.type === 'This threat' ? ' ◀' : ''}</span> },
        { key: 'type', header: 'Type', render: (r: Item) => <span className={`badge ${r.tone ?? 'neutral'}`}>{r.type}</span> },
        { key: 'text', header: 'Detail', render: (r: Item) => r.text },
      ]} />
    </Panel>
  )
}


/** Lets a firewall threat event open the correlated incident for its source, when the ML engine has one. Says so when it has none or is not installed. */
function CorrelatedIncident({ ip }: { ip: string }) {
  const nav = useNavigate()
  const q = useIncApi<{ available: boolean; reason?: string; rows: { id: string; severity: string; original_severity: string; risk_score: number; first_seen: number; last_seen: number; detections: number; categories: string[] }[] }>('/api/v4/ml/incident/lookup', { ip }, { enabled: !!ip, stale: 60_000 })
  const d = q.data?.data
  if (!d) return null
  return (
    <Panel title="Correlated ML incident" sub="Created by the ML correlation engine from this and related firewall events">
      {!d.available ? <div className="dim">{d.reason}</div> : d.rows.length === 0 ? <div className="dim">No incident has been correlated for {ip} (it may be below the correlation thresholds). The firewall detection above stands on its own.</div> :
        d.rows.map((x) => <div key={x.id} className="row" style={{ gap: 10, marginBottom: 4 }}><SevBadge s={x.severity} /><span className="dim">firewall {x.original_severity || 'n/a'}</span><span>{x.detections} detection(s): {x.categories.map((c) => c.replace(/_/g, ' ')).join(', ').slice(0, 120)}</span><span className="dim">{fmtTime(x.first_seen)} → {fmtTime(x.last_seen)}</span><button className="btn sm" onClick={() => nav(`/ml/alerts/${x.id}${location.search}`)}>Open incident</button></div>)}
      <div style={{ marginTop: 6 }}><button className="btn sm ghost" onClick={() => nav(`/ip/${encodeURIComponent(ip)}${location.search}`)}>Investigate {ip}</button></div>
    </Panel>
  )
}
