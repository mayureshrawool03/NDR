import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, Panel, SevBadge, Segmented, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useScoped } from '@/lib/queries'
import { useGo } from '@/lib/scope'
import { DIRECTIONS, DIR_LABEL, catLabel } from '@/lib/ml'
import { fmtBytes, fmtInt, fmtTime } from '@/lib/format'

interface B {
  threats?: { as_source: any; as_target: any; signatures: any[]; actions: { action: string; n: number; meaning: string }[]; incidents: { id: string; severity: string; original_severity: string; detections: number; categories: string[]; first_seen: number; last_seen: number; ai?: { summary: string; assessment: string; confidence: string; model: string } | null }[]; note: string }
  ip: string; roles: any[]; history: any[]; lifetime: { first_seen: number; last_seen: number; events: number }
  baseline: { available: boolean; reason?: string; baselines?: any[]; measured?: { t: number; features: Record<string, number> }[]; kind?: string }
  detections: { available: boolean; reason?: string; rows?: any[]; max_risk?: number }; limits: string
}

/** Direction-aware behaviour of one address: how it appears as source and destination, its communication history with filters, measured values against its baseline, and its ML detections. */
export function IpBehaviour({ ip }: { ip: string }) {
  const go = useGo(); const nav = useNavigate()
  const [dir, setDir] = useState(''); const [port, setPort] = useState('')
  const q = useScoped<B>('/api/v4/ip/behaviour', { ip, direction: dir || undefined, dst_port: port ? Number(port) : undefined, limit: 100 })
  const histCols: Col<any>[] = [
    { key: 'src_ip', header: 'Source', render: (r) => <span><Ent type="ip" value={r.src_ip} />{r.nat_src_ip && r.nat_src_ip !== '0.0.0.0' && <span className="dim" title="post-NAT address"> (NAT {r.nat_src_ip})</span>}</span> },
    { key: 'dst_ip', header: 'Destination', render: (r) => <span><Ent type="ip" value={r.dst_ip} />{r.nat_dst_ip && r.nat_dst_ip !== '0.0.0.0' && <span className="dim" title="post-NAT (real internal) address"> → {r.nat_dst_ip}</span>}</span> },
    { key: 'dst_port', header: 'Port', render: (r) => `${r.dst_port}/${r.protocol}` }, { key: 'application', header: 'Application' }, { key: 'direction', header: 'Direction', render: (r) => DIR_LABEL[r.direction] ?? r.direction },
    { key: 'events', header: 'Events', r: true, render: (r) => fmtInt(r.events) }, { key: 'bytes_up', header: 'Sent', r: true, render: (r) => fmtBytes(r.bytes_up) }, { key: 'bytes_down', header: 'Returned', r: true, render: (r) => fmtBytes(r.bytes_down) },
    { key: 'avg_duration', header: 'Avg duration', r: true, render: (r) => (r.avg_duration ? `${fmtInt(r.avg_duration)} s` : '—') }, { key: 'denied', header: 'Denied', r: true, render: (r) => fmtInt(r.denied) },
    { key: 'first_seen', header: 'First', render: (r) => fmtTime(r.first_seen) }, { key: 'last_seen', header: 'Last', render: (r) => fmtTime(r.last_seen) }]
  return (
    <Panel title="Direction and behaviour" sub="Inbound, outbound and east-west views of this address, with measured values kept apart from baseline estimates">
      <Async q={q} what="IP behaviour" rows={6}>{(d) => (
        <div className="stack">
          {d.threats && (d.threats.as_source?.events > 0 || d.threats.as_target?.events > 0) && <div className="note"><b>Firewall threat events:</b> {d.threats.as_source?.events > 0 && <>{fmtInt(d.threats.as_source.events)} as source ({fmtInt(d.threats.as_source.critical)} critical, {fmtInt(d.threats.as_source.high)} high; {fmtInt(d.threats.as_source.signatures)} signatures, {fmtInt(d.threats.as_source.targets)} targets) </>}{d.threats.as_target?.events > 0 && <>{fmtInt(d.threats.as_target.events)} as target from {fmtInt(d.threats.as_target.sources)} sources. </>}
            <div className="dim">{d.threats.actions.map((a) => `${a.n} × ${a.action}: ${a.meaning}`).join(' · ')}. {d.threats.note}</div>
            {d.threats.signatures.slice(0, 5).map((x: any) => <div key={x.threat_id} className="dim">{x.n} × {x.name} ({x.severity}; {(x.actions ?? []).join(', ')})</div>)}
            {d.threats.incidents.length > 0 && <div className="row wrap" style={{ marginTop: 6 }}>{d.threats.incidents.map((x) => <div key={x.id} style={{ maxWidth: 640 }}><button className="btn sm" onClick={() => go(`/ml/alerts/${x.id}`)}><SevBadge s={x.severity} /> incident: {x.detections} detection(s), {fmtTime(x.first_seen)}</button>{x.ai && <div className="dim" style={{ fontSize: 12 }}><b>AI analysis</b> (advisory, {x.ai.model}, confidence {x.ai.confidence}): {x.ai.summary}</div>}</div>)}</div>}</div>}
          <div className="row wrap" style={{ gap: 18 }}>{d.roles.map((r, i) => <div key={i}><span className="dim">{DIR_LABEL[r.direction] ?? r.direction} · {r.role === 'as_source' ? 'as source' : 'as destination'}</span><br /><b>{fmtInt(r.events)}</b> events · {fmtBytes(r.bytes_up)} sent · {fmtBytes(r.bytes_down)} returned · {fmtInt(r.peers)} peers · {fmtInt(r.ports)} ports</div>)}
            {!d.roles.length && <span className="dim">No traffic involving this address in the selected window.</span>}</div>
          <div className="dim">First seen in retained history: {fmtTime(d.lifetime?.first_seen)} · last seen {fmtTime(d.lifetime?.last_seen)} · {fmtInt(d.lifetime?.events)} events (90 days)</div>
          <div className="row wrap">
            <Segmented value={dir} onChange={setDir} items={[{ id: '', label: 'All' }, ...DIRECTIONS.map((x) => ({ id: x as string, label: DIR_LABEL[x] }))]} />
            <input className="input" style={{ width: 130 }} inputMode="numeric" placeholder="Dest. port" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, '').slice(0, 5))} aria-label="Destination port filter" />
          </div>
          <DataTable dense cols={histCols} rows={d.history} rowKey={(_, i) => String(i)} maxHeight={380} onRow={(r) => nav(`/ip/${encodeURIComponent(r.src_ip === ip ? r.dst_ip : r.src_ip)}${location.search}`)} empty={<Empty title="No communication matches" />} />
          <div className="dim">{d.limits}</div>
          <div className="grid g-2">
            <div>
              <div className="dim" style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 4 }}>Measured vs baseline</div>
              {d.baseline.available ? (() => {
                const keys = ['out_sessions', 'out_up', 'out_peers', 'in_sessions', 'in_up']
                const meas = d.baseline.measured ?? []
                return <table className="tbl dense"><thead><tr><th>Metric</th><th className="r">Latest window</th><th className="r">Max in range</th><th className="r">Baseline median</th><th className="r">95th pct</th><th className="r">Windows</th></tr></thead><tbody>
                  {keys.map((k) => { const b = d.baseline.baselines?.find((x) => x.metric === k); const vals = meas.map((m) => m.features[k]).filter((v) => v != null); const fmt = (v: number | undefined) => (v == null ? '—' : /_up$|_down$/.test(k) ? fmtBytes(v) : fmtInt(v)); return (
                    <tr key={k}><td className="mono">{k}</td><td className="r">{fmt(vals[vals.length - 1])}</td><td className="r">{fmt(vals.length ? Math.max(...vals) : undefined)}</td><td className="r">{fmt(b?.median)}</td><td className="r">{fmt(b?.p95)}</td><td className="r">{b ? fmtInt(b.n_samples) : '—'}</td></tr>) })}</tbody></table>
              })() : <div className="note warn">{d.baseline.reason}</div>}
              <button className="btn sm" style={{ marginTop: 6 }} onClick={() => go(`/ml/baseline/${encodeURIComponent(ip)}`)}>Open asset baseline</button>
            </div>
            <div>
              <div className="dim" style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 4 }}>ML detections involving this address</div>
              {d.detections.available ? (d.detections.rows?.length ? <DataTable dense cols={[{ key: 'severity', header: 'Severity', render: (r: any) => <SevBadge s={r.severity} /> }, { key: 'category', header: 'Category', render: (r: any) => catLabel(r.category) }, { key: 'risk_score', header: 'Risk', r: true, render: (r: any) => Math.round(r.risk_score) }, { key: 'last_seen', header: 'Last seen', render: (r: any) => fmtTime(r.last_seen) }]}
                rows={d.detections.rows} rowKey={(r: any) => r.detection_id} onRow={(r: any) => go(`/ml/alerts/${r.detection_id}`)} maxHeight={220} /> : <div className="dim">No ML detections involve this address. This is not a clean bill of health.</div>) : <div className="note warn">{d.detections.reason}</div>}
            </div>
          </div>
        </div>)}</Async>
    </Panel>
  )
}
