// The previous Critical Alerts list (open NDR alerts + CSIRT-Fin findings as evidence cards). Kept reachable at /critical/legacy now that /critical is the Command Center.
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Async, Drawer, Empty, PageHead, Panel, Tag, Updated } from '@/ui'
import { useTi } from '@/lib/ti'
import { useScope } from '@/lib/scope'
import { buildCard } from '@/lib/critical'
import { fmtFull, fmtInt } from '@/lib/format'
import { FindingBody } from './ti/parts'

export default function CriticalAlertsLegacy() {
  const sc = useScope()
  // Scope filters this page can apply; the rest (and the time range) are reported as not applied, never silently ignored.
  const SUPPORTED = ['ip', 'src_ip', 'dst_ip', 'port', 'dst_port']
  const filters = Object.fromEntries(SUPPORTED.filter((k) => sc.filters[k] != null && sc.filters[k] !== '').map((k) => [k, sc.filters[k]]))
  const ignored = sc.active.filter((x) => !SUPPORTED.includes(x.def.api) || x.neg)
  const q = useTi<any>('critical', { filters }, { refetchMs: 30_000 })
  const [open, setOpen] = useState<number | null>(null)
  return (
    <div className="page">
      <PageHead title="Critical Alerts (classic list)" sub={<>Critical alerts and findings that are open or under review, newest first. An item leaves this list only when a person resolves it or marks it a false positive; silence in the logs never removes it. <Link to="/critical">Back to the Command Center</Link></>} actions={<Updated q={q} />} />
      <Async q={q} what="critical alerts" rows={6}>{(d) => {
        const fresh: boolean | null = d.telemetry?.fresh ?? null
        return (
          <div className="stack">
            <div className="note" role="note"><b>Scope:</b> {Object.keys(d.filters_applied ?? {}).length ? <>filtered to {Object.entries(d.filters_applied).map(([k, v]) => `${k.replace('_', ' ')} ${v}`).join(', ')}</> : 'no filters applied'}. The time range is not applied: open items stay listed until someone resolves them.{ignored.length > 0 && <> These active filters are not supported here and were <b>not applied</b>: {ignored.map((x) => `${x.neg ? 'not ' : ''}${x.def.label} ${x.values.join(', ')}`).join('; ')}.</>}</div>
            <div className="note" role="note"><b>Source:</b> {d.source}. <b>As of:</b> {fmtFull(d.as_of)}. Showing the newest <b>{fmtInt(d.shown)}</b> of <b>{fmtInt(d.total)}</b> matching critical item{d.total === 1 ? '' : 's'} that need follow-up ({fmtInt(d.counts?.alerts)} NDR alert{d.counts?.alerts === 1 ? '' : 's'}, {fmtInt(d.counts?.findings)} CSIRT-Fin finding{d.counts?.findings === 1 ? '' : 's'}).
              {' '}{d.telemetry?.error ? <>Traffic feed status unavailable: {d.telemetry.error}.</> : d.telemetry?.traffic_newest ? <>Newest traffic event: {fmtFull(d.telemetry.traffic_newest)}. {d.telemetry.note}</> : <>No traffic feed time is available.</>}
              {' '}{d.scan?.finished ? <>Last CSIRT-Fin detection scan finished {fmtFull(d.scan.finished)} ({fmtInt(d.scan.detections?.new)} new, {fmtInt(d.scan.detections?.updated)} updated findings).</> : <>No completed CSIRT-Fin detection scan is on record, so that source may be empty only because it has not run.</>}{d.alerts_unavailable && <> <b>NDR alerts could not be read (database error); this list is incomplete.</b></>} {d.live_check.note}</div>
            {d.rows.length === 0
              ? <Empty title={Object.keys(d.filters_applied ?? {}).length ? 'No open critical alerts or findings match these filters' : 'No open critical alerts or findings'} hint={fresh === false || d.telemetry?.error ? 'The traffic feed is stale or unavailable, so this does not mean the network is clean.' : 'This is based on alerts and findings the platform produced. Detections it cannot make (see Coverage) are not covered.'} />
              : d.rows.map((r: any) => {
                const c = buildCard(r, d.as_of, fresh)
                return (
                  <Panel key={`${r.source}-${r.id}`} title={<span className="mono">{c.title}</span>} sub={`${r.source === 'alert' ? 'NDR alert' : 'CSIRT-Fin finding'} ${r.source === 'alert' ? String(r.id).slice(0, 12) : `#${r.id}`}`}
                    actions={<span className="row wrap">{r.host_ip && <Link className="btn sm" to={`/ti/hosts/${encodeURIComponent(r.host_ip)}`}>Investigate host</Link>}{r.source === 'alert' ? <Link className="btn sm" to={`/ml/alerts/${encodeURIComponent(r.id)}`}>Open alert</Link> : <button className="btn sm" onClick={() => setOpen(r.id)}>Evidence</button>}</span>}>
                    <ul className="fact-list" style={{ lineHeight: 1.55 }}>
                      <li><span className="k">Finding</span><span>{c.finding}</span></li>
                      <li><span className="k">Observed</span><span>{c.observed}</span></li>
                      <li><span className="k">Traffic outcome</span><span>{c.outcome}</span></li>
                      <li><span className="k">Last seen</span><span>{c.lastSeen}</span></li>
                      <li><span className="k">Evidence</span><ul style={{ margin: 0, paddingLeft: 16 }}>{c.evidence.map((e, i) => <li key={i}>{e.text} <Tag kind={e.kind === 'rule' ? 'rule' : 'evidence'} title={e.kind === 'rule' ? 'A fixed rule\'s conclusion' : 'Read from logs or recorded by a person'}>{e.kind === 'rule' ? 'Rule' : 'Observed'}</Tag></li>)}</ul></li>
                      <li><span className="k">Unknowns</span><ul style={{ margin: 0, paddingLeft: 16 }}>{c.unknowns.map((u, i) => <li key={i}>{u}</li>)}</ul></li>
                      <li><span className="k">Next step</span><span><b>{c.next}</b></span></li>
                    </ul>
                  </Panel>)
              })}
          </div>)
      }}</Async>
      {open != null && <Detail id={open} onClose={() => setOpen(null)} />}
    </div>
  )
}

function Detail({ id, onClose }: { id: number; onClose: () => void }) {
  const r = useTi<any>('detection', { id })
  return <Drawer title={`Finding #${id}`} onClose={onClose}><Async q={r} what="the finding" rows={6}>{(d) => <FindingBody d={d} onClose={onClose} />}</Async></Drawer>
}
