import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, Panel, SevBadge, Pager, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { REQ_LABEL, REQ_TONE, label, useTi } from '@/lib/ti'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { Pill, TiHead } from './parts'

export default function Timeline() {
  const [days, setDays] = useState(7), [host, setHost] = useState('')
  const to = Math.floor(Date.now() / 60_000) * 60
  const r = useTi<any>('timeline', { from: to - days * 86400, to, host_ip: host.trim() || undefined }, { stale: 20_000 })
  const inc = useTi<any>('incidents', {}, { stale: 20_000 })
  return (
    <div className="page">
      <TiHead title="Incident Timeline" sub="Findings, ML incidents, block requests, firewall changes, website health failures and service incidents on one clock. Findings shown before an outage are a correlation in time, never a proven cause." />
      <div className="row wrap" style={{ marginBottom: 12 }}>
        {[1, 7, 31].map((d) => <button key={d} className={`btn sm ${days === d ? 'on' : ''}`} onClick={() => setDays(d)}>{d === 1 ? '24 hours' : `${d} days`}</button>)}
        <input className="input" style={{ width: 220 }} placeholder="Limit to one host or peer (IP)" value={host} onChange={(e) => setHost(e.target.value)} aria-label="Host filter" />
      </div>
      <Async q={r} what="the timeline" rows={6}>{(d) => (
        <div className="stack">
          <div className="grid g-kpi">
            <Kpi label="Findings" value={fmtInt(d.counts.findings)} /><Kpi label="ML incidents" value={fmtInt(d.counts.ml_incidents)} /><Kpi label="Block requests" value={fmtInt(d.counts.requests)} />
            <Kpi label="Service incidents" value={fmtInt(d.counts.incidents)} tone={d.counts.incidents ? 'crit' : undefined} /><Kpi label="Failed health checks" value={fmtInt(d.counts.health_failures)} tone={d.counts.health_failures ? 'warn' : undefined} />
          </div>
          {d.outages.length > 0 && (
            <Panel flush title="Website health failures" sub="Clusters of failing health checks and what the NDR had already seen in the hour before">
              <DataTable dense rows={d.outages} rowKey={(o: any) => String(o.at)} cols={[
                { key: 'at', header: 'Started', render: (o: any) => fmtFull(o.at) }, { key: 't', header: 'Failing', render: (o: any) => o.targets.join(', ') }, { key: 'rq', header: 'Firewall change', render: (o: any) => (o.request_id ? <Link to="/ti/safety">{o.request_id}</Link> : <span className="dim">none involved</span>) },
                { key: 'p', header: 'Findings in the preceding hour', wrap: true, render: (o: any) => (o.preceded_by.length ? o.preceded_by.map((p: any) => `#${p.id} ${label(p.rule)} (${p.severity})`).join(' · ') : <span className="dim">none</span>) }] as Col<any>[]} />
              <div className="dim" style={{ padding: '6px 12px', fontSize: 12 }}>{d.outages[0].note}</div>
            </Panel>)}
          <Panel flush title="Events" sub={`${fmtFull(d.from)} to ${fmtFull(d.to)}`}>
            <DataTable dense rows={d.events} rowKey={(x: any, i) => `${x.ref}${i}`} maxHeight="calc(100vh - 460px)" empty={<Empty title="Nothing recorded in this range" />} cols={[
              { key: 't', header: 'Time', render: (x: any) => fmtTime(x.ts) }, { key: 'k', header: 'Kind', render: (x: any) => <Pill tone={x.kind === 'outage' || x.kind === 'service_incident' ? 'bad' : x.kind === 'change' ? 'warn' : 'neutral'}>{label(x.kind)}</Pill> },
              { key: 's', header: 'Severity', render: (x: any) => (x.severity ? <SevBadge s={x.severity} /> : '—') }, { key: 'ti', header: 'What', wrap: true, render: (x: any) => <b>{x.title}</b> }, { key: 'd', header: 'Detail', wrap: true, render: (x: any) => <span className="dim">{x.detail}</span> }] as Col<any>[]} />
          </Panel>
        </div>)}</Async>
      <Panel flush title="Service incidents" sub="Opened when a website or API became unhealthy after a recorded firewall change">
        <Async q={inc} what="incidents" rows={2} isEmpty={(d) => !d.rows.length} empty={<Empty title="No service incident" />}>{(d) => (
          <DataTable dense rows={d.rows} rowKey={(x: any) => x.id} cols={[{ key: 'id', header: 'Incident', render: (x: any) => x.id }, { key: 'ts', header: 'Opened', render: (x: any) => fmtTime(x.ts) }, { key: 's', header: 'Severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'ti', header: 'Title', wrap: true, render: (x: any) => x.title },
            { key: 'c', header: 'Change', render: (x: any) => `${x.summary?.change_ref ?? '—'} at ${x.summary?.change_time ? fmtTime(x.summary.change_time) : '—'}` }, { key: 'r', header: 'Rollback', render: (x: any) => (x.summary?.rollback?.recommended ? 'recommended' : label(x.summary?.rollback?.decision)) }, { key: 'st', header: 'Status', render: (x: any) => x.status }] as Col<any>[]} />)}</Async>
      </Panel>
    </div>
  )
}

export function Audit() {
  const [page, setPage] = useState(0), size = 50, [rid, setRid] = useState('')
  const a = useTi<any>('audit', { request_id: rid.trim() || undefined, limit: size, offset: page * size }, { stale: 10_000 })
  const reqs = useTi<any>('enforce/requests', { limit: 20 }, { stale: 10_000 })
  return (
    <div className="page">
      <TiHead title="Enforcement Audit History" sub="Every step of every block request, who did it and when. The trail is append-only: not even the application can rewrite it." />
      <div className="stack">
        <Panel flush title="Block requests">
          <Async q={reqs} what="requests" rows={2} isEmpty={(d) => !d.rows.length} empty={<Empty title="No block request has been made" hint="Assess a target on the Block Safety page." />}>{(d) => (
            <DataTable dense rows={d.rows} rowKey={(x: any) => x.id} onRow={(x: any) => { setRid(x.id); setPage(0) }} cols={[
              { key: 'id', header: 'Request', render: (x: any) => x.id }, { key: 't', header: 'Target', render: (x: any) => <Ent type="ip" value={x.target} /> }, { key: 'd', header: 'Direction', render: (x: any) => x.direction },
              { key: 's', header: 'Status', render: (x: any) => <Pill tone={REQ_TONE[x.status]}>{REQ_LABEL[x.status] ?? x.status}</Pill> }, { key: 'v', header: 'Assessment', render: (x: any) => label(x.verdict) }, { key: 'by', header: 'Requested by', render: (x: any) => x.requested_by },
              { key: 'ap', header: 'Approved by', render: (x: any) => x.approved_by ?? '—' }, { key: 'ch', header: 'Change', render: (x: any) => (x.applied_at ? `${x.firewall_change_ref} · ${fmtTime(x.applied_at)}` : '—') }, { key: 'h', header: 'Health', render: (x: any) => (x.health_verdict ? label(x.health_verdict) : '—') }] as Col<any>[]} />)}</Async>
        </Panel>
        <Panel flush title="Audit trail" sub={rid ? `Filtered to ${rid}` : 'All requests'} actions={<span className="row"><input className="input" style={{ width: 180 }} placeholder="Request id (BLK-…)" value={rid} onChange={(e) => { setRid(e.target.value); setPage(0) }} aria-label="Request id" />{rid && <button className="btn sm" onClick={() => setRid('')}>Clear</button>}</span>}>
          <Async q={a} what="the audit trail" rows={5}>{(d) => (
            <>
              <DataTable dense rows={d.rows} rowKey={(x: any) => String(x.id)} empty={<Empty title="Nothing recorded" />} cols={[
                { key: 'ts', header: 'Time', render: (x: any) => fmtFull(x.ts) }, { key: 'a', header: 'Actor', render: (x: any) => x.actor }, { key: 'r', header: 'Request', render: (x: any) => x.request_id ?? '—' }, { key: 'ac', header: 'Action', render: (x: any) => label(x.action) },
                { key: 'f', header: 'Status change', render: (x: any) => (x.from_status || x.to_status ? `${x.from_status ?? '—'} → ${x.to_status ?? '—'}` : '—') },
                { key: 'dt', header: 'Detail', wrap: true, render: (x: any) => <span className="dim mono" style={{ fontSize: 11.5 }}>{JSON.stringify(x.detail).slice(0, 220)}</span> }] as Col<any>[]} />
              <Pager page={page} pageSize={size} hasMore={(page + 1) * size < d.total} total={d.total} onPage={setPage} />
            </>)}</Async>
        </Panel>
      </div>
    </div>
  )
}
