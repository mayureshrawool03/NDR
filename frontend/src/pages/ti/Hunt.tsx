import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, Panel, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useAuth } from '@/lib/auth'
import { label, useTi, useTiPost } from '@/lib/ti'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { AiPanel, ErrorNote, Pill, TiHead } from './parts'

const DAYS = [1, 3, 7, 30, 90]

export default function Hunt() {
  const { can } = useAuth(); const [sp] = useSearchParams()
  const meta = useTi<any>('hunt/meta', {}, { stale: 60_000 })
  const hist = useTi<any>('hunts', {}, { stale: 5_000 })
  const run = useTiPost('hunt/run'), promote = useTiPost('hunt/promote')
  const [days, setDays] = useState(Number(sp.get('days')) || 90)
  const [kinds, setKinds] = useState<string[]>(sp.get('kind') ? [sp.get('kind') as string] : ['ioc_ip', 'ioc_domain', 'ioc_filename', 'beaconing', 'unusual_ports', 'repeated_connections', 'volume'])
  const [shown, setShown] = useState<any>(null)
  const result = shown ?? run.data?.data
  const open = useTiPost('hunt')
  return (
    <div className="page">
      <TiHead title="Historical Threat Hunting" sub="Search the telemetry ClickHouse actually holds. The addendum recommends 90 days; every search measures what exists first and reports the range really searched, so a short history is never presented as a long clean one." />
      <div className="stack">
        <Async q={meta} what="the hunt options" rows={2}>{(m) => (
          <Panel title="Search" sub="Chooses indicators and behaviours to look for across the retained history">
            <div className={`note ${m.available_days != null && m.available_days < days ? 'warn' : ''}`} role="status">
              {m.available.oldest ? <>ClickHouse holds traffic from <b>{fmtFull(m.available.oldest)}</b> to <b>{fmtFull(m.available.newest)}</b> ({m.available_days} days).{m.available_days < days ? <> A {days}-day search will cover <b>only {m.available_days} day(s)</b>, and the result will say so.</> : ' The requested range is covered.'}</> : 'ClickHouse holds no traffic data: nothing can be searched.'}
            </div>
            <div className="row wrap" style={{ margin: '10px 0' }}>
              <span className="dim">Look back</span>{DAYS.map((d) => <button key={d} className={`btn sm ${days === d ? 'on' : ''}`} onClick={() => setDays(d)}>{d} day{d > 1 ? 's' : ''}{d === 90 ? ' (advisory)' : ''}</button>)}
            </div>
            <div className="stack" style={{ gap: 4 }}>{m.kinds.map((k: any) => (
              <label key={k.kind} className="row" style={{ alignItems: 'flex-start', gap: 8 }}><input type="checkbox" checked={kinds.includes(k.kind)} onChange={(e) => setKinds((s) => (e.target.checked ? [...s, k.kind] : s.filter((x) => x !== k.kind)))} /><span><b>{k.label}</b> <span className="dim">· {k.telemetry}</span><div className="dim" style={{ fontSize: 12 }}>{k.note}</div></span></label>))}</div>
            <div className="row wrap" style={{ marginTop: 10 }}>
              <button className="btn sm primary" disabled={run.isPending || !kinds.length || !can('hunt.run')} onClick={() => { setShown(null); run.mutate({ days, kinds }) }}>{run.isPending ? 'Searching…' : 'Run search'}</button>
              <span className="dim">{fmtInt(m.indicators.active)} active indicator(s) · read-only: nothing here changes a firewall or an indicator</span>
            </div>
            <ErrorNote e={run.error} />
          </Panel>)}</Async>
        {result && <Result r={result} canPromote={can('threat_intel.manage')} onPromote={() => promote.mutate({ id: result.id })} promoted={promote.data?.data?.created} pErr={promote.error} />}
        <Panel flush title="Previous searches">
          <Async q={hist} what="search history" rows={2} isEmpty={(d) => !d.rows.length} empty={<Empty title="No search has been run yet" />}>{(d) => (
            <DataTable dense rows={d.rows} rowKey={(x: any) => String(x.id)} onRow={(x: any) => open.mutate({ id: x.id }, { onSuccess: (r: any) => setShown(r.data) })} cols={[
              { key: 'id', header: '#', render: (x: any) => x.id }, { key: 'ts', header: 'When', render: (x: any) => fmtTime(x.ts) }, { key: 'a', header: 'By', render: (x: any) => x.actor }, { key: 'k', header: 'Searches', render: (x: any) => x.kinds.map(label).join(', ') },
              { key: 'rq', header: 'Asked', render: (x: any) => `${x.requested_days} d` }, { key: 'sd', header: 'Searched', render: (x: any) => (x.searched_from ? `${((x.searched_to - x.searched_from) / 86400).toFixed(1)} d` : 'nothing') }, { key: 's', header: 'Status', render: (x: any) => <Pill tone={x.status === 'completed' ? 'ok' : x.status === 'partial' ? 'warn' : x.status === 'failed' ? 'bad' : 'neutral'}>{label(x.status)}</Pill> },
              { key: 'e', header: 'Events', r: true, render: (x: any) => fmtInt(x.events) }, { key: 'h', header: 'Hosts', r: true, render: (x: any) => fmtInt(x.hosts) }] as Col<any>[]} />)}</Async>
        </Panel>
      </div>
    </div>
  )
}

function Result({ r, canPromote, onPromote, promoted, pErr }: { r: any; canPromote: boolean; onPromote: () => void; promoted?: number; pErr: unknown }) {
  const c = r.coverage
  return (
    <div className="stack" data-testid="hunt-result">
      <Panel title={`Search #${r.id}`} sub="Parameters, the range really searched, and what matched">
        <div className={`note ${c.complete ? '' : 'warn'}`} role={c.complete ? 'status' : 'alert'}><b>Time range actually searched:</b> {c.searched_from ? `${fmtFull(c.searched_from)} to ${fmtFull(c.searched_to)} (${c.searched_days} days)` : 'nothing'}. {c.message}</div>
        <div className="grid g-kpi" style={{ marginTop: 10 }}>
          <Kpi label="Status" value={label(r.status)} sub={<span>{(r.duration_ms / 1000).toFixed(1)} s</span>} tone={r.status === 'completed' ? undefined : 'warn'} />
          <Kpi label="Matching events" value={fmtInt(r.events)} sub={<span>across all searches</span>} />
          <Kpi label="Affected hosts" value={fmtInt(r.hosts.length)} sub={<span>{r.hosts.slice(0, 3).join(', ')}{r.hosts.length > 3 ? '…' : ''}</span>} />
          <Kpi label="First / last observed" value={r.first_seen ? fmtTime(r.first_seen) : 'No match'} sub={<span>{r.last_seen ? `last ${fmtTime(r.last_seen)}` : ''}</span>} />
          <Kpi label="Indicators searched" value={fmtInt(r.indicators.ips + r.indicators.cidrs + r.indicators.domains + r.indicators.files)} sub={<span>{r.indicators.ips} IP · {r.indicators.domains} domain · {r.indicators.files} file name</span>} />
        </div>
        {r.related_incidents.length > 0 && <div style={{ marginTop: 10 }}><b>Related incidents</b><div className="dim">{r.related_incidents.slice(0, 8).map((i: any) => `${i.id} (${i.severity}, ${i.status})`).join(' · ')}</div></div>}
        <div className="row wrap" style={{ marginTop: 10 }}>
          {canPromote && <button className="btn sm" onClick={onPromote} disabled={!r.kinds.some((k: any) => k.kind === 'ioc_ip' && k.groups.length)} title="Turn the indicator hits into findings so they appear on host pages and in correlation">Create findings from the indicator hits</button>}
          {promoted != null && <span className="dim">{promoted} finding(s) created.</span>}
        </div>
        <ErrorNote e={pErr} />
      </Panel>
      {r.kinds.map((k: any) => (
        <Panel key={k.kind} flush title={k.label} sub={<span><Pill tone={k.status === 'completed' ? 'ok' : k.status === 'skipped' ? 'neutral' : k.status === 'partial' ? 'warn' : 'bad'}>{label(k.status)}</Pill> {fmtInt(k.events)} event(s) · {fmtInt(k.hosts)} host(s){k.first_seen ? ` · ${fmtTime(k.first_seen)} to ${fmtTime(k.last_seen)}` : ''}</span>}>
          <div className="dim" style={{ padding: '6px 12px', fontSize: 12 }}>{k.note}</div>
          {k.groups.length ? <DataTable dense rows={k.groups} rowKey={(g: any) => g.key} cols={[
            { key: 'l', header: 'Match', render: (g: any) => <span className="mono">{g.label}</span> }, { key: 'h', header: 'Hosts', render: (g: any) => g.hosts.map((h: string) => <span key={h} style={{ marginRight: 6 }}><Ent type="ip" value={h} /></span>) },
            { key: 'e', header: 'Events', r: true, render: (g: any) => fmtInt(g.events) }, { key: 'f', header: 'First', render: (g: any) => fmtTime(g.first_seen) }, { key: 'x', header: 'Last', render: (g: any) => fmtTime(g.last_seen) },
            { key: 'd', header: 'Detail', wrap: true, render: (g: any) => <span className="dim">{Object.entries(g.detail).filter(([, v]) => v != null && typeof v !== 'object').slice(0, 5).map(([a, v]) => `${label(a)} ${v}`).join(' · ')}</span> }] as Col<any>[]} /> : <Empty title={k.status === 'skipped' ? 'Not run' : 'No match in the range searched'} hint={k.status === 'skipped' ? k.note : `This applies only to the ${c.searched_days ?? 0} day(s) searched.`} />}
        </Panel>))}
      <div className="callout"><b>Not searchable with the current telemetry</b><ul style={{ margin: '4px 0 0 18px' }}>{r.telemetry_gaps.map((g: string) => <li key={g}>{g}</li>)}</ul></div>
      <AiPanel kind="hunt" refId={String(r.id)} />
    </div>
  )
}
