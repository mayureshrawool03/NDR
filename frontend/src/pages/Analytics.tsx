import { useState, type ReactNode } from 'react'
import { Async, CLASS_TAG, DataTable, Empty, PageHead, Panel, Rank, Tabs, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useScope } from '@/lib/scope'
import { fmtBytes, fmtFull, fmtInt, fmtTime, fmtPct } from '@/lib/format'

type Params = Record<string, number | boolean>
interface Editor { key: string; label: string; def: number; step?: number; scale?: number; unit?: string }
interface Res { section: string; classification: string; title: string; method: string; thresholds: Record<string, any>; rows: any[]; baseline?: { from: number; to: number; rows: number }; note?: string; sources?: any[]; destinations?: any[]; series?: any[]; current?: any; previous?: any; interval?: number }

function Section({ section, editors = [], extraParams, cols, onRow, children, empty, flag }: { section: string; editors?: Editor[]; extraParams?: Params; cols: Col<any>[]; onRow?: (r: any, go: ReturnType<typeof useGo>) => void; children?: (d: Res) => ReactNode; empty?: string; flag?: boolean }) {
  const go = useGo()
  const [vals, setVals] = useState<Record<string, number>>(() => Object.fromEntries(editors.map((e) => [e.key, e.def])))
  const [applied, setApplied] = useState(vals)
  const params: Params = { ...extraParams }
  for (const e of editors) params[e.key] = applied[e.key] * (e.scale ?? 1)
  const q = useScoped<Res>('/api/v4/analytics', { section, params })
  return (
    <Panel title={q.data?.data.title ?? 'Loading…'} q={q} flush
      actions={q.data ? CLASS_TAG(q.data.data.classification) : undefined}
      footer={q.data && <span>Method: {q.data.data.method}</span>}>
      {editors.length > 0 && (
        <div className="row wrap" style={{ padding: '4px 12px 10px' }}>
          {editors.map((e) => <label key={e.key} className="row" style={{ gap: 6 }}><span className="muted">{e.label}</span><input className="input" type="number" step={e.step ?? 1} min={0} style={{ width: 90 }} value={vals[e.key]} onChange={(ev) => setVals((v) => ({ ...v, [e.key]: Number(ev.target.value) }))} />{e.unit && <span className="dim">{e.unit}</span>}</label>)}
          <button className="btn sm primary" onClick={() => setApplied(vals)} disabled={editors.every((e) => vals[e.key] === applied[e.key])}>Apply thresholds</button>
          <span className="dim">Thresholds are fixed rules you can see and change, not learned values.</span>
        </div>)}
      <Async q={q} rows={6} what={section}>{(d) => (
        <>
          {d.note && <div className="note warn" style={{ margin: '0 12px 8px' }}>{d.note}</div>}
          {d.baseline && <div className="dim" style={{ margin: '0 12px 8px' }}>Baseline: {fmtFull(d.baseline.from)} → {fmtFull(d.baseline.to)} ({fmtInt(d.baseline.rows)} events)</div>}
          {children?.(d)}
          {cols.length > 0 && (d.rows.length ? <DataTable dense cols={cols} rows={d.rows} rowKey={(_, i) => `${section}${i}`} onRow={onRow ? (r) => onRow(r, go) : undefined} maxHeight={380} /> : <Empty title={empty ?? 'No findings in this window'} hint={flag ? 'Nothing crossed the threshold. This is not a guarantee that nothing happened.' : undefined} />)}
        </>
      )}</Async>
    </Panel>
  )
}

const ipc = (k: string, label = 'Source'): Col<any> => ({ key: k, header: label, render: (r) => <Ent type="ip" value={r[k]} /> })
const num = (k: string, header: string): Col<any> => ({ key: k, header, r: true, render: (r) => fmtInt(r[k]) })
const bytes = (k: string, header: string): Col<any> => ({ key: k, header, r: true, render: (r) => fmtBytes(r[k]) })
const when = (k: string, header: string): Col<any> => ({ key: k, header, render: (r) => fmtTime(r[k]) })

export default function Analytics() {
  const s = useScope()
  const [tab, setTab] = useState<'behaviour' | 'rules' | 'stats'>('behaviour')
  return (
    <div className="page">
      <PageHead title="Network Analytics" sub="Every finding says how it was produced: observed from the logs, a rule with a visible threshold, or a statistical deviation from a baseline. No machine-learning model is used." />
      <div className="note" style={{ marginBottom: 12 }}>
        <b>How to read this page.</b> {CLASS_TAG('observed')} facts read directly from logs · {CLASS_TAG('rule')} fixed thresholds you can change · {CLASS_TAG('statistical')} deviations from a baseline (the preceding window of equal length, or the window's own median). External threat-intelligence matches are not available because no feed is integrated.
      </div>
      <Tabs value={tab} onChange={setTab} items={[{ id: 'behaviour', label: 'Behaviour' }, { id: 'rules', label: 'Rule-based detections' }, { id: 'stats', label: 'Statistical anomalies' }]} />
      <div className="stack">
        {tab === 'behaviour' && <>
          <Section section="top_talkers" cols={[]}>{(d) => (
            <div className="grid g-2" style={{ padding: '0 12px 12px' }}>
              <div><div className="dim" style={{ marginBottom: 4 }}>Sources by bytes</div><Rank format={(n) => fmtBytes(n, 0)} items={(d.sources ?? []).slice(0, 10).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.bytes, sub: `${fmtInt(r.events)} ev · ${fmtInt(r.peers)} peers` }))} /></div>
              <div><div className="dim" style={{ marginBottom: 4 }}>Destinations by bytes</div><Rank format={(n) => fmtBytes(n, 0)} items={(d.destinations ?? []).slice(0, 10).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.bytes, color: 'var(--c3)', sub: `${fmtInt(r.events)} ev · ${fmtInt(r.peers)} peers` }))} /></div>
            </div>)}</Section>
          <Section section="pairs" cols={[ipc('src_ip'), ipc('dst_ip', 'Destination'), { key: 'dst_port', header: 'Port', r: true, render: (r) => <Ent type="port" value={r.dst_port} /> }, { key: 'application', header: 'Application', render: (r) => r.application }, num('events', 'Events'), bytes('bytes', 'Bytes'), num('denied', 'Denied'), when('last_seen', 'Last seen')]} onRow={(r, go) => go('/live', { src: r.src_ip, dst: r.dst_ip, dport: r.dst_port })} />
          <Section section="direction_mix" cols={[{ key: 'key', header: 'Direction', render: (r) => r.key }, num('events', 'Events'), bytes('bytes', 'Bytes'), num('denied', 'Denied')]} onRow={(r, go) => go('/live', { dir: r.key })} />
          <Section section="period_compare" cols={[]}>{(d) => <PeriodCompare d={d} from={s.from} to={s.to} />}</Section>
        </>}
        {tab === 'rules' && <>
          <Section section="repeated_denied" flag editors={[{ key: 'min_events', label: 'Min denied events', def: 500 }]} cols={[ipc('key'), { key: 'country', header: 'Country', render: (r) => r.country }, num('denied', 'Denied'), num('targets', 'Targets'), num('ports', 'Ports'), { key: 'top_port', header: 'Top port', r: true, render: (r) => <Ent type="port" value={r.top_port} /> }, { key: 'rule', header: 'Rule', render: (r) => r.rule }, when('last_seen', 'Last seen')]} onRow={(r, go) => go('/live', { src: r.key, out: 'denied' })} />
          <Section section="high_volume" flag editors={[{ key: 'min_bytes', label: 'Min bytes', def: 500, unit: 'MB', scale: 1048576 }]} cols={[when('event_time', 'Time'), ipc('src_ip'), ipc('dst_ip', 'Destination'), { key: 'dst_port', header: 'Port', r: true, render: (r) => <Ent type="port" value={r.dst_port} /> }, { key: 'application', header: 'Application', render: (r) => r.application }, bytes('bytes', 'Bytes'), { key: 'dir', header: 'Zones', render: (r) => `${r.src_zone || '—'} → ${r.dst_zone || '—'}` }, { key: 'country', header: 'Dst country', render: (r) => r.country }]} onRow={(r, go) => go('/live', { src: r.src_ip, dst: r.dst_ip, dport: r.dst_port, minb: 1 })} />
          <Section section="external_repeat" flag editors={[{ key: 'min_active_minutes', label: 'Min active minutes', def: 30 }]} cols={[ipc('src_ip'), ipc('dst_ip', 'External host'), { key: 'dst_port', header: 'Port', r: true, render: (r) => <Ent type="port" value={r.dst_port} /> }, { key: 'application', header: 'Application', render: (r) => r.application }, { key: 'country', header: 'Country', render: (r) => r.country }, num('active_minutes', 'Active min'), num('events', 'Events'), bytes('bytes', 'Bytes')]} onRow={(r, go) => go('/live', { src: r.src_ip, dst: r.dst_ip, dport: r.dst_port })} />
          <Section section="repeated_signatures" flag editors={[{ key: 'min_events', label: 'Min events', def: 3 }]} cols={[{ key: 'sev', header: 'Severity', render: (r) => <span className={`badge ${r.severity}`}>{r.severity}</span> }, { key: 'name', header: 'Signature', render: (r) => r.threat_name }, { key: 'category', header: 'Category', render: (r) => r.category }, num('events', 'Events'), num('sources', 'Sources'), num('targets', 'Targets'), when('last_seen', 'Last seen')]} onRow={(r, go) => go('/threats', { tid: r.threat_id })} />
        </>}
        {tab === 'stats' && <>
          <Section section="denied_spikes" flag editors={[{ key: 'z', label: 'Min z-score', def: 3.5, step: 0.5 }, { key: 'min_denied', label: 'Min denied in bucket', def: 100 }]} cols={[when('t', 'Bucket start'), num('denied', 'Denied'), num('events', 'Events'), { key: 'z', header: 'z-score', r: true, render: (r) => Number(r.z).toFixed(1) }]} onRow={(r, go) => go('/live', { r: 'c', from: r.t, to: r.t + 900, out: 'denied' })}>
            {(d) => d.series?.length ? <div style={{ padding: '0 12px' }}><TimeChart points={d.series} series={[{ key: 'denied', name: 'Denied events', color: (t) => t.sev.medium }]} interval={d.thresholds.bucket_seconds} from={s.from} to={s.to} height={170} label="Denied events per bucket" />{d.baseline && <div className="dim">Window median {fmtInt((d as any).baseline.median)} · MAD {fmtInt((d as any).baseline.mad)} per bucket</div>}</div> : null}
          </Section>
          <Section section="unusual_ports" flag editors={[{ key: 'min_events', label: 'Min events', def: 10 }]} cols={[{ key: 'port', header: 'Port', r: true, render: (r) => <Ent type="port" value={r.port} /> }, { key: 'protocol', header: 'Proto', render: (r) => r.protocol }, { key: 'apps', header: 'Applications', render: (r) => (r.apps ?? []).join(', ') }, num('events', 'Events'), num('sources', 'Sources'), num('denied', 'Denied')]} onRow={(r, go) => go('/live', { dport: r.port })} />
          <Section section="new_destinations" flag editors={[{ key: 'min_events', label: 'Min events', def: 5 }]} cols={[ipc('key', 'Destination'), { key: 'country', header: 'Country', render: (r) => r.country }, { key: 'top_port', header: 'Port', r: true, render: (r) => <Ent type="port" value={r.top_port} /> }, { key: 'application', header: 'Application', render: (r) => r.application }, num('events', 'Events'), num('sources', 'Sources'), bytes('bytes', 'Bytes'), when('first_seen', 'First seen')]} onRow={(r, go) => go('/live', { dst: r.key })} />
          <Section section="country_shift" flag editors={[{ key: 'min_events', label: 'Min events', def: 100 }, { key: 'min_ratio', label: 'Min ratio (×)', def: 3, step: 0.5 }]} cols={[{ key: 'key', header: 'Country', render: (r) => <Ent type="country" value={r.key} mono={false} /> }, num('events', 'Events'), num('baseline_events', 'Baseline events'), { key: 'ratio', header: 'Change', r: true, render: (r) => (r.new_country ? 'new' : r.ratio >= 1 ? `×${r.ratio.toFixed(1)}` : `÷${(1 / r.ratio).toFixed(1)}`) }]} onRow={(r, go) => go('/map', { sel: r.key })} />
        </>}
      </div>
      {void fmtPct}
    </div>
  )
}

function PeriodCompare({ d, from, to }: { d: Res; from: number; to: number }) {
  const iv = d.interval ?? 1800; const span = to - from
  const mk = (rows: any[], key: string) => { const m = new Map(rows.map((r) => [r.i, r[key]])); return Array.from({ length: Math.ceil(span / iv) }, (_, i) => ({ t: from + i * iv, v: m.get(i) ?? 0 })) }
  const cur = mk(d.current?.traffic ?? [], 'events'), prv = mk(d.previous?.traffic ?? [], 'events')
  const pts = cur.map((c, i) => ({ t: c.t, cur: c.v, prev: prv[i]?.v ?? 0 }))
  return (
    <div style={{ padding: '0 12px 12px' }}>
      <TimeChart points={pts} series={[{ key: 'cur', name: 'Selected period', color: (t) => t.cat[0], type: 'line' }, { key: 'prev', name: 'Previous period (shifted)', color: (t) => t.text3, type: 'line' }]} interval={iv} from={from} to={to} height={210} label="Selected period compared with the one before" />
    </div>
  )
}
