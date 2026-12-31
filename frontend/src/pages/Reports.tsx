import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FileDown, Printer, Trash2 } from 'lucide-react'
import { Async, DataTable, Empty, PageHead, Panel, Rank, SevStack, type Col } from '@/ui'
import { useApi, useScoped } from '@/lib/queries'
import { post } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { RANGES, useScope } from '@/lib/scope'
import { fmtBytes, fmtDur, fmtFull, fmtInt, fmtPct, fmtTime, delta } from '@/lib/format'

const SECTIONS = [
  { id: 'summary', label: 'Executive summary' }, { id: 'threats', label: 'Threat summary' }, { id: 'sources', label: 'Top source IPs (traffic and threats)' }, { id: 'talkers', label: 'Top talkers and applications' },
  { id: 'geo', label: 'Countries' }, { id: 'rules', label: 'Firewall rules and denies' }, { id: 'health', label: 'Data quality and limitations' },
] as const
type SecId = (typeof SECTIONS)[number]['id']
interface SavedReport { id: string; name: string; sections: SecId[]; range: string }

export default function Reports() {
  const s = useScope(); const { can } = useAuth(); const qc = useQueryClient()
  const [sections, setSections] = useState<SecId[]>(['summary', 'threats', 'sources', 'talkers', 'geo', 'rules', 'health']); const [name, setName] = useState('')
  const saved = useApi<SavedReport[]>('/api/workflow/list', { kind: 'v4_report' }, { stale: 30_000 })
  const save = useMutation({ mutationFn: () => post('/api/workflow/put', { kind: 'v4_report', id: `r${Date.now().toString(36)}`, data: { name: name.trim().slice(0, 80), sections, range: s.rangeId } }), onSuccess: () => { setName(''); void qc.invalidateQueries({ queryKey: ['v4', '/api/workflow/list'] }) } })
  const del = useMutation({ mutationFn: (id: string) => post('/api/workflow/delete', { kind: 'v4_report', id }), onSuccess: () => void qc.invalidateQueries({ queryKey: ['v4', '/api/workflow/list'] }) })
  const has = (id: SecId) => sections.includes(id)
  return (
    <div className="page">
      <PageHead title="Reports" sub="Point-in-time reports generated from ClickHouse for the selected time range. Use Print to save as PDF. Nothing here is pre-written: every number is queried when the report opens." actions={<span className="row"><button className="btn" title="Switch to the last 24 hours and open the PDF dialog" onClick={() => { s.setRange('24h'); setTimeout(() => window.print(), 2500) }}><FileDown size={14} />Daily report (24 h) PDF</button><button className="btn primary" onClick={() => window.print()}><Printer size={14} />Download PDF</button></span>} />
      <div className="grid g-side no-print" style={{ marginBottom: 12 }}>
        <Panel title="Report contents">
          <div className="row wrap">{SECTIONS.map((x) => <label key={x.id} className="chip" style={{ cursor: 'pointer', paddingRight: 10 }}><input type="checkbox" checked={has(x.id)} onChange={(e) => setSections((c) => (e.target.checked ? [...c, x.id] : c.filter((y) => y !== x.id)))} />{x.label}</label>)}</div>
          <div className="dim" style={{ marginTop: 8 }}>Time range is taken from the selector at the top ({s.rangeLabel}). Filters in the URL also apply.</div>
        </Panel>
        <Panel title="Saved report definitions" sub="Stored on the server; they save the sections and range, not the numbers">
          {can('report.generate') && <div className="row" style={{ marginBottom: 8 }}><input className="input grow" placeholder="Name this report" value={name} onChange={(e) => setName(e.target.value)} /><button className="btn sm primary" disabled={!name.trim() || save.isPending} onClick={() => save.mutate()}>Save</button></div>}
          {(saved.data?.data ?? []).length === 0 ? <div className="dim">None saved.</div> : (saved.data!.data).map((r) => <div className="row" key={r.id}><button className="btn sm ghost grow" style={{ justifyContent: 'flex-start' }} onClick={() => { setSections(r.sections); s.setRange(r.range) }}>{r.name}<span className="dim">· {RANGES.find((x) => x.id === r.range)?.label ?? r.range}</span></button>{can('report.generate') && <button className="btn sm icon ghost" onClick={() => del.mutate(r.id)} aria-label={`Delete ${r.name}`}><Trash2 size={13} /></button>}</div>)}
        </Panel>
      </div>
      {sections.length === 0 ? <Empty title="Pick at least one section" /> : <Report sections={sections} />}
    </div>
  )
}

function Report({ sections }: { sections: SecId[] }) {
  const s = useScope()
  const has = (i: SecId) => sections.includes(i)
  const ov = useScoped<any>('/api/v4/overview', { compare: true }, { enabled: has('summary') })
  const th = useScoped<any>('/api/v4/threats/summary', {}, { enabled: has('threats') })
  const topSrc = useScoped<any>('/api/v4/top', { kind: 'traffic', dim: 'src_ip', metric: 'bytes', limit: 10 }, { enabled: has('talkers') })
  const topDst = useScoped<any>('/api/v4/top', { kind: 'traffic', dim: 'dst_ip', metric: 'bytes', limit: 10 }, { enabled: has('talkers') })
  const topApp = useScoped<any>('/api/v4/top', { kind: 'traffic', dim: 'application', metric: 'bytes', limit: 10 }, { enabled: has('talkers') })
  const srcT = useScoped<any>('/api/v4/top', { kind: 'traffic', dim: 'src_ip', metric: 'events', limit: 20 }, { enabled: has('sources') })
  const srcH = useScoped<any>('/api/v4/top', { kind: 'threat', dim: 'src_ip', metric: 'events', limit: 20 }, { enabled: has('sources') })
  const geo = useScoped<any>('/api/v4/geo/countries', {}, { enabled: has('geo') })
  const rules = useScoped<any>('/api/v4/top', { kind: 'traffic', dim: 'rule', metric: 'denied', limit: 10 }, { enabled: has('rules') })
  const health = useApi<any>('/api/v4/health', {}, { enabled: has('health'), stale: 30_000 })
  const c = ov.data?.data.current, p = ov.data?.data.previous
  const row = (label: string, cur: number | undefined, prev: number | undefined, f: (n: number) => string = fmtInt) => ({ label, cur: cur == null ? '—' : f(cur), prev: prev == null ? '—' : f(prev), d: delta(cur, prev).text })
  const kpiRows = c ? [row('Traffic log events', c.traffic?.events, p?.traffic?.events), row('Unique sessions', c.traffic?.sessions, p?.traffic?.sessions), row('Allowed events', c.traffic?.allowed, p?.traffic?.allowed), row('Denied events', c.traffic?.denied, p?.traffic?.denied), row('Bytes', c.traffic?.bytes, p?.traffic?.bytes, fmtBytes), row('Unique source IPs', c.traffic?.src_ips, p?.traffic?.src_ips), row('Threat events', c.threat?.events, p?.threat?.events), row('Critical + high threats', c.threat?.critical_high, p?.threat?.critical_high), row('Countries observed', c.countries, p?.countries)] : []
  const kcols: Col<any>[] = [{ key: 'label', header: 'Metric', render: (r) => r.label }, { key: 'cur', header: 'This period', r: true, render: (r) => r.cur }, { key: 'prev', header: 'Previous period', r: true, render: (r) => r.prev }, { key: 'd', header: 'Change', r: true, render: (r) => r.d }]
  const t = th.data?.data
  const srcCols: Col<any>[] = [{ key: 'key', header: 'Source IP', render: (r) => <span className="mono">{r.key}</span> }, { key: 'events', header: 'Events', r: true, render: (r) => fmtInt(r.events) }, { key: 'bytes', header: 'Bytes', r: true, render: (r) => (r.bytes == null ? '—' : fmtBytes(r.bytes, 0)) }, { key: 'denied', header: 'Denied', r: true, render: (r) => (r.denied == null ? '—' : fmtInt(r.denied)) }]
  return (
    <div className="stack" id="report">
      <div className="panel" style={{ padding: 16 }}>
        <h2 style={{ fontSize: 20 }}>Network security report</h2>
        <div className="muted">Period: {fmtFull(s.from)} → {fmtFull(s.to)} ({fmtDur(s.spanSec)}) · Generated {fmtFull(Math.floor(Date.now() / 1000))}</div>
        <div className="dim" style={{ marginTop: 4 }}>Source: firewall traffic and threat logs in ClickHouse. Country values are firewall GeoIP, not attribution. Read-only.</div>
      </div>
      {has('summary') && <Panel title="Executive summary" q={ov} flush><Async q={ov} rows={6}>{() => <DataTable dense cols={kcols} rows={kpiRows} rowKey={(r) => r.label} />}</Async><div className="dim" style={{ padding: '6px 12px' }}>Previous period: {ov.data ? `${fmtTime(ov.data.data.previous_window.from)} → ${fmtTime(ov.data.data.previous_window.to)}` : ''}. Event counts, unique sessions and bytes are different measures.</div></Panel>}
      {has('threats') && <Panel title="Threat summary" q={th}><Async q={th} rows={6}>{(d) => !d.applicable ? <div className="note">Not applicable to the current filters.</div> : (
        <div className="stack"><SevStack counts={{ critical: d.totals.critical, high: d.totals.high, medium: d.totals.medium, low: d.totals.low, informational: d.totals.informational }} />
          <div className="grid g-2"><div><h4 className="dim">Top signatures</h4><Rank items={d.signatures.slice(0, 8).map((x: any) => ({ key: String(x.threat_id), label: x.threat_name, value: x.events, color: 'var(--sev-high)' }))} /></div><div><h4 className="dim">Repeat sources</h4><Rank items={d.repeat_sources.slice(0, 8).map((x: any) => ({ key: x.key, value: x.events, sub: x.country }))} empty="No repeat sources." /></div></div>
          <div className="note">The action column records what the firewall did. These logs cannot show whether an attack succeeded. {fmtInt(d.totals.enforced)} of {fmtInt(d.totals.events)} events carry an enforcement action; the rest were alert-only.</div></div>)}</Async></Panel>}
      {has('sources') && <div className="grid g-2">
        <Panel title="Top source IPs: traffic" sub="Ranked by events" q={srcT} flush><Async q={srcT} rows={6} isEmpty={(d: any) => !d.rows?.length} empty={<Empty title="No traffic events in this period" />}>{(d: any) => <DataTable dense cols={srcCols} rows={d.rows} rowKey={(r: any) => r.key} />}</Async></Panel>
        <Panel title="Top source IPs: threats" sub="Ranked by threat events" q={srcH} flush><Async q={srcH} rows={6} isEmpty={(d: any) => !d.rows?.length} empty={<Empty title="No threat events in this period" />}>{(d: any) => <DataTable dense cols={srcCols} rows={d.rows} rowKey={(r: any) => r.key} />}</Async></Panel>
      </div>}
      {has('talkers') && <div className="grid g-3"><Panel title="Top sources by bytes" q={topSrc}><Rank format={(n) => fmtBytes(n, 0)} items={(topSrc.data?.data.rows ?? []).map((r: any) => ({ key: r.key, value: r.bytes }))} /></Panel><Panel title="Top destinations by bytes" q={topDst}><Rank format={(n) => fmtBytes(n, 0)} items={(topDst.data?.data.rows ?? []).map((r: any) => ({ key: r.key, value: r.bytes, color: 'var(--c3)' }))} /></Panel><Panel title="Top applications by bytes" q={topApp}><Rank format={(n) => fmtBytes(n, 0)} items={(topApp.data?.data.rows ?? []).map((r: any) => ({ key: r.key, value: r.bytes, color: 'var(--c7)' }))} /></Panel></div>}
      {has('geo') && <Panel title="Countries" sub="Firewall GeoIP" q={geo}><Async q={geo} rows={6}>{(d) => <div className="grid g-2"><Rank items={d.rows.filter((r: any) => r.kind === 'country').slice(0, 10).map((r: any) => ({ key: r.key, label: r.name, value: r.events }))} /><div className="note">Coverage: {fmtPct(d.coverage.resolved_pct)} of endpoint locations resolve to a country; the remainder are internal ranges or unresolved values.</div></div>}</Async></Panel>}
      {has('rules') && <Panel title="Rules generating the most denies" q={rules}><Rank items={(rules.data?.data.rows ?? []).map((r: any) => ({ key: r.key, value: r.denied, color: 'var(--sev-medium)' }))} /></Panel>}
      {has('health') && <Panel title="Data quality and limitations" q={health}><Async q={health} rows={4}>{(d) => (
        <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4 }}>
          <li>Pipeline status: {d.summary.headline}. {d.summary.detail}</li>
          <li>GeoIP coverage (last hour of traffic): {fmtPct(d.geo.traffic_1h.resolved_pct)}. City, region and ASN are not recorded.</li>
          {d.fields.unrecognised_locations.length > 0 && <li>Some location values are not countries ({d.fields.unrecognised_locations.length} distinct), pointing to a parsing mismatch; those are excluded from country figures.</li>}
          <li>Reputation / threat-intelligence data is not integrated; reputation is unknown.</li>
          <li>Direction (inbound/outbound) is derived from firewall zones, with WAN treated as outside.</li>
        </ul>)}</Async></Panel>}
    </div>
  )
}
