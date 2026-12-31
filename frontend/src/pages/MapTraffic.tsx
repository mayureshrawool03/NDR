import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Rank, Segmented, SevStack, Tag, Tabs, type Col } from '@/ui'
import { WorldMap, type MapArc, type MapCountry } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useScope } from '@/lib/scope'
import { fmtBytes, fmtCompact, fmtInt, fmtPct, SEV_ORDER } from '@/lib/format'
import { EventTable, threatLinkParams, useColumnPrefs, useEvents, useOpenEvent, type Row } from './events'
import { Ent } from '@/ui/entity'

interface Agg { events: number; bytes: number; denied: number; threats: number; critical: number; high: number; medium: number; low: number; informational: number }
interface CRow { key: string; name: string; kind: string; lonlat: [number, number] | null; as_src: Agg; as_dst: Agg; events: number; bytes: number; denied: number; threats: number }
interface Countries { rows: CRow[]; coverage: { country: number; internal: number; placeholder: number; territory: number; unknown: number; total: number; resolved_pct: number | null; note: string }; source: string }
interface Flow { src: string; src_name: string; src_kind: string; src_lonlat: [number, number] | null; dst: string; dst_name: string; dst_kind: string; dst_lonlat: [number, number] | null; events: number; bytes: number; denied: number; threats: number }

export default function MapTraffic() {
  const s = useScope(); const go = useGo(); const nav = useNavigate(); const open = useOpenEvent()
  const [mode, setMode] = useState<'traffic' | 'threat'>('traffic'); const [metric, setMetric] = useState<'events' | 'bytes'>('events'); const [arcs, setArcs] = useState(true)
  const sel = s.sp.get('sel') ?? ''
  const setSel = (k: string) => s.patch({ sel: k === sel ? null : k })
  const cq = useScoped<Countries>('/api/v4/geo/countries'); const fq = useScoped<{ rows: Flow[]; drawable: number }>('/api/v4/geo/flows', { limit: 120 })
  const rows = cq.data?.data.rows ?? []
  const countries = rows.filter((r) => r.kind === 'country')
  const val = (r: CRow) => (mode === 'threat' ? r.threats : metric === 'bytes' ? r.bytes : r.events)
  const mapData = useMemo<MapCountry[]>(() => countries.map((r) => ({ key: r.key, value: val(r), label: r.name, tip: `<b>${r.name}</b><br/>${fmtInt(r.events)} traffic events · ${fmtBytes(r.bytes)}<br/>${fmtInt(r.denied)} denied (${fmtPct((r.denied / Math.max(1, r.events)) * 100, 1)}) · ${fmtInt(r.threats)} threat events<br/>Threat severity: ${fmtInt(r.as_src.critical + r.as_dst.critical)} critical · ${fmtInt(r.as_src.high + r.as_dst.high)} high · ${fmtInt(r.as_src.medium + r.as_dst.medium)} medium<br/><span style="opacity:.7">as source ${fmtInt(r.as_src.events)} events / ${fmtInt(r.as_src.threats)} threats<br/>as destination ${fmtInt(r.as_dst.events)} events / ${fmtInt(r.as_dst.threats)} threats</span>` })).filter((c) => c.value > 0),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [cq.data, mode, metric])
  const arcData = useMemo<MapArc[]>(() => !arcs ? [] : (fq.data?.data.rows ?? []).filter((f) => f.src_lonlat && f.dst_lonlat && f.src !== f.dst && (mode === 'threat' ? f.threats > 0 : f.events > 0)).slice(0, 80).map((f) => ({ from: f.src_lonlat!, to: f.dst_lonlat!, value: mode === 'threat' ? f.threats : metric === 'bytes' ? f.bytes : f.events, threat: mode === 'threat', tip: `<b>${f.src_name} → ${f.dst_name}</b><br/>${fmtInt(f.events)} traffic events · ${fmtBytes(f.bytes)} · ${fmtInt(f.denied)} denied<br/>${fmtInt(f.threats)} threat events` })),
    [fq.data, arcs, mode, metric])
  const top = [...countries].sort((a, b) => val(b) - val(a)).filter((r) => val(r) > 0).slice(0, 20)
  const cov = cq.data?.data.coverage
  const selRow = countries.find((r) => r.key === sel)

  const flowCols: Col<Flow>[] = [
    { key: 'src', header: 'Source', render: (f) => <span>{f.src_name}</span> }, { key: 'dst', header: 'Destination', render: (f) => <span>{f.dst_name}</span> },
    { key: 'ev', header: 'Events', r: true, render: (f) => fmtInt(f.events) }, { key: 'b', header: 'Bytes', r: true, render: (f) => fmtBytes(f.bytes) }, { key: 'd', header: 'Denied', r: true, render: (f) => fmtInt(f.denied) }, { key: 't', header: 'Threats', r: true, render: (f) => fmtInt(f.threats) },
  ]
  return (
    <div className="page">
      <PageHead title="Country traffic view" sub={<>Country-level activity from the firewall's own GeoIP fields. Country is <b>not</b> attribution: VPNs, proxies, cloud hosting, NAT and database errors distort it, and no country is treated as malicious because of where it is.</>}
        actions={<><button className="btn sm" onClick={() => nav({ pathname: '/map', search: location.search })}>← Threat investigation map</button><Segmented value={mode} onChange={setMode} items={[{ id: 'traffic', label: 'Traffic' }, { id: 'threat', label: 'Threats' }]} />{mode === 'traffic' && <Segmented value={metric} onChange={setMetric} items={[{ id: 'events', label: 'Events' }, { id: 'bytes', label: 'Bytes' }]} />}<Segmented value={s.sp.get('out') ?? 'all'} onChange={(v) => s.patch({ out: v === 'all' ? null : v })} items={[{ id: 'all', label: 'All' }, { id: 'allowed', label: 'Allowed' }, { id: 'denied', label: 'Denied' }]} /><button className={`btn sm ${arcs ? 'on' : ''}`} onClick={() => setArcs((a) => !a)} aria-pressed={arcs}>Arcs</button></>} />
      <div className="grid g-kpi" style={{ marginBottom: 12 }}>
        <Kpi loading={cq.isPending} label="Countries observed" value={fmtInt(countries.length)} />
        <Kpi loading={cq.isPending} label="GeoIP coverage" hint="Share of endpoint locations (source + destination of every event) that resolve to a real country. Private ranges and placeholders are counted separately." value={fmtPct(cov?.resolved_pct)} sub={cov && <span>{fmtPct((cov.internal / Math.max(1, cov.total)) * 100, 0)} internal · {fmtPct(((cov.unknown + cov.placeholder + cov.territory) / Math.max(1, cov.total)) * 100, 1)} unresolved</span>} />
        <Kpi loading={cq.isPending} label="Threat events with a country" value={fmtInt(countries.reduce((a, r) => a + r.threats, 0))} />
        <Kpi loading={fq.isPending} label="Drawable flows" hint="Country pairs where both ends have map coordinates" value={fmtInt(fq.data?.data.drawable)} />
      </div>
      <div className="grid g-side">
        <Panel title="World activity" sub={mode === 'threat' ? 'Threat events by country (source or destination)' : `Traffic ${metric} by country (source or destination)`} q={cq} flush>
          <div className="mapbox"><Async q={cq} rows={10} minH={520} isEmpty={(d) => !d.rows.length} empty={<Empty title="No located activity in this selection" />}>
            {() => <WorldMap countries={mapData} arcs={arcData} hue={mode} selected={sel} onCountry={setSel} height={520} label="World map of activity by country" />}
          </Async><div className="maplegend">Darker = more {mode === 'threat' ? 'threat events' : metric}. Scroll to zoom, drag to pan. Click a country to inspect it.</div></div>
        </Panel>
        <Panel title="Top countries" sub="Click to inspect" q={cq}>
          <Rank items={top.map((r) => ({ key: r.key, label: r.name, value: val(r), color: mode === 'threat' ? 'var(--sev-critical)' : undefined, sub: mode === 'traffic' && r.threats ? `${fmtInt(r.threats)} ${r.threats === 1 ? 'threat' : 'threats'} · ${fmtBytes(r.bytes, 0)}` : mode === 'traffic' ? fmtBytes(r.bytes, 0) : `${fmtInt(r.events)} traffic events`, text: mode === 'traffic' && metric === 'bytes' ? fmtBytes(val(r), 0) : fmtCompact(val(r)) }))} onSelect={setSel} empty="No countries with activity." />
          {cov && <div className="note" style={{ marginTop: 10 }}>{cov.note} Source: {cq.data?.data.source}</div>}
        </Panel>
      </div>

      <div style={{ height: 12 }} />
      {selRow ? <CountryDetail row={selRow} open={open} /> : (
        <div className="grid g-2">
          <Panel title="Top source countries" q={cq}><Rank items={[...countries].sort((a, b) => b.as_src.events + b.as_src.threats - (a.as_src.events + a.as_src.threats)).slice(0, 8).map((r) => ({ key: r.key, label: r.name, value: r.as_src.events + (mode === 'threat' ? 0 : 0) || r.as_src.threats }))} onSelect={setSel} /></Panel>
          <Panel title="Top destination countries" sub="Destination as logged. Inbound traffic to NAT-translated public addresses is attributed to the firewall's own country." q={cq}><Rank items={[...countries].sort((a, b) => b.as_dst.events - a.as_dst.events).slice(0, 8).map((r) => ({ key: r.key, label: r.name, value: r.as_dst.events }))} onSelect={setSel} /></Panel>
        </div>
      )}
      <div style={{ height: 12 }} />
      <Panel title="Country-to-country flows" sub="Internal address space is shown as 'Internal / private address space'. Click a row to open its traffic." q={fq} flush>
        <Async q={fq} rows={6} isEmpty={(d) => !d.rows.length}>
          {(d) => <DataTable dense cols={flowCols} rows={d.rows.slice(0, 25)} rowKey={(f) => f.src + f.dst} onRow={(f) => go('/live', { scc: f.src_kind === 'country' ? f.src : null, dcc: f.dst_kind === 'country' ? f.dst : null }, { keepFilters: true })} maxHeight={420} />}
        </Async>
      </Panel>
      {void nav}{void threatLinkParams}{void SEV_ORDER}
    </div>
  )
}

function CountryDetail({ row, open }: { row: CRow; open: (k: 'traffic' | 'threat', r: Row) => void }) {
  const go = useGo(); const nav = useNavigate(); const s = useScope()
  const [tab, setTab] = useState<'traffic' | 'threat'>(row.threats && !row.events ? 'threat' : 'traffic')
  const [page, setPage] = useState(0); const [cols] = useColumnPrefs(tab)
  const filters = { country: [row.key] }
  const ev = useEvents(tab, { page, pageSize: 50, sort: { field: 'event_time', dir: 'desc' }, filters })
  const sev = { critical: row.as_src.critical + row.as_dst.critical, high: row.as_src.high + row.as_dst.high, medium: row.as_src.medium + row.as_dst.medium, low: row.as_src.low + row.as_dst.low, informational: row.as_src.informational + row.as_dst.informational }
  const ips = useScoped<{ rows: { key: string; events: number }[] }>('/api/v4/top', { kind: 'traffic', dim: 'src_ip', metric: 'events', limit: 8 }, { scopeOverride: { filters: { src_country: [row.key] } } })
  return (
    <Panel title={<>{row.name} <Tag kind="evidence">Firewall GeoIP</Tag></>} sub={`${s.rangeLabel}`} actions={<><button className="btn sm" onClick={() => go('/live', { cc: row.key }, { keepFilters: true })}>Open in Live Traffic</button><button className="btn sm" onClick={() => go('/threats', { cc: row.key }, { keepFilters: true })}>Open in Threat Center</button><button className="btn sm ghost" onClick={() => nav({ search: (() => { const n = new URLSearchParams(s.sp); n.delete('sel'); return n.toString() })() })}>Close</button></>}>
      <div className="grid g-3" style={{ marginBottom: 10 }}>
        <div><div className="dim" style={{ fontSize: 11 }}>TRAFFIC</div><div className="num" style={{ fontSize: 20 }}>{fmtInt(row.events)} <span className="dim" style={{ fontSize: 12 }}>events</span></div><div className="muted">{fmtBytes(row.bytes)} · {fmtInt(row.denied)} denied</div><div className="dim">as source {fmtInt(row.as_src.events)} · as destination {fmtInt(row.as_dst.events)}</div></div>
        <div><div className="dim" style={{ fontSize: 11, marginBottom: 6 }}>THREAT SEVERITY ({fmtInt(row.threats)})</div><SevStack counts={sev} onSelect={(v) => go('/threats', { cc: row.key, sev: v }, { keepFilters: true })} /></div>
        <div><div className="dim" style={{ fontSize: 11, marginBottom: 4 }}>TOP SOURCE IPS IN THIS COUNTRY</div><Rank items={(ips.data?.data.rows ?? []).slice(0, 5).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.events }))} empty="None as a source." /></div>
      </div>
      <Tabs value={tab} onChange={(t) => { setTab(t); setPage(0) }} items={[{ id: 'traffic', label: 'Traffic events', count: fmtInt(row.events) }, { id: 'threat', label: 'Threat events', count: fmtInt(row.threats) }]} />
      <div style={{ margin: '0 -12px -12px' }}>
        <EventTable kind={tab} rows={ev.data?.data.rows ?? []} loading={ev.isPending} sort={{ field: 'event_time', dir: 'desc' }} onSort={() => undefined} page={page} pageSize={50} hasMore={!!ev.data?.data.hasMore} total={ev.data?.data.total} capped={ev.data?.data.totalCapped} onPage={setPage} colIds={cols}
          onRow={(r) => (tab === 'threat' ? nav(`/threats/detail?${new URLSearchParams(threatLinkParams(r))}`) : open('traffic', r))} maxHeight={380} empty={<Empty title={`No ${tab} events for ${row.name}`} />} />
      </div>
    </Panel>
  )
}
