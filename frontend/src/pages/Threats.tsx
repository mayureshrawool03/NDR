import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search } from 'lucide-react'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Rank, Segmented, SevBadge, SevStack, ErrorBox, type Col } from '@/ui'
import { Ent, useDebounced } from '@/ui/entity'
import { TimeChart } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useScope } from '@/lib/scope'
import { fmtFull, fmtInt, fmtTime, SEV_COLOR } from '@/lib/format'
import { ColumnMenu, CountryCell, EventTable, threatLinkParams, useColumnPrefs, useEvents, useOpenEvent, type Row } from './events'
import { ExportButton, NotApplicable, THREAT_SERIES } from './shared'
import { SavedSearches } from './saved'

interface Summary {
  applicable: boolean; totals: any; categories: any[]; signatures: any[]; actions: { key: string; events: number }[]; ports: any[]; repeat_sources: any[]; targeted_assets: any[]
  source_countries: { key: string; name: string; kind: string; events: number }[]; applications: any[]; subtypes: { key: string; events: number }[]
}

export default function Threats() {
  const s = useScope(); const go = useGo(); const nav = useNavigate(); const open = useOpenEvent()
  const sum = useScoped<Summary>('/api/v4/threats/summary')
  const ts = useScoped<{ points: any[]; interval: number; applicable: boolean }>('/api/v4/timeseries', { kind: 'threat' })
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(50)
  const [sort, setSort] = useState<{ field: string; dir: 'asc' | 'desc' }>({ field: 'event_time', dir: 'desc' })
  const [cols, setCols, resetCols] = useColumnPrefs('threat')
  const [text, setText] = useState(s.sp.get('q') ?? ''); const dtext = useDebounced(text, 400)
  useEffect(() => { if (dtext !== (s.sp.get('q') ?? '')) s.patch({ q: dtext || null }, { replace: true }) }, [dtext]) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => setPage(0), [s.sp.toString().replace(/&?ev=[^&]*/, '')]) // eslint-disable-line react-hooks/exhaustive-deps
  const ev = useEvents('threat', { page, pageSize, sort })
  const t = sum.data?.data.totals
  const d = sum.data?.data
  const sevCounts: Record<string, number> = t ? { critical: t.critical, high: t.high, medium: t.medium, low: t.low, informational: t.informational } : ({} as Record<string, number>)
  const sevSel = s.sp.get('sev')?.split('|') ?? []
  const bucket = (tt: number, iv: number) => ({ r: 'c', from: tt, to: tt + iv })
  const sigCols: Col<any>[] = [
    { key: 'sev', header: 'Severity', render: (r) => <SevBadge s={r.severity} /> },
    { key: 'name', header: 'Signature', render: (r) => <span title={r.threat_name}>{r.threat_name}</span> },
    { key: 'cat', header: 'Category', render: (r) => r.category || '—' },
    { key: 'events', header: 'Events', r: true, render: (r) => fmtInt(r.events) },
    { key: 'src', header: 'Sources', r: true, render: (r) => fmtInt(r.sources) },
    { key: 'dst', header: 'Targets', r: true, render: (r) => fmtInt(r.targets) },
    { key: 'act', header: 'Actions', render: (r) => (r.actions as string[]).join(', ') },
    { key: 'last', header: 'Last seen', render: (r) => fmtTime(r.last_seen) },
  ]

  return (
    <div className="page">
      <PageHead title="Threat Center" sub="Detections recorded by the firewall's threat logs. A threat event is the firewall's own finding; the action column states what the firewall did, not whether an attack succeeded." actions={<><SavedSearches page="threats" /><ExportButton kind="threat" filename="threat-events.csv" /></>} />
      {sum.isError && !d && <Panel><ErrorBox error={sum.error} onRetry={() => void sum.refetch()} what="the threat summary" /></Panel>}
      {d && !d.applicable && <NotApplicable what="threat" />}
      <div className="grid g-kpi" style={{ marginBottom: 12 }}>
        <Kpi loading={sum.isPending} label="Threat events" value={fmtInt(t?.events)} sub={t?.last_seen ? <span>last {fmtTime(t.last_seen)}</span> : undefined} />
        <Kpi loading={sum.isPending} label="Critical" tone={t?.critical ? 'crit' : undefined} value={fmtInt(t?.critical)} onClick={() => s.patch({ sev: 'critical' })} />
        <Kpi loading={sum.isPending} label="High" value={fmtInt(t?.high)} onClick={() => s.patch({ sev: 'high' })} />
        <Kpi loading={sum.isPending} label="Distinct signatures" value={fmtInt(t?.signatures)} />
        <Kpi loading={sum.isPending} label="Unique sources" value={fmtInt(t?.sources)} sub={t && <span>→ {fmtInt(t.targets)} targets</span>} />
        <Kpi loading={sum.isPending} label="Enforcement actions" hint="Events whose action is not 'alert' (for example reset-server, reset-both, drop, block-ip). 'alert' means detected and logged only." value={fmtInt(t?.enforced)} sub={t && <span>{fmtInt(t.events - t.enforced)} alert-only</span>} />
      </div>

      <div className="grid g-main" style={{ marginBottom: 12 }}>
        <Panel title="Threat events over time" sub="Click a bar to zoom into that bucket" q={ts}>
          <Async q={ts} rows={5} minH={230} isEmpty={(x) => x.applicable && !x.points.length} empty={<Empty title="No threat events in this window" hint="Widen the range or clear filters. An empty result is not a statement that no attack occurred." />}>
            {(x) => <TimeChart points={x.points} series={THREAT_SERIES} interval={x.interval} from={s.from} to={s.to} label="Threat events over time" height={230} onBucket={(tt) => s.patch(bucket(tt, x.interval))} />}
          </Async>
        </Panel>
        <Panel title="Severity" sub="Click to filter" q={sum}>
          <SevStack counts={sevCounts} onSelect={(v) => s.patch({ sev: sevSel.length === 1 && sevSel[0] === v ? null : v })} />
          <div className="dim" style={{ margin: '12px 0 4px', fontSize: 11, textTransform: 'uppercase', letterSpacing: '.07em' }}>Firewall action</div>
          <Rank items={(d?.actions ?? []).map((a) => ({ key: a.key, value: a.events, color: a.key === 'alert' ? 'var(--sev-info)' : 'var(--sev-high)' }))} onSelect={(k) => s.patch({ act: k })} />
          <div className="dim" style={{ margin: '12px 0 4px', fontSize: 11, textTransform: 'uppercase', letterSpacing: '.07em' }}>Log subtype</div>
          <Rank items={(d?.subtypes ?? []).map((a) => ({ key: a.key, value: a.events }))} />
        </Panel>
      </div>

      <div className="grid g-3" style={{ marginBottom: 12 }}>
        <Panel title="Categories" q={sum}><Rank items={(d?.categories ?? []).slice(0, 10).map((c) => ({ key: c.key, value: c.events, color: c.critical ? 'var(--sev-critical)' : c.high ? 'var(--sev-high)' : 'var(--sev-medium)', sub: `${c.sources} src` }))} onSelect={(k) => s.patch({ cat: k })} /></Panel>
        <Panel title="Targeted ports" sub="Destination port as logged" q={sum}><Rank items={(d?.ports ?? []).slice(0, 10).map((p) => ({ key: String(p.port), label: <Ent type="port" value={p.port} />, value: p.events, sub: (p.apps as string[])?.[0], color: 'var(--c4)' }))} onSelect={(k) => s.patch({ dport: k })} /></Panel>
        <Panel title="Applications" q={sum}><Rank items={(d?.applications ?? []).slice(0, 10).map((p) => ({ key: p.key, value: p.events, sub: p.protocol, color: 'var(--c3)' }))} onSelect={(k) => s.patch({ app: k })} /></Panel>
      </div>

      <div className="grid g-3" style={{ marginBottom: 12 }}>
        <Panel title="Repeat source IPs" sub="Two or more events" q={sum}>
          <Rank items={(d?.repeat_sources ?? []).slice(0, 8).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.events, sub: `${r.signatures} sig · ${r.country}`, color: SEV_COLOR[r.max_severity] }))} onSelect={(k) => s.patch({ src: k })} empty="No source repeated in this window." />
        </Panel>
        <Panel title="Most targeted assets" sub="Destination as logged; NAT address shown when it differs" q={sum}>
          <Rank items={(d?.targeted_assets ?? []).slice(0, 8).map((r) => ({ key: r.key, label: <><Ent type="ip" value={r.key} />{r.nat_dst_ip && r.nat_dst_ip !== r.key && r.nat_dst_ip !== '0.0.0.0' && <span className="dim"> → {r.nat_dst_ip}</span>}</>, value: r.events, sub: `${r.signatures} sig`, color: SEV_COLOR[r.max_severity] }))} onSelect={(k) => s.patch({ dst: k })} />
        </Panel>
        <Panel title="Source countries" sub="Firewall-recorded; not attribution" q={sum}>
          <Rank items={(d?.source_countries ?? []).filter((c) => c.kind === 'country').slice(0, 8).map((c) => ({ key: c.key, label: c.name, value: c.events, color: 'var(--sev-high)' }))} onSelect={(k) => s.patch({ scc: k })} />
        </Panel>
      </div>

      <Panel title="Top recurring threat signatures" sub="Click a row to filter the event list below" q={sum} flush className="">
        <Async q={sum} rows={5} isEmpty={(x) => x.applicable && !x.signatures.length} empty={<Empty title="No signatures in this selection" />}>
          {(x) => <DataTable dense cols={sigCols} rows={x.signatures} rowKey={(r) => String(r.threat_id) + r.threat_name} onRow={(r) => s.patch({ tid: r.threat_id })} maxHeight={320} />}
        </Async>
      </Panel>

      <div style={{ height: 12 }} />
      <Panel title="Threat events" sub={ev.data?.data.total != null ? `${ev.data.data.totalCapped ? '≥ ' : ''}${fmtInt(ev.data.data.total)} matching` : undefined} flush q={ev}
        actions={<><div style={{ position: 'relative' }}><Search size={13} style={{ position: 'absolute', left: 8, top: 7, color: 'var(--text-3)' }} /><input className="input" style={{ height: 26, paddingLeft: 26, width: 240 }} placeholder="Threat name, IP, category…" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search threats" /></div>
          <Segmented value={sevSel.length === 1 ? sevSel[0] : sevSel.length ? 'multi' : 'all'} onChange={(v) => s.patch({ sev: v === 'all' || v === 'multi' ? null : v })} items={[{ id: 'all', label: 'All' }, { id: 'critical', label: 'Critical' }, { id: 'high', label: 'High' }, { id: 'medium', label: 'Medium' }, { id: 'low', label: 'Low' }]} />
          <ColumnMenu kind="threat" ids={cols} onChange={setCols} onReset={resetCols} /></>}>
        {ev.isError && !ev.data ? <ErrorBox error={ev.error} onRetry={() => void ev.refetch()} what="threat events" /> : (
          <EventTable kind="threat" rows={ev.data?.data.rows ?? []} loading={ev.isPending} sort={sort} onSort={(f) => { setSort((c) => (c.field === f ? { field: f, dir: c.dir === 'desc' ? 'asc' : 'desc' } : { field: f, dir: 'desc' })); setPage(0) }}
            page={page} pageSize={pageSize} hasMore={!!ev.data?.data.hasMore} total={ev.data?.data.total} capped={ev.data?.data.totalCapped} onPage={setPage} onSize={(n) => { setPageSize(n); setPage(0) }} busy={ev.isFetching} colIds={cols}
            onRow={(r: Row) => nav(`/threats/detail?${new URLSearchParams({ ...threatLinkParams(r), ...(s.sp.get('r') ? { r: s.sp.get('r')! } : {}) })}`)} maxHeight={520}
            empty={<Empty title="No threat events match" hint={<>Nothing between {fmtFull(s.from)} and {fmtFull(s.to)} matches the filters.</>} />} />)}
      </Panel>
      {void go}{void open}{void CountryCell}
    </div>
  )
}
