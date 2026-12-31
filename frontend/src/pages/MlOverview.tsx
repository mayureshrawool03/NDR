import { useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Rank, SevStack, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart, type SeriesDef } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useNowSec, useScope } from '@/lib/scope'
import { catLabel } from '@/lib/ml'
import { fmtAge, fmtInt, fmtTime } from '@/lib/format'

interface O {
  available: boolean; reason?: string; latest_traffic?: { latest: number; events: number }; by_severity?: { severity: string; n: number }[]; new_high_risk?: number
  top_sources?: any[]; top_assets?: any[]; trend?: { t: number; severity: string; n: number }[]; interval?: number; active_models?: any[]; last_successful_scoring?: number | null
  categories?: { category: string; n: number }[]; notification_delivery_24h?: { channel_id: string; status: string; n: number }[] | null
}
const SEV = ['critical', 'high', 'medium', 'low', 'informational']
const SERIES: SeriesDef[] = SEV.map((s) => ({ key: s, name: s === 'informational' ? 'Info' : s[0].toUpperCase() + s.slice(1), color: (t) => t.sev[s], stack: 's' }))

export default function MlOverview() {
  const s = useScope(); const go = useGo(); const nav = useNavigate(); const now = useNowSec()
  const q = useScoped<O>('/api/v4/ml/overview', {}, { refetchMs: 30_000 })
  return (
    <div className="page">
      <PageHead title="ML detections" sub="Anomalies found by robust statistics, deterministic rules and an Isolation Forest over real firewall flow data. Scores rank unusual behaviour; they are not probabilities and an anomaly is not a confirmed attack." />
      <Async q={q} what="ML detections" rows={8}>{(d) => {
        if (!d.available) return (
          <Panel title="ML detection engine is not active yet">
            <div className="note warn">{d.reason}</div>
            <div className="dim" style={{ marginTop: 8 }}>Traffic is still available under Inbound, Outbound and East-west. Latest traffic event: {d.latest_traffic?.latest ? `${fmtTime(d.latest_traffic.latest)} (${fmtAge(now - d.latest_traffic.latest)})` : 'not available'}.</div>
          </Panel>)
        const counts = Object.fromEntries(SEV.map((x) => [x, 0])) as Record<string, number>
        for (const r of d.by_severity ?? []) counts[r.severity] = Number(r.n)
        const total = Object.values(counts).reduce((a, b) => a + b, 0)
        const byT: Record<number, Record<string, number>> = {}
        for (const r of d.trend ?? []) (byT[r.t] ??= { t: r.t })[r.severity] = Number(r.n)
        const points = Object.values(byT) as Record<string, number>[]
        const delivery = (d.notification_delivery_24h ?? []).reduce<Record<string, Record<string, number>>>((a, r) => { (a[r.channel_id] ??= {})[r.status] = Number(r.n); return a }, {})
        const stale = d.last_successful_scoring ? now - d.last_successful_scoring : null
        const srcCols: Col<any>[] = [{ key: 'key', header: 'Address', render: (r) => <Ent type="ip" value={r.key} /> }, { key: 'detections', header: 'Detections', r: true, render: (r) => fmtInt(r.detections) }, { key: 'max_risk', header: 'Max risk', r: true, render: (r) => Math.round(r.max_risk) }]
        return (
          <div className="stack">
            <div className="grid g-kpi">
              <Kpi label="Detections" value={fmtInt(total)} sub={<span>in {s.rangeLabel.toLowerCase()}</span>} onClick={() => go('/ml/detections')} />
              <Kpi label="New high-risk" tone={d.new_high_risk ? 'crit' : undefined} value={fmtInt(d.new_high_risk)} sub={<span>high + critical, first seen in range</span>} onClick={() => go('/ml/detections', { sev: 'critical|high' })} />
              <Kpi label="Last successful scoring" value={d.last_successful_scoring ? fmtAge(stale) : 'Never'} tone={stale != null && stale > 900 ? 'warn' : undefined} sub={<span>{d.last_successful_scoring ? fmtTime(d.last_successful_scoring) : 'the scorer has not completed a run'}</span>} onClick={() => go('/ml/models')} />
              <Kpi label="Latest traffic event" value={d.latest_traffic?.latest ? fmtAge(now - d.latest_traffic.latest) : '—'} sub={<span>{d.latest_traffic?.latest ? fmtTime(d.latest_traffic.latest) : 'no data'}</span>} hint="If this is old, telemetry is delayed. That is different from having no detections." />
              <Kpi label="Active models" value={fmtInt(d.active_models?.length)} sub={<span>{d.active_models?.length ? 'Isolation Forest populations' : 'none promoted yet: statistics and rules only'}</span>} onClick={() => go('/ml/models')} />
            </div>
            <div className="grid g-main">
              <Panel title="Detections over time" sub="By severity, first-seen time">
                {points.length ? <TimeChart points={points} series={SERIES} interval={d.interval ?? 3600} from={s.from} to={s.to} label="Detections over time" /> : <Empty title="No detections in this window" hint="Nothing crossed the configured thresholds. This is not a guarantee that nothing happened, and a quiet scorer is shown on the left." />}
              </Panel>
              <Panel title="Severity"><SevStack counts={counts} onSelect={(sv) => go('/ml/detections', { sev: sv })} /></Panel>
            </div>
            <div className="grid g-3">
              <Panel title="Most anomalous source addresses" flush><DataTable dense cols={srcCols} rows={d.top_sources ?? []} rowKey={(r) => r.key} onRow={(r) => nav(`/ip/${encodeURIComponent(r.key)}${location.search}`)} empty={<Empty title="None" />} /></Panel>
              <Panel title="Most affected assets" flush><DataTable dense cols={srcCols.map((c, i) => (i === 0 ? { ...c, header: 'Asset' } : c))} rows={d.top_assets ?? []} rowKey={(r) => r.key} onRow={(r) => go(`/ml/baseline/${encodeURIComponent(r.key)}`)} empty={<Empty title="None" />} /></Panel>
              <Panel title="Detection categories"><Rank items={(d.categories ?? []).map((c) => ({ key: c.category, label: catLabel(c.category), value: Number(c.n) }))} onSelect={(c) => go('/ml/detections', { cat: c })} /></Panel>
            </div>
            <Panel title="Notification delivery, last 24 h" sub="Provider-confirmed outcomes only" actions={<button className="btn sm" onClick={() => go('/ml/alerts')}>Alert Center</button>}>
              {Object.keys(delivery).length ? <div className="row wrap" style={{ gap: 18 }}>{Object.entries(delivery).map(([ch, st]) => <div key={ch}><b>{ch}</b> <span className="dim">{Object.entries(st).map(([k, v]) => `${v} ${k}`).join(' · ')}</span></div>)}</div> : <div className="dim">No notifications were created in the last 24 hours (none were eligible, or no channel is enabled).</div>}
            </Panel>
          </div>)
      }}</Async>
    </div>
  )
}
