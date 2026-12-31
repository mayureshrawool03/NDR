import { useMemo, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Async, DataTable, Empty, PageHead, Panel, SevBadge, Segmented, type Col } from '@/ui'
import { EChart, TOOLTIP, type Theme } from '@/charts/EChart'
import { useScoped } from '@/lib/queries'
import { useGo, useScope } from '@/lib/scope'
import { catLabel } from '@/lib/ml'
import { fmtAxis, fmtBytes, fmtCompact, fmtFull, fmtInt, fmtTime } from '@/lib/format'

interface B { available: boolean; reason?: string; entity: string; series: Record<string, { t: number; v: number }[]>; baselines: any[]; population_baselines: any[]; baseline_level: 'entity' | 'population' | 'none'; detections: any[]; note: string }
const GROUPS: Record<string, { label: string; metrics: string[] }> = {
  out: { label: 'Outbound', metrics: ['out_sessions', 'out_up', 'out_down', 'out_peers', 'out_dports', 'out_denied', 'out_new_peers'] },
  in: { label: 'Inbound', metrics: ['in_sessions', 'in_up', 'in_down', 'in_peers', 'in_dports', 'in_denied'] },
  ew: { label: 'East-west', metrics: ['ewc_sessions', 'ewc_peers', 'ewc_dports', 'ewc_new_peers', 'ews_sessions', 'ews_peers'] },
}
const isBytes = (m: string) => /_up$|_down$/.test(m)
const NAME: Record<string, string> = { sessions: 'Sessions', up: 'Bytes sent by source', down: 'Bytes returned', peers: 'Distinct peers', dports: 'Distinct ports', denied: 'Denied sessions', new_peers: 'First-seen peers' }

function MetricChart({ metric, points, base, from, to, marks }: { metric: string; points: { t: number; v: number }[]; base: any | null; from: number; to: number; marks: { a: number; b: number }[] }) {
  const fmt = (v: number) => (isBytes(metric) ? fmtBytes(v, 1) : fmtCompact(v))
  const build = (t: Theme) => ({
    animation: false, color: [t.cat[0]], grid: { left: 8, right: 14, top: 10, bottom: 4, containLabel: true },
    tooltip: { ...TOOLTIP(t), trigger: 'axis', formatter: (ps: any[]) => `${fmtFull(ps[0].value[0] / 1000)}<br/>${ps[0].marker}measured <b>${isBytes(metric) ? fmtBytes(ps[0].value[1]) : fmtInt(ps[0].value[1])}</b>` },
    xAxis: { type: 'time', min: from * 1000, max: to * 1000, axisLabel: { color: t.text3, fontSize: 11, hideOverlap: true, formatter: (v: number) => fmtAxis(v, to - from) }, axisLine: { lineStyle: { color: t.lineStrong } }, splitLine: { show: false } },
    yAxis: { type: 'value', minInterval: isBytes(metric) ? undefined : 1, axisLabel: { color: t.text3, fontSize: 11, formatter: fmt }, splitLine: { lineStyle: { color: t.line } } },
    series: [{ type: 'bar', symbol: 'none', barMaxWidth: 6, data: points.map((p) => [p.t * 1000, p.v]),
      markLine: base ? { silent: true, symbol: 'none', label: { color: t.text2, fontSize: 11, position: 'insideEndTop', formatter: (x: any) => x.name }, lineStyle: { type: 'dashed' },
        data: [{ yAxis: base.median, name: `typical ${fmt(base.median)}`, lineStyle: { color: t.allow } }, { yAxis: base.p95, name: `95th pct ${fmt(base.p95)}`, lineStyle: { color: t.sev.medium } }] } : undefined,
      markArea: marks.length ? { silent: true, itemStyle: { color: 'rgba(220,38,38,.12)' }, data: marks.map((m) => [{ xAxis: m.a * 1000 }, { xAxis: m.b * 1000 }]) } : undefined }],
  })
  return <EChart build={build} height={150} deps={[points, base, from, to, marks]} ariaLabel={`${metric} over time`} />
}

export default function MlBaseline() {
  const { ip = '' } = useParams(); const s = useScope(); const go = useGo(); const nav = useNavigate()
  const [grp, setGrp] = useState<keyof typeof GROUPS>('out')
  const q = useScoped<B>('/api/v4/ml/baseline', { entity: ip, metrics: Object.values(GROUPS).flatMap((g) => g.metrics) })
  const metrics = GROUPS[grp].metrics
  const detCols: Col<any>[] = [{ key: 'severity', header: 'Severity', render: (r) => <SevBadge s={r.severity} /> }, { key: 'category', header: 'Category', render: (r) => catLabel(r.category) }, { key: 'risk_score', header: 'Risk', r: true, render: (r) => Math.round(r.risk_score) }, { key: 'first_seen', header: 'First seen', render: (r) => fmtTime(r.first_seen) }]
  const hourly = useMemo(() => (q.data?.data.baselines ?? []).filter((r) => Number(r.bucket) < 24), [q.data])
  return (
    <div className="page">
      <PageHead title={<>Asset baseline <span className="mono">{ip}</span></>} sub="Measured per-window values against the asset's normal range. Measured values are facts; the dashed lines are historical estimates (median and 95th percentile) and are labelled by how specific they are."
        actions={<><button className="btn" onClick={() => nav(`/ip/${encodeURIComponent(ip)}${location.search}`)}>IP investigation</button><Segmented value={grp} onChange={setGrp} items={Object.entries(GROUPS).map(([id, g]) => ({ id, label: g.label }))} /></>} />
      <Async q={q} what="the baseline" rows={8}>{(d) => {
        if (!d.available) return <Panel title="Baseline not available"><div className="note warn">{d.reason}</div></Panel>
        const rows = d.baselines.filter((r) => Number(r.bucket) === 255), pop = d.population_baselines.filter((r) => Number(r.bucket) === 255)
        const marks = d.detections.map((x) => ({ a: x.first_seen, b: x.last_seen }))
        const bl = (m: string) => rows.find((r) => r.metric === m) ?? pop.find((r) => r.metric === m) ?? null
        const any = metrics.some((m) => d.series[m]?.length)
        return (
          <div className="stack">
            <div className={`note ${d.baseline_level === 'entity' ? '' : 'warn'}`}>{d.note}</div>
            {!any ? <Empty title={`No ${GROUPS[grp].label.toLowerCase()} activity recorded for this address in the window`} hint="Only dimensions supported by the telemetry are shown. An asset with no sessions in this direction has no values to plot." /> : (
              <div className="grid g-2">{metrics.filter((m) => d.series[m]?.length).map((m) => (
                <Panel key={m} title={NAME[m.split('_').slice(1).join('_')] ?? m} sub={bl(m) ? `${d.baseline_level === 'entity' && rows.find((r) => r.metric === m) ? 'asset' : 'population'} baseline from ${fmtInt(bl(m).n_samples)} windows` : 'no baseline for this metric'}>
                  <MetricChart metric={m} points={d.series[m]} base={bl(m)} from={s.from} to={s.to} marks={marks} /></Panel>))}</div>)}
            {hourly.length > 0 && <Panel title="Normal operating hours" sub="Median outbound sessions by hour of day (IST), from the asset's own history">
              <div className="row" style={{ gap: 3, alignItems: 'flex-end', height: 80 }}>{Array.from({ length: 24 }, (_, h) => { const r = hourly.find((x) => x.metric === 'out_sessions' && Number(x.bucket) === h); const mx = Math.max(1, ...hourly.filter((x) => x.metric === 'out_sessions').map((x) => Number(x.median))); return <div key={h} title={`${h}:00 IST: ${r ? fmtInt(r.median) : 'no data'}`} style={{ flex: 1, height: `${r ? Math.max(3, (Number(r.median) / mx) * 100) : 2}%`, background: r ? 'var(--c1)' : 'var(--line)', borderRadius: 2 }} /> })}</div>
              <div className="dim" style={{ marginTop: 4 }}>Hour buckets need several days of history to be trustworthy; day-of-week patterns are not modelled until a week of history exists.</div></Panel>}
            <Panel title="Anomalous periods" sub="Detections for this address in the window" flush><DataTable dense cols={detCols} rows={d.detections} rowKey={(r) => r.detection_id} onRow={(r) => go(`/ml/alerts/${r.detection_id}`)} empty={<Empty title="No detections for this address in the window" />} /></Panel>
          </div>)
      }}</Async>
    </div>
  )
}
