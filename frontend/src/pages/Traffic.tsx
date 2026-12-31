import { useNavigate, useParams } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Rank, Segmented, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { Donut, TimeChart, type SeriesDef } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useNowSec, useScope } from '@/lib/scope'
import { DIRECTIONS, DIR_HINT, DIR_LABEL, DIR_SLUG, slugToDir, type Direction } from '@/lib/ml'
import { fmtAge, fmtBytes, fmtCompact, fmtInt, fmtPct, fmtTime } from '@/lib/format'

interface D {
  direction: Direction; interval: number; mix: { direction: string; events: number; sessions: number; bytes_up: number; bytes_down: number; denied: number }[]
  kpi: Record<string, number>; series: Record<string, number>[]; peers: any[]; assets: any[]; ports: any[]; apps: any[]; protocols: any[]; zones: any[]; basis: { basis: string; events: number }[]
  incidents?: { available: boolean; reason?: string | null; rows?: { id: string; key_value: string; severity: string; original_severity: string; risk_score: number; categories: string[]; last_seen: number; ai?: { summary: string; assessment: string; confidence: string; model: string } | null }[] }
  relationships: { available: boolean; reason?: string | null; rows?: any[]; history_starts?: number; note?: string }; method: { classification: string; nat?: string; bytes: string }
}

const SESS: SeriesDef[] = [{ key: 'sessions', name: 'Sessions', color: (t) => t.cat[0], stack: 's' }, { key: 'denied', name: 'Denied', color: (t) => t.sev.medium, stack: 's' }]
const BYTES: SeriesDef[] = [{ key: 'bytes_up', name: 'Sent by source', color: (t) => t.cat[2] }, { key: 'bytes_down', name: 'Returned to source', color: (t) => t.cat[0] }]

export default function Traffic() {
  const { dir: slug } = useParams(); const dir = slugToDir(slug)
  const nav = useNavigate(); const s = useScope(); const go = useGo(); const now = useNowSec()
  const q = useScoped<D>('/api/v4/traffic/direction', { direction: dir }, { refetchMs: 30_000 })
  const peerWord = dir === 'inbound' ? 'source' : 'destination'
  const assetWord = dir === 'inbound' ? 'Targeted asset' : dir === 'outbound' ? 'Internal asset' : 'Client asset'
  const ipCol = (k: string, header: string): Col<any> => ({ key: k, header, render: (r) => <Ent type="ip" value={r.key} /> })
  const peerCols: Col<any>[] = [ipCol('key', `Remote ${peerWord}`), { key: 'location', header: 'Location', render: (r) => r.location || <span className="dim">Not available</span> }, { key: 'events', header: 'Events', r: true, render: (r) => fmtInt(r.events) },
    { key: 'bytes_up', header: 'Sent', r: true, render: (r) => fmtBytes(r.bytes_up) }, { key: 'bytes_down', header: 'Returned', r: true, render: (r) => fmtBytes(r.bytes_down) }, { key: 'assets', header: 'Assets', r: true, render: (r) => fmtInt(r.assets) },
    { key: 'denied', header: 'Denied', r: true, render: (r) => fmtInt(r.denied) }, { key: 'first_seen', header: 'First seen', render: (r) => fmtTime(r.first_seen) }]
  const assetCols: Col<any>[] = [ipCol('key', assetWord), { key: 'events', header: 'Events', r: true, render: (r) => fmtInt(r.events) }, { key: 'bytes_up', header: 'Sent', r: true, render: (r) => fmtBytes(r.bytes_up) },
    { key: 'bytes_down', header: 'Returned', r: true, render: (r) => fmtBytes(r.bytes_down) }, { key: 'peers', header: 'Peers', r: true, render: (r) => fmtInt(r.peers) }, { key: 'ports', header: 'Ports', r: true, render: (r) => fmtInt(r.ports) },
    { key: 'denied', header: 'Denied', r: true, render: (r) => fmtInt(r.denied) }, { key: 'b', header: '', render: (r) => <button className="btn sm ghost" onClick={(e) => { e.stopPropagation(); go(`/ml/baseline/${encodeURIComponent(r.key)}`) }}>Baseline</button> }]
  return (
    <div className="page">
      <PageHead title={`${DIR_LABEL[dir]} traffic`} sub={DIR_HINT[dir]} actions={<Segmented<Direction> value={dir} onChange={(d) => go(`/traffic/${DIR_SLUG[d]}`)} items={DIRECTIONS.map((d) => ({ id: d, label: DIR_LABEL[d] }))} />} />
      <Async q={q} what="traffic by direction" rows={8}>{(d) => {
        const k = d.kpi, lag = k?.last_seen ? now - k.last_seen : null
        const total = d.mix.reduce((a, m) => a + m.events, 0)
        if (!k || !k.events) return <Empty title={`No ${DIR_LABEL[dir].toLowerCase()} traffic in this window`} hint="Widen the time range or clear a filter. This describes the stored logs only." />
        return (
          <div className="stack">
            <div className="grid g-kpi">
              <Kpi label="Sessions" value={fmtCompact(k.sessions)} sub={<span>{fmtCompact(k.events)} log events</span>} hint="Distinct (firewall, session id, start time), approximate" />
              <Kpi label="Sent by source" value={fmtBytes(k.bytes_up)} hint="Bytes from the session source (client) to the server" />
              <Kpi label="Returned to source" value={fmtBytes(k.bytes_down)} hint="Bytes from the server back to the client" />
              <Kpi label={`Unique ${peerWord}s`} value={fmtCompact(k.peers)} />
              <Kpi label={dir === 'inbound' ? 'Targeted assets' : 'Assets'} value={fmtCompact(k.assets)} />
              <Kpi label="Denied" tone={k.denied ? 'warn' : undefined} value={fmtCompact(k.denied)} sub={<span>{fmtPct(k.events ? (k.denied / k.events) * 100 : null)} of events</span>} />
              <Kpi label="Destination ports" value={fmtInt(k.dst_ports)} sub={<span>{fmtInt(k.applications)} applications</span>} />
              <Kpi label="NAT translated" value={fmtPct(k.events ? (k.nat_translated / k.events) * 100 : null, 0)} hint="Share of events where the firewall recorded a source or destination translation" />
            </div>
            <div className="note">Latest event in this view: <b>{fmtTime(k.last_seen)}</b> ({lag != null ? fmtAge(lag) : '—'}). A long gap here means delayed or missing telemetry, not an absence of threats.
              {d.basis.some((b) => b.basis !== 'zone') && <> Direction came from address ranges (a firewall zone was missing) for {fmtInt(d.basis.filter((b) => b.basis !== 'zone').reduce((a, b) => a + b.events, 0))} events.</>}</div>
            <div className="grid g-main">
              <Panel title="Sessions over time" sub={`${DIR_LABEL[dir]}, denied stacked`}><TimeChart points={d.series} series={SESS} interval={d.interval} from={s.from} to={s.to} label="Sessions over time" /></Panel>
              <Panel title="Direction mix" sub="All traffic in this window, by classified direction">
                <Donut label="Direction mix" data={d.mix.map((m) => ({ name: DIR_LABEL[m.direction] ?? m.direction, value: m.events }))} onSelect={(n) => { const e = DIRECTIONS.find((x) => DIR_LABEL[x] === n); if (e) go(`/traffic/${DIR_SLUG[e]}`) }} />
                <div className="dim" style={{ fontSize: 11.5 }}>{d.mix.map((m) => `${DIR_LABEL[m.direction] ?? m.direction} ${fmtPct(total ? (m.events / total) * 100 : null)}`).join(' · ')}</div>
              </Panel>
            </div>
            <Panel title="Bytes over time" sub="Sent by the session source vs returned by the server"><TimeChart points={d.series} series={BYTES} interval={d.interval} from={s.from} to={s.to} yFmt="bytes" label="Bytes over time" /></Panel>
            <div className="grid g-2">
              <Panel title={`Top remote ${peerWord}s`} sub={dir === 'outbound' ? 'By bytes sent' : 'By events'} flush><DataTable dense cols={peerCols} rows={d.peers} rowKey={(r) => r.key} onRow={(r) => nav(`/ip/${encodeURIComponent(r.key)}${location.search}`)} maxHeight={360} /></Panel>
              <Panel title={dir === 'inbound' ? 'Most targeted assets' : 'Most active assets'} sub="Click Baseline for the asset's normal behaviour" flush><DataTable dense cols={assetCols} rows={d.assets} rowKey={(r) => r.key} onRow={(r) => nav(`/ip/${encodeURIComponent(r.key)}${location.search}`)} maxHeight={360} /></Panel>
            </div>
            <div className="grid g-3">
              <Panel title="Destination ports" sub="Click to filter live traffic"><Rank onSelect={(p) => go('/live', { dport: p }, { keepFilters: true })} items={d.ports.map((p) => ({ key: String(p.port), label: <span className="mono">{p.port}/{p.protocol}{p.application ? ` · ${p.application}` : ''}</span>, value: p.events, sub: `${fmtBytes(p.bytes_up + p.bytes_down)}${p.denied ? ` · ${fmtInt(p.denied)} denied` : ''}` }))} /></Panel>
              <Panel title="Applications"><Rank onSelect={(a) => go('/live', { app: a }, { keepFilters: true })} items={d.apps.map((a) => ({ key: a.key, label: a.key || 'unknown', value: a.events, sub: fmtBytes(a.bytes) }))} /></Panel>
              <Panel title="Firewall zones" sub="Source zone to destination zone"><Rank items={d.zones.map((z, i) => ({ key: String(i), label: <span className="mono">{z.src_zone || '(none)'} → {z.dst_zone || '(none)'}</span>, value: z.events }))} /></Panel>
            </div>
            <Panel title={dir === 'inbound' ? 'New and rare sources' : 'New destinations and relationships'} sub="Relationships first seen in this window">
              {d.relationships.available ? (d.relationships.rows?.length
                ? <><DataTable dense cols={[ipCol('key', 'Remote address'), { key: 'assets', header: 'Assets that met it', r: true, render: (r) => fmtInt(r.assets) }, { key: 'first_seen', header: 'First seen', render: (r) => fmtTime(r.first_seen) }]} rows={d.relationships.rows} rowKey={(r) => r.key} onRow={(r) => nav(`/ip/${encodeURIComponent(r.key)}${location.search}`)} maxHeight={300} />
                  <div className="dim" style={{ marginTop: 6 }}>{d.relationships.note} History starts {fmtTime(d.relationships.history_starts)}. An unfamiliar address is not evidence of malice.</div></>
                : <Empty title="No first-seen relationships in this window" />)
                : <div className="note warn">Not available: {d.relationships.reason ?? 'the relationships table is not installed'}. First-seen tracking starts when the ML tables are installed and backfilled; nothing is estimated in the meantime.</div>}
            </Panel>
            {d.incidents?.available && (d.incidents.rows?.length ?? 0) > 0 && <Panel title="Incidents involving these assets" sub="Correlated incidents with the AI summary when one exists (advisory)" flush>
              <DataTable dense cols={[{ key: 'severity', header: 'Severity', render: (r: any) => <span className={`badge ${r.severity}`}>{r.severity}</span> }, { key: 'k', header: 'Asset', render: (r: any) => <Ent type="ip" value={r.key_value} /> }, { key: 'c', header: 'Detected', wrap: true, render: (r: any) => r.categories.map((c: string) => c.replace(/_/g, ' ')).join(', ') },
                { key: 'ai', header: 'AI summary (advisory)', wrap: true, render: (r: any) => (r.ai ? <span title={`${r.ai.model}, confidence ${r.ai.confidence}`}>{r.ai.summary}</span> : <span className="dim">none yet</span>) }]} rows={d.incidents.rows!} rowKey={(r: any) => r.id} onRow={(r: any) => nav(`/ml/alerts/${r.id}${location.search}`)} maxHeight={280} /></Panel>}
            <div className="dim" style={{ fontSize: 11.5 }}>Method: {d.method.classification} {d.method.nat} {d.method.bytes}</div>
          </div>
        )
      }}</Async>
    </div>
  )
}
