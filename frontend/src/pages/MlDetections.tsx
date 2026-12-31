import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, PageHead, Pager, Panel, SevBadge, Segmented, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { DIRECTIONS, DIR_LABEL, STATUS_LABEL, STATUS_TONE, catLabel } from '@/lib/ml'
import { fmtTime } from '@/lib/format'

interface Row { detection_id: string; first_seen: number; last_seen: number; src_ip: string; dst_ip: string; asset: string; category: string; severity: string; risk_score: number; algorithm: string; model_name: string; model_version: string; observations: number; direction: string; headline: string; alert: { status: string; delivery_failed: boolean } | null }
interface D { available: boolean; reason?: string; rows: Row[]; total: number; by_severity: { severity: string; n: number }[]; by_category: { category: string; n: number }[] }
const SEVS = ['critical', 'high', 'medium', 'low', 'informational']

export default function MlDetections() {
  const s = useScope(); const nav = useNavigate()
  const sp = s.sp
  const sev = (sp.get('sev') ?? '').split('|').filter(Boolean), cat = (sp.get('cat') ?? '').split('|').filter(Boolean)
  const [dir, setDir] = useState<string>(''); const [text, setText] = useState(''); const [sort, setSort] = useState('time'); const [page, setPage] = useState(0); const size = 50
  const q = useScoped<D>('/api/v4/ml/detections', { severity: sev, category: cat, direction: dir || undefined, q: text || undefined, sort, limit: size, offset: page * size }, { refetchMs: 30_000 })
  const toggle = (v: string) => { s.patch({ sev: sev.includes(v) ? sev.filter((x) => x !== v) : [...sev, v] }); setPage(0) }
  const cols: Col<Row>[] = [
    { key: 'last_seen', header: 'Last seen', sort: 'time', render: (r) => fmtTime(r.last_seen) },
    { key: 'severity', header: 'Severity', sort: 'severity', render: (r) => <SevBadge s={r.severity} /> },
    { key: 'risk_score', header: 'Risk', sort: 'risk', r: true, render: (r) => <b title="0-100 ranking score, not a probability">{Math.round(r.risk_score)}</b> },
    { key: 'entity', header: 'Source / asset', render: (r) => <span className="stack" style={{ gap: 0 }}>{r.src_ip && <Ent type="ip" value={r.src_ip} />}{r.asset && r.asset !== r.src_ip && <span className="dim">→ <Ent type="ip" value={r.asset} /></span>}{!r.src_ip && r.dst_ip && <Ent type="ip" value={r.dst_ip} />}</span> },
    { key: 'direction', header: 'Direction', render: (r) => DIR_LABEL[r.direction] ?? r.direction },
    { key: 'category', header: 'Category', render: (r) => catLabel(r.category) },
    { key: 'headline', header: 'Observed behaviour', wrap: true, render: (r) => <span title={r.headline}>{r.headline?.slice(0, 140)}</span> },
    { key: 'model', header: 'Model', render: (r) => <span className="dim" title={r.algorithm}>{r.model_name ? `${r.model_name} ${r.model_version.slice(0, 8)}` : r.algorithm}</span> },
    { key: 'observations', header: 'Seen', r: true, render: (r) => r.observations },
    { key: 'status', header: 'Status', render: (r) => (r.alert ? <span className={`badge ${STATUS_TONE[r.alert.status] ?? 'neutral'}`}>{STATUS_LABEL[r.alert.status] ?? r.alert.status}</span> : <span className="dim" title="The notifier has not created an alert for this detection yet">pending</span>) },
  ]
  return (
    <div className="page">
      <PageHead title="Detection Explorer" sub="Every row is a stored detection with its evidence. Click one to open its incident: why it was raised, the baseline, the firewall events and the supporting traffic." />
      <Panel flush>
        <div className="row wrap" style={{ padding: '8px 12px', gap: 10 }}>
          {SEVS.map((v) => <button key={v} className={`btn sm ${sev.includes(v) ? 'primary' : ''}`} onClick={() => toggle(v)} aria-pressed={sev.includes(v)}>{v === 'informational' ? 'info' : v}</button>)}
          <Segmented value={dir} onChange={(v) => { setDir(v); setPage(0) }} items={[{ id: '', label: 'All directions' }, ...DIRECTIONS.map((d) => ({ id: d as string, label: DIR_LABEL[d] }))]} />
          <input className="input" style={{ width: 240 }} placeholder="IP, asset, category or detection id" value={text} onChange={(e) => { setText(e.target.value); setPage(0) }} aria-label="Search detections" />
          {cat.length > 0 && <button className="btn sm" onClick={() => s.patch({ cat: null })}>Category: {cat.map(catLabel).join(', ')} ✕</button>}
        </div>
        <Async q={q} what="detections" rows={8}>{(d) => !d.available ? <div className="note warn" style={{ margin: 12 }}>{d.reason}</div> : (
          <>
            <DataTable cols={cols} rows={d.rows} rowKey={(r) => r.detection_id} onRow={(r) => nav(`/ml/alerts/${(r as any).investigation_id || r.detection_id}${location.search}`)} sort={{ field: sort, dir: 'desc' }} onSort={(f) => { setSort(f); setPage(0) }} maxHeight="calc(100vh - 300px)" empty={<Empty title="No detections match" hint="Nothing in this window and filter set crossed the configured thresholds." />} />
            <Pager page={page} pageSize={size} hasMore={(page + 1) * size < d.total} total={d.total} onPage={setPage} />
          </>)}</Async>
      </Panel>
    </div>
  )
}
