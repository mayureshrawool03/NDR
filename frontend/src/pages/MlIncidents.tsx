import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, PageHead, Pager, Panel, SevBadge, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { STATUS_LABEL, STATUS_TONE, catLabel } from '@/lib/ml'
import { fmtDur, fmtTime } from '@/lib/format'

interface Row { id: string; key_type: string; key_value: string; severity: string; original_severity: string; risk_score: number; first_seen: number; last_seen: number; detections: number; categories: string[]; summary: string; alert: { status: string } | null }
interface D { available: boolean; reason?: string; rows: Row[]; total: number; by_severity: { severity: string; n: number }[] }
const SEVS = ['critical', 'high', 'medium', 'low', 'informational']

export default function MlIncidents() {
  const nav = useNavigate(); const s = useScope()
  const [sev, setSev] = useState<string[]>([]); const [text, setText] = useState(''); const [page, setPage] = useState(0); const size = 50
  const q = useScoped<D>('/api/v4/ml/incidents', { severity: sev, q: text || undefined, sort: 'severity', limit: size, offset: page * size }, { refetchMs: 30_000 })
  const cols: Col<Row>[] = [
    { key: 'severity', header: 'Severity', render: (r) => <SevBadge s={r.severity} /> },
    { key: 'original', header: 'Firewall (original)', render: (r) => (r.original_severity ? <SevBadge s={r.original_severity} /> : <span className="dim" title="No firewall threat event is part of this incident">none</span>) },
    { key: 'risk_score', header: 'Risk', r: true, render: (r) => <b title="0-100 ranking score, not a probability">{Math.round(r.risk_score)}</b> },
    { key: 'key', header: 'Source / asset', render: (r) => <span><span className="dim">{r.key_type === 'src' ? 'src ' : 'asset '}</span><Ent type="ip" value={r.key_value} /></span> },
    { key: 'categories', header: 'What was detected', wrap: true, render: (r) => r.categories.map(catLabel).join(', ') },
    { key: 'detections', header: 'Detections', r: true, render: (r) => r.detections },
    { key: 'when', header: 'First → last seen', render: (r) => `${fmtTime(r.first_seen)} → ${fmtTime(r.last_seen)} (${fmtDur(r.last_seen - r.first_seen)})` },
    { key: 'status', header: 'Status', render: (r) => (r.alert ? <span className={`badge ${STATUS_TONE[r.alert.status] ?? 'neutral'}`}>{STATUS_LABEL[r.alert.status] ?? r.alert.status}</span> : <span className="dim">pending</span>) },
  ]
  return (
    <div className="page">
      <PageHead title="Correlated incidents" sub="Related detections grouped per source or asset: firewall threat events, traffic behaviour and ML anomalies together. The firewall's own severity is shown beside the computed one and is never lowered." />
      <Panel flush>
        <div className="row wrap" style={{ padding: '8px 12px' }}>
          {SEVS.map((v) => <button key={v} className={`btn sm ${sev.includes(v) ? 'primary' : ''}`} onClick={() => { setSev((x) => (x.includes(v) ? x.filter((y) => y !== v) : [...x, v])); setPage(0) }}>{v === 'informational' ? 'info' : v}{q.data?.data.by_severity ? ` ${q.data.data.by_severity.find((b) => b.severity === v)?.n ?? 0}` : ''}</button>)}
          <input className="input" style={{ width: 260 }} placeholder="IP, category or incident id" value={text} onChange={(e) => { setText(e.target.value); setPage(0) }} aria-label="Search incidents" />
          <span className="dim">{s.rangeLabel}</span>
        </div>
        <Async q={q} what="incidents" rows={8}>{(d) => !d.available ? <div className="note warn" style={{ margin: 12 }}>{d.reason}</div> : (
          <><DataTable cols={cols} rows={d.rows} rowKey={(r) => r.id} onRow={(r) => nav(`/ml/alerts/${r.id}${location.search}`)} maxHeight="calc(100vh - 300px)" empty={<Empty title="No incidents in this window" hint="Nothing was correlated above the configured thresholds. That is not a guarantee that nothing happened." />} />
            <Pager page={page} pageSize={size} hasMore={(page + 1) * size < d.total} total={d.total} onPage={setPage} /></>)}</Async>
      </Panel>
    </div>
  )
}
