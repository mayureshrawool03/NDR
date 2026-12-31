import { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Async, DataTable, Empty, PageHead, Pager, Panel, SevBadge, Tabs, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useApi } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { DIR_LABEL, STATUS_LABEL, catLabel, useMlPost } from '@/lib/ml'
import { fmtAge, fmtTime } from '@/lib/format'
import { useNowSec } from '@/lib/scope'
import { cap, critTone, ENVIRONMENTS, type TargetView } from '@/lib/inventory'

interface A { rows: any[]; total: number; counts: { status: string; severity: string; n: number }[] }
interface O { rows: any[]; health: any[] }
const TABS = [['new', 'Active'], ['acknowledged', 'Acknowledged'], ['investigating', 'Investigating'], ['resolved', 'Resolved'], ['false_positive', 'False positives']] as const
type Tab = (typeof TABS)[number][0]

export default function AlertCenter() {
  const nav = useNavigate(); const [sp, setSp] = useSearchParams(); const server = sp.get('server') || undefined; const { can, state } = useAuth(); const me = state.status === 'ready' ? state.me.user.login_id : ''; const now = useNowSec()
  const [tab, setTab] = useState<Tab>('new'); const [sev, setSev] = useState<string[]>([]); const [page, setPage] = useState(0); const [text, setText] = useState(''); const [who, setWho] = useState(''); const [env, setEnv] = useState(''); const [unmapped, setUnmapped] = useState(false); const size = 50
  const q = useApi<A>('/api/v4/ml/alerts', { status: [tab], severity: sev, q: text || undefined, assignee: who || undefined, server, environment: env || undefined, unmapped: unmapped || undefined, sort: 'severity', limit: size, offset: page * size }, { refetchMs: 15_000 })
  const all = useApi<A>('/api/v4/ml/alerts', { limit: 1 }, { refetchMs: 15_000 })
  const out = useApi<O>('/api/v4/ml/notify/outbox', { limit: 40 }, { refetchMs: 15_000 })
  const retry = useMlPost('/api/v4/ml/notify/retry')
  const counts = (st: string) => (all.data?.data.counts ?? []).filter((c) => c.status === st).reduce((a, c) => a + Number(c.n), 0)
  const cols: Col<any>[] = [
    { key: 'last_seen', header: 'Last seen', render: (r) => fmtTime(r.last_seen) },
    { key: 'severity', header: 'Severity', render: (r) => <SevBadge s={r.severity} /> },
    { key: 'risk', header: 'Risk', r: true, render: (r) => (r.calc_risk != null ? <span title={`Calculated incident risk ${Math.round(r.calc_risk)} (${r.calc_level}); detection engine score ${Math.round(r.risk)}`}>{Math.round(r.calc_risk)}</span> : Math.round(r.risk)) },
    { key: 'category', header: 'Category', render: (r) => catLabel(r.category) },
    { key: 'asset', header: 'Source / asset', render: (r) => <span>{r.src_ip && <Ent type="ip" value={r.src_ip} />}{r.asset && r.asset !== r.src_ip && <span className="dim"> → <Ent type="ip" value={r.asset} /></span>}</span> },
    { key: 'server', header: 'Target server', render: (r) => { const t: TargetView[] = Array.isArray(r.targets) ? r.targets : []; const p = t.find((x) => x.status === 'resolved') ?? t[0]; return !p ? <span className="dim">Unknown</span> : p.status === 'resolved' ? <span title={`${p.hostname ?? ''} · ${cap(p.environment)} · ${cap(p.criticality)} criticality`}><b>{p.name}</b> <span className={`pill ${critTone(p.criticality) ?? ''}`}>{cap(p.environment)}</span>{t.length > 1 && <span className="dim"> +{t.length - 1}</span>}</span> : <span className="dim" title={p.reason}>Unknown ({p.published_ip || p.internal_ip}){t.length > 1 ? ` +${t.length - 1}` : ''}</span> } },
    { key: 'direction', header: 'Direction', render: (r) => DIR_LABEL[r.direction] ?? r.direction },
    { key: 'headline', header: 'Why', wrap: true, render: (r) => <span title={r.headline}>{String(r.headline ?? '').slice(0, 120)}</span> },
    { key: 'assignee', header: 'Owner', render: (r) => (r.assignee ? <span>{r.assignee}</span> : <span className="dim">unassigned</span>) },
    { key: 'notified', header: 'Notified', render: (r) => (r.delivery_failed ? <span className="badge bad" title="Every delivery attempt failed">delivery failed</span> : r.first_notified_at ? <span className="dim">{fmtAge(now - r.first_notified_at)}</span> : <span className="dim">in-app only</span>) },
    { key: 'esc', header: '', render: (r) => (r.escalated ? <span className="badge warn">escalated</span> : null) },
  ]
  const outCols: Col<any>[] = [
    { key: 'created_at', header: 'Queued', render: (r) => fmtTime(r.created_at) }, { key: 'channel_id', header: 'Channel' }, { key: 'kind', header: 'Kind' },
    { key: 'status', header: 'Status', render: (r) => <span className={`badge ${r.status === 'sent' ? 'ok' : r.status === 'dead' ? 'bad' : r.status === 'cancelled' ? 'neutral' : 'warn'}`}>{r.status}</span> },
    { key: 'attempts', header: 'Attempts', r: true, render: (r) => `${r.attempts}/${r.max_attempts}` },
    { key: 'next', header: 'Next try', render: (r) => (r.status === 'pending' ? fmtTime(r.next_attempt_at) : r.sent_at ? fmtTime(r.sent_at) : '—') },
    { key: 'detail', header: 'Detail', wrap: true, render: (r) => <span className="dim">{r.last_error ?? r.provider_detail ?? ''}</span> },
    { key: 'a', header: '', render: (r) => (r.status === 'dead' && can('settings.edit') ? <button className="btn sm" disabled={retry.isPending} onClick={() => retry.mutate({ id: r.id })}>Retry</button> : r.alert_id ? <button className="btn sm ghost" onClick={() => nav(`/ml/alerts/${r.alert_id}`)}>Alert</button> : null) },
  ]
  const failing = (out.data?.data.health ?? []).filter((h) => Number(h.dead) > 0 || Number(h.consecutive_failures) > 0)
  return (
    <div className="page">
      <PageHead title="Alert Center" sub="Detections that the notifier turned into alerts. Status is yours to set; repeated observations update the same alert instead of creating new ones." />
      {failing.length > 0 && <div className="note warn" style={{ marginBottom: 12 }} role="alert">Notification problems: {failing.map((h) => `${h.channel_id}: ${h.dead} dead job(s), ${h.consecutive_failures} consecutive failed attempt(s)`).join(' · ')}. See delivery history below.</div>}
      {server && <div className="note" role="status">Showing alerts whose target is the server <b>{server}</b>. <button className="btn sm ghost" onClick={() => setSp((c) => { const n = new URLSearchParams(c); n.delete('server'); return n }, { replace: true })}>Clear</button></div>}
      <Tabs value={tab} onChange={(t) => { setTab(t); setPage(0) }} items={TABS.map(([id, label]) => ({ id, label, count: all.data ? counts(id) : undefined }))} />
      <Panel flush>
        <div className="row wrap" style={{ padding: '8px 12px' }}>
          {['critical', 'high', 'medium', 'low', 'informational'].map((v) => <button key={v} className={`btn sm ${sev.includes(v) ? 'primary' : ''}`} onClick={() => { setSev((s) => (s.includes(v) ? s.filter((x) => x !== v) : [...s, v])); setPage(0) }}>{v === 'informational' ? 'info' : v}</button>)}
          <select className="input" value={who} onChange={(e) => { setWho(e.target.value); setPage(0) }} aria-label="Filter by owner"><option value="">Any owner</option>{me && <option value={me}>Assigned to me</option>}<option value="__none__">Unassigned</option></select>
          <select className="input" value={env} onChange={(e) => { setEnv(e.target.value); setPage(0) }} aria-label="Filter by target environment"><option value="">Any environment</option>{ENVIRONMENTS.map((x) => <option key={x} value={x}>{cap(x)} targets</option>)}</select>
          <label className="row" style={{ gap: 4 }}><input type="checkbox" checked={unmapped} onChange={(e) => { setUnmapped(e.target.checked); setPage(0) }} /> Unmapped targets only</label>
          <input className="input" style={{ width: 240 }} placeholder="IP, asset, category or alert id" value={text} onChange={(e) => { setText(e.target.value); setPage(0) }} aria-label="Search alerts" />
        </div>
        <Async q={q} what="alerts" rows={8}>{(d) => (
          <>
            <DataTable cols={cols} rows={d.rows} rowKey={(r) => r.id} onRow={(r) => nav(`/ml/alerts/${r.id}${location.search}`)} maxHeight="calc(100vh - 460px)" empty={<Empty title={`No ${STATUS_LABEL[tab].toLowerCase()} alerts`} hint="Alerts appear here after the scorer writes detections and the notifier syncs them." />} />
            <Pager page={page} pageSize={size} hasMore={(page + 1) * size < d.total} total={d.total} onPage={setPage} />
          </>)}</Async>
      </Panel>
      <div style={{ height: 12 }} />
      <Panel title="Notification delivery history" sub="Each job is retried with backoff and shown here with the provider's actual answer. “Sent” means the provider confirmed it." flush>
        <Async q={out} what="delivery history" rows={4}>{(d) => <DataTable dense cols={outCols} rows={d.rows} rowKey={(r) => String(r.id)} maxHeight={320} empty={<Empty title="No notification jobs yet" hint="No alert has needed a notification yet, or no channel is enabled (Notifications page)." />} />}</Async>
      </Panel>
    </div>
  )
}
