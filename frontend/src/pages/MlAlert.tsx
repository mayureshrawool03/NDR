import { useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { Async, DataTable, Empty, Panel, Tabs } from '@/ui'
import { useApi } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { STATUS_LABEL, STATUS_TONE, useMlPost } from '@/lib/ml'
import { fmtFull, fmtTime } from '@/lib/format'
import { useScope } from '@/lib/scope'
import { AiPanel } from './AiPanel'
import { AnswerBand, IncidentHeader, type AlertD, type Inc } from './incident/parts'
import { ActionsTab, AssetTab, EvidenceTab, KeyFacts, NetworkTab, OverviewTab, RawEventsTab, RelatedTab, TimelineTab } from './incident/tabs'

const TAB_IDS = ['overview', 'evidence', 'timeline', 'network', 'related', 'asset', 'ai', 'actions', 'raw'] as const
type TabId = (typeof TAB_IDS)[number]
const TAB_LABEL: Record<TabId, string> = { overview: 'Overview', evidence: 'Evidence', timeline: 'Timeline', network: 'Network Activity', related: 'Related Alerts', asset: 'Asset Context', ai: 'AI Assessment', actions: 'Recommended Actions', raw: 'Raw Events' }

/** One incident, investigated. The header answers the first questions (what, which assets, what evidence, blocked/compromised, what next); each tab goes one level deeper. */
export default function MlAlert() {
  const { id = '' } = useParams(); const { can } = useAuth(); const s = useScope(); const [sp, setSp] = useSearchParams()
  const tab: TabId = (TAB_IDS as readonly string[]).includes(sp.get('tab') ?? '') ? (sp.get('tab') as TabId) : 'overview'
  const setTab = (t: TabId) => setSp((c) => { const n = new URLSearchParams(c); if (t === 'overview') n.delete('tab'); else n.set('tab', t); return n }, { replace: true })
  const inc = useApi<Inc>('/api/v4/ml/incident', { id })
  const al = useApi<AlertD>('/api/v4/ml/alert', { id }, { enabled: !!id })
  const ai = useApi<{ analysis: { finished_at: number; model: string; trigger: string; brief?: { actions: string[] } } | null }>('/api/v4/ml/ai/analysis', { id }, { refetchMs: 10_000, stale: 5_000 })
  return (
    <div className="page">
      <Async q={inc} what="this incident" rows={10}>{(r) => {
        if (!r.available) return <Panel title="Incident not available"><div className="note warn">{r.reason}</div></Panel>
        const a = al.data?.data.alert, status: string = a?.status ?? 'new', assessment = r.assessment
        const events = r.threat?.available ? r.threat.events.length : 0
        return (
          <div className="stack">
            <IncidentHeader i={r} a={assessment} status={STATUS_LABEL[status] ?? status} statusTone={STATUS_TONE[status] ?? 'neutral'} assignee={a?.assignee ?? null}
              onBack={<Link to={`/ml/incidents${location.search.replace(/[?&]tab=[^&]*/, '')}`}>← Incidents</Link>} />
            {assessment && <AnswerBand i={r} a={assessment} />}
            <div className="tabs-scroll"><Tabs value={tab} onChange={setTab} items={TAB_IDS.map((t) => ({ id: t, label: TAB_LABEL[t], count: t === 'raw' && events ? (events >= 300 ? '300+' : events) : t === 'ai' && ai.data?.data.analysis ? '✓' : undefined }))} /></div>
            {!assessment && tab !== 'ai' && tab !== 'raw' && tab !== 'network' && tab !== 'related' && tab !== 'asset' && <div className="callout warn">The deterministic assessment is not available from this server, so this tab cannot be built. The AI, Network, Related, Asset and Raw tabs still work.</div>}
            {tab === 'overview' && assessment && <>
              <OverviewTab i={r} a={assessment} side={<><KeyFacts i={r} a={assessment} /><Delivery al={al.data?.data} /></>} />
              <Conclusion id={id} status={status} can={can} hasAlert={!!al.data} events={al.data?.data.events ?? []} />
              {al.data && <Ownership id={id} assignee={a?.assignee ?? null} assignedAt={a?.assigned_at ?? null} notes={al.data.data.notes ?? []} />}
            </>}
            {tab === 'evidence' && assessment && <EvidenceTab i={r} a={assessment} />}
            {tab === 'timeline' && assessment && <TimelineTab i={r} a={assessment} al={al.data?.data} ai={ai.data?.data.analysis} />}
            {tab === 'network' && <NetworkTab i={r} />}
            {tab === 'related' && <RelatedTab i={r} selfId={id} />}
            {tab === 'asset' && <AssetTab i={r} />}
            {tab === 'ai' && <AiPanel incidentId={id} deterministic={assessment} />}
            {tab === 'actions' && assessment && <ActionsTab i={r} a={assessment} aiActions={ai.data?.data.analysis?.brief?.actions ?? []} />}
            {tab === 'raw' && <RawEventsTab i={r} />}
            <div className="dim">{s.rangeLabel}</div>
          </div>)
      }}</Async>
    </div>
  )
}

function Delivery({ al }: { al: AlertD | undefined }) {
  return (
    <Panel title="Notification delivery" sub="Provider-confirmed status only" flush>
      <DataTable dense cols={[{ key: 'channel_id', header: 'Channel' }, { key: 'kind', header: 'Kind' }, { key: 'status', header: 'Status', render: (x: any) => <span className={`badge ${x.status === 'sent' ? 'ok' : x.status === 'dead' ? 'bad' : 'warn'}`}>{x.status}</span> }, { key: 'attempts', header: 'Tries', r: true, render: (x: any) => `${x.attempts}/${x.max_attempts}` }, { key: 'detail', header: 'Detail', wrap: true, render: (x: any) => <span className="dim">{x.last_error ?? x.provider_detail ?? ''}</span> }]}
        rows={al?.deliveries ?? []} rowKey={(x: any) => String(x.id)} empty={<Empty title="No notification was created" hint="The severity may not route to a channel, no channel is enabled, or the incident was acknowledged first." />} />
    </Panel>
  )
}

/** Analyst conclusion. Only what an analyst records; the engine never marks an incident confirmed. */
function Conclusion({ id, status, can, hasAlert, events }: { id: string; status: string; can: (p: string) => boolean; hasAlert: boolean; events: any[] }) {
  const act = useMlPost('/api/v4/ml/alert/act'); const [comment, setComment] = useState(''); const [err, setErr] = useState<string | null>(null)
  const run = (action: string) => { setErr(null); act.mutate({ id, action, comment: comment.trim() || undefined }, { onSuccess: () => setComment(''), onError: (e) => setErr((e as Error).message) }) }
  return (
    <Panel title="Analyst conclusion" sub="Only what an analyst records. The engine never marks an incident confirmed">
      <div className="row wrap" style={{ marginBottom: 8 }}>
        {can('alert.acknowledge') && <><button className="btn sm" disabled={act.isPending || status === 'acknowledged'} onClick={() => run('acknowledge')}>Acknowledge</button><button className="btn sm" disabled={act.isPending || status === 'investigating'} onClick={() => run('investigate')}>Investigating</button><button className="btn sm" disabled={act.isPending} onClick={() => run('confirm_suspicious')}>Suspicious</button><button className="btn sm" disabled={act.isPending} onClick={() => run('benign_anomaly')}>Benign anomaly</button><button className="btn sm" disabled={act.isPending || status === 'resolved'} onClick={() => run('resolve')}>Resolve</button>{(status === 'resolved' || status === 'false_positive') && <button className="btn sm" disabled={act.isPending} onClick={() => run('reopen')}>Reopen</button>}</>}
        {can('alert.escalate') && <button className="btn sm" disabled={act.isPending} onClick={() => run('confirm_attack')}>Confirm attack</button>}
        {can('alert.false_positive') && <button className="btn sm" disabled={act.isPending || comment.trim().length < 3} title={comment.trim().length < 3 ? 'Write a short reason first' : 'Scoped to this source and category for 30 days, not a permanent allow-list'} onClick={() => run('false_positive')}>False positive</button>}
      </div>
      <textarea className="input" rows={2} style={{ width: '100%' }} placeholder="Comment (required for a false positive; kept in the audit trail)" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={1000} aria-label="Comment" />
      {err && <div className="note warn" role="alert" style={{ marginTop: 6 }}>{err}</div>}
      {!hasAlert && <div className="dim" style={{ marginTop: 6 }}>No alert record exists for this incident yet (the notifier creates it within a minute). Actions are available once it does.</div>}
      <div style={{ marginTop: 10 }}>{events.filter((e: any) => e.kind !== 'created').map((e: any, k: number) => <div key={k} className="dim" style={{ fontSize: 12 }} title={fmtFull(e.ts)}>{fmtTime(e.ts)} · {e.actor}: {e.kind} {e.from_value ? `${e.from_value} → ` : ''}{e.to_value}{e.comment ? ` · “${e.comment}”` : ''}</div>)}</div>
    </Panel>
  )
}

/** Analyst ownership and investigation notes. Notes are separate from status changes; both are audited. */
export function Ownership({ id, assignee, assignedAt, notes }: { id: string; assignee: string | null; assignedAt: number | null; notes: AlertD['notes'] }) {
  const { can } = useAuth()
  const users = useApi<{ rows: { login_id: string; full_name: string; role: string }[] }>('/api/v4/ml/assignees', {}, { enabled: can('alert.assign'), stale: 60_000 })
  const assign = useMlPost('/api/v4/ml/alert/assign'); const note = useMlPost('/api/v4/ml/alert/note')
  const [pick, setPick] = useState(assignee ?? ''); const [text, setText] = useState(''); const [err, setErr] = useState<string | null>(null)
  return (
    <div className="grid g-2">
      <Panel title="Ownership" sub="Who is working on this. Changes are recorded with who and when.">
        <div className="row wrap" style={{ marginBottom: 8 }}>
          <span>Assigned to: <b>{assignee ?? 'nobody'}</b>{assignee && assignedAt ? <span className="dim"> since {fmtTime(assignedAt)}</span> : null}</span>
        </div>
        {can('alert.assign') ? (
          <div className="row wrap">
            <select className="input" value={pick} onChange={(e) => setPick(e.target.value)} aria-label="Assign to"><option value="">Unassigned</option>{(users.data?.data.rows ?? []).map((u) => <option key={u.login_id} value={u.login_id}>{u.login_id} ({u.full_name})</option>)}</select>
            <button className="btn sm" disabled={assign.isPending || pick === (assignee ?? '')} onClick={() => { setErr(null); assign.mutate({ id, assignee: pick || null }, { onError: (e) => setErr((e as Error).message) }) }}>Save assignment</button>
          </div>) : <div className="dim">Assigning needs the alert.assign permission.</div>}
        {err && <div className="note warn" role="alert" style={{ marginTop: 6 }}>{err}</div>}
      </Panel>
      <Panel title="Investigation notes" sub="Free-text findings for the next analyst. Not sent anywhere; kept with the alert.">
        <div className="stack" style={{ gap: 6, marginBottom: 8, maxHeight: 220, overflow: 'auto' }}>
          {notes.length === 0 && <div className="dim">No notes yet.</div>}
          {notes.map((n) => <div key={n.id}><div className="dim" style={{ fontSize: 12 }}>{fmtFull(n.ts)} · {n.author}</div><div style={{ whiteSpace: 'pre-wrap' }}>{n.body}</div></div>)}
        </div>
        {can('incident.comment') && <>
          <textarea className="input" rows={2} style={{ width: '100%' }} maxLength={4000} placeholder="What did you check and what did you find?" value={text} onChange={(e) => setText(e.target.value)} aria-label="New note" />
          <button className="btn sm" style={{ marginTop: 6 }} disabled={note.isPending || !text.trim()} onClick={() => note.mutate({ id, note: text }, { onSuccess: () => setText(''), onError: (e) => setErr((e as Error).message) })}>Add note</button>
        </>}
      </Panel>
    </div>
  )
}
