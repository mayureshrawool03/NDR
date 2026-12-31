import { useState, type ReactNode } from 'react'
import { NavLink, Link } from 'react-router-dom'
import { Bot } from 'lucide-react'
import { Async, PageHead, SevBadge, Tag } from '@/ui'
import { Ent } from '@/ui/entity'
import { useAuth } from '@/lib/auth'
import { TABS, useTi, useTiPost, label } from '@/lib/ti'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'

/** Page header plus the section navigation, and the alert-only banner on every CSIRT-Fin page. */
export function TiHead({ title, sub, actions }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode }) {
  const { can } = useAuth()
  const ov = useTi<any>('overview', {}, { stale: 30_000 })
  const enf = ov.data?.data.enforcement
  return (
    <>
      <PageHead title={title} sub={sub} actions={actions} />
      <nav className="tabs ti-tabs" aria-label="CSIRT-Fin sections">
        {TABS.filter((t) => can(t.perm)).map((t) => <NavLink key={t.to} to={t.to} end={'end' in t ? t.end : false} className={({ isActive }) => (isActive ? 'on' : '')} style={{ background: 'transparent', border: 0, padding: '8px 12px', color: 'inherit', textDecoration: 'none', whiteSpace: 'nowrap' }}>{t.label}</NavLink>)}
      </nav>
      {enf && !enf.enabled && <div className="note" role="note" style={{ marginBottom: 12 }}><b>Alert-only mode.</b> This module detects, investigates, correlates, scores, recommends and notifies. It does not change any firewall rule, and approval and recording of changes are switched off.</div>}
      {enf?.enabled && <div className="note" role="note" style={{ marginBottom: 12 }}><b>Approval workflow is on.</b> A person still applies every change on the firewall; this software never writes to it.</div>}
    </>
  )
}

export const Pill = ({ tone, children, title }: { tone?: string; children: ReactNode; title?: string }) => <span className={`badge ${tone ?? 'neutral'}`} title={title}>{children}</span>

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return <ul className="fact-list">{rows.filter(([, v]) => v != null && v !== '').map(([k, v]) => <li key={k}><span className="k">{k}</span><span>{v}</span></li>)}</ul>
}

/** A confirm-then-do button: dangerous or consequential actions ask once, and say what will happen. */
export function Act({ children, run, confirm, disabled, primary, title }: { children: ReactNode; run: () => void; confirm?: string; disabled?: boolean; primary?: boolean; title?: string }) {
  return <button className={`btn sm ${primary ? 'primary' : ''}`} disabled={disabled} title={title} onClick={() => { if (!confirm || window.confirm(confirm)) run() }}>{children}</button>
}

export function ErrorNote({ e }: { e: unknown }) { return e ? <div className="note warn" role="alert">{(e as Error).message}</div> : null }

/** One finding in full: what was observed, what the engine concluded, what it cannot know. Used in drawers and on host pages. */
export function FindingBody({ d, onClose }: { d: any; onClose?: () => void }) {
  const { can } = useAuth()
  const act = useTiPost('detection/status')
  const [note, setNote] = useState('')
  const o = d.evidence?.observed ?? {}
  const entries = Object.entries(o).filter(([, v]) => v != null && v !== '' && (typeof v !== 'object' || Array.isArray(v)))
  const fmt = (v: unknown): ReactNode => (Array.isArray(v) ? v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ') || '—' : typeof v === 'number' && v > 1e6 && v < 4e9 && String(v).length === 10 ? fmtFull(v) : String(v))
  return (
    <div className="stack">
      <Facts rows={[['Rule', label(d.rule)], ['Severity', <SevBadge s={d.severity} />], ['Basis', d.confidence === 'exact_indicator' ? 'Exact indicator match' : d.confidence === 'behavioral' ? 'Behavioural rule on firewall flow data' : d.confidence === 'weak' ? 'Weak indicator (needs corroboration)' : 'Configured policy'],
        ['Host', d.host_ip ? <span className="row"><Ent type="ip" value={d.host_ip} /> {d.host_name && <b>{d.host_name}</b>} {d.host_env && <span className="dim">{d.host_env}{d.host_criticality ? `, ${d.host_criticality}` : ''}</span>}<Link className="btn sm" to={`/ti/hosts/${encodeURIComponent(d.host_ip)}`}>Investigate host</Link></span> : 'Not attributed to a single host'],
        ['Peer', d.peer_ip ? <Ent type="ip" value={d.peer_ip} /> : null], ['Indicator', d.indicator ? <span className="mono">{d.indicator}</span> : null], ['Advisory', (d.advisories ?? []).join(', ')],
        ['Direction / action', `${d.direction ?? 'n/a'} / ${d.action ?? 'n/a'}`], ['Port', d.dst_port ? String(d.dst_port) : null], ['Events', fmtInt(d.events)], ['First seen', fmtFull(d.first_seen)], ['Last seen', fmtFull(d.last_seen)], ['Status', `${label(d.status)}${d.status_by ? ` by ${d.status_by}` : ''}${d.note ? `: ${d.note}` : ''}`]]} />
      <div><h4 style={{ margin: '4px 0' }}>Observed <Tag kind="evidence">From firewall logs</Tag></h4>
        {entries.length ? <Facts rows={entries.map(([k, v]) => [label(k), fmt(v)])} /> : <div className="dim">No detail recorded.</div>}</div>
      {d.evidence?.severity_basis || d.evidence?.verdict ? <div><h4 style={{ margin: '4px 0' }}>Engine conclusion <Tag kind="rule">Rule-based</Tag></h4><div>{d.evidence.severity_basis ?? d.evidence.verdict}</div></div> : null}
      {d.evidence?.limitations?.length ? <div className="callout"><b>What this cannot tell you</b><ul style={{ margin: '4px 0 0 18px' }}>{d.evidence.limitations.map((l: string, i: number) => <li key={i}>{l}</li>)}</ul></div> : null}
      {d.evidence?.source && <div className="dim">Created from {d.evidence.source}.</div>}
      <AiPanel kind="detection" refId={String(d.id)} />
      {can('alert.acknowledge') && (
        <div className="row wrap">
          <input className="input" style={{ flex: 1, minWidth: 200 }} placeholder="Note (required for false positive, 10+ characters)" value={note} onChange={(e) => setNote(e.target.value)} aria-label="Note" />
          {(['reviewing', 'resolved', 'open'] as const).filter((s) => s !== d.status).map((s) => <button key={s} className="btn sm" disabled={act.isPending} onClick={() => act.mutate({ id: d.id, status: s, note }, { onSuccess: onClose })}>Mark {label(s)}</button>)}
          {can('alert.false_positive') && d.status !== 'false_positive' && <button className="btn sm" disabled={act.isPending || note.trim().length < 10} onClick={() => act.mutate({ id: d.id, status: 'false_positive', note }, { onSuccess: onClose })}>False positive</button>}
        </div>)}
      <ErrorNote e={act.error} />
    </div>
  )
}

/** AI explanation: the observed evidence is deterministic and shown first; model text is separated, labelled and validated server-side. */
export function AiPanel({ kind, refId, extra }: { kind: 'host' | 'detection' | 'hunt'; refId: string; extra?: Record<string, unknown> }) {
  const [asked, setAsked] = useState(false)
  const get = useTi<any>('ai/get', { kind, ref: refId }, { stale: 5_000, refetchMs: asked ? 4000 : false })
  const ask = useTiPost('ai')
  const d = get.data?.data
  const status = d?.status
  return (
    <section className="callout" aria-label="AI explanation">
      <div className="row wrap" style={{ justifyContent: 'space-between' }}><b><Bot size={14} style={{ verticalAlign: -2 }} /> AI explanation <span className="dim">(advisory)</span></b>
        <button className="btn sm" disabled={ask.isPending || status === 'running' || status === 'pending'} onClick={() => { setAsked(true); ask.mutate({ kind, ref: refId, ...(extra ?? {}), refresh: status === 'completed' }) }}>{status === 'completed' ? 'Re-run' : status === 'pending' || status === 'running' ? 'Working…' : 'Explain with AI'}</button></div>
      {ask.data?.data?.observed && (
        <div style={{ marginTop: 8 }}><b>Observed evidence</b> <Tag kind="evidence">Facts</Tag>
          <ol className="dim" style={{ margin: '4px 0 0 18px', fontSize: 12 }}>{ask.data.data.observed.map((o: any) => <li key={o.id} value={Number(String(o.id).slice(1))}><span className="mono">{o.id}</span> {o.text}</li>)}</ol></div>)}
      <Async q={get} what="the AI explanation" rows={1}>{(a) => (
        <div style={{ marginTop: 8 }}>
          {a.status === 'not_configured' && <div className="dim">{a.note}</div>}
          {a.status === 'none' && <div className="dim">Not requested yet. The observed evidence on this page is complete without it.</div>}
          {(a.status === 'pending' || a.status === 'running') && <div className="dim">The AI worker is analysing this. The page refreshes by itself.</div>}
          {a.status === 'failed' && <div className="note warn">The AI analysis failed: {a.error ?? 'unknown error'}. Nothing was invented.</div>}
          {a.analysis && (
            <div className="stack">
              <div className="note"><b>{a.label}</b> Model: {a.model ?? 'unknown'}.</div>
              {a.overclaim_blocked && <div className="note warn">The model claimed a compromise the evidence does not establish; that text was withheld.</div>}
              {a.analysis.summary && <div><b>Summary</b> <Tag kind="inferred">AI hypothesis</Tag><div>{a.analysis.summary}</div></div>}
              {a.analysis.hypotheses.length > 0 && <div><b>Hypotheses</b> <Tag kind="inferred">Unverified</Tag><ul style={{ margin: '4px 0 0 18px' }}>{a.analysis.hypotheses.map((h: any, i: number) => <li key={i}>{h.statement} <span className="dim">({h.confidence}; based on {h.based_on.length ? h.based_on.join(', ') : 'no cited evidence'})</span></li>)}</ul></div>}
              {a.analysis.recommended_checks.length > 0 && <div><b>Checks to consider</b><ul style={{ margin: '4px 0 0 18px' }}>{a.analysis.recommended_checks.map((c: string, i: number) => <li key={i}>{c}</li>)}</ul></div>}
              {a.analysis.suggested_hunts.length > 0 && <div><b>Suggested searches</b> <span className="dim">(nothing runs until you choose)</span><ul style={{ margin: '4px 0 0 18px' }}>{a.analysis.suggested_hunts.map((h: any, i: number) => <li key={i}>{label(h.kind)}, {h.days} day(s): {h.why} <Link className="btn sm" to={`/ti/hunt?kind=${h.kind}&days=${h.days}`}>Open in Historical Hunting</Link></li>)}</ul></div>}
              {a.analysis.gaps.length > 0 && <div><b>Gaps</b><ul style={{ margin: '4px 0 0 18px' }}>{a.analysis.gaps.map((c: string, i: number) => <li key={i}>{c}</li>)}</ul></div>}
              {a.warnings.length > 0 && <div className="dim" style={{ fontSize: 12 }}>{a.warnings.join(' ')}</div>}
              {a.at && <div className="dim" style={{ fontSize: 12 }}>Generated {fmtTime(a.at)}</div>}
            </div>)}
        </div>)}</Async>
      <ErrorNote e={ask.error} />
    </section>
  )
}
