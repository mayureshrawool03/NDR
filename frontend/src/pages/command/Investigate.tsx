// Investigation drawer: seven tabs over one alert. Everything is read from POST /api/v4/command/alert; analyst actions reuse the existing, permission-checked,
// audit-logged alert endpoints (/ml/alert/act, /ml/alert/assign, /ml/alert/note and /ti/detection/status).
import { useMemo, useState, type ReactNode } from 'react'
import { Drawer, Async, Tabs, Tag, SevBadge, Empty } from '@/ui'
import { useAuth } from '@/lib/auth'
import { useApi } from '@/lib/queries'
import { useMlPost } from '@/lib/ml'
import { fmtFull, fmtInt, fmtTime, fmtBytes } from '@/lib/format'
import { SEV_LABEL, durText, type Row } from '@/lib/command'
import { ActivityLine, AlertRow, Risk, StateBadge, Timing, actionKind, NA, orNA, IpBtn } from './parts'
import { Graph, type GraphData } from './Graph'
import { EventTimeline, ActivityChart } from './Timeline'

const TABS = [
  { id: 'overview', label: 'Overview' }, { id: 'sd', label: 'Source & Destination' }, { id: 'timeline', label: 'Event Timeline' }, { id: 'evidence', label: 'Evidence' },
  { id: 'mitre', label: 'MITRE ATT&CK' }, { id: 'related', label: 'Related Activity' }, { id: 'response', label: 'Investigation & Response' },
] as const
type Tab = (typeof TABS)[number]['id']

export default function Investigate({ row, onClose, onIp, onOpen }: { row: Row; onClose: () => void; onIp: (ip: string) => void; onOpen: (r: Row) => void }) {
  const [tab, setTab] = useState<Tab>('overview')
  const q = useApi<any>('/api/v4/command/alert', { id: row.id }, { stale: 5_000, refetchMs: 15_000 })
  const fetchedAt = q.dataUpdatedAt || Date.now()
  return (
    <Drawer title={<div><div className="row" style={{ gap: 8, flexWrap: 'wrap' }}><b style={{ fontSize: 14 }}>{row.name}</b><span className={`badge ${row.severity}`}>{SEV_LABEL[row.severity]}</span></div><div className="dim mono" style={{ fontSize: 11.5 }}>{row.id}</div></div>} onClose={onClose} full>
      <div className="inv">
        <Tabs value={tab} onChange={setTab} items={TABS.map((t) => ({ ...t }))} />
        <Async q={q} what="the alert" rows={8}>{(d) => {
          const a: Row = d.alert
          return (
            <div className="stack" key={tab}>
              {tab === 'overview' && <Overview d={d} a={a} fetchedAt={fetchedAt} onIp={onIp} />}
              {tab === 'sd' && <SourceDest d={d} a={a} onIp={onIp} />}
              {tab === 'timeline' && <Timeline d={d} a={a} />}
              {tab === 'evidence' && <Evidence d={d} />}
              {tab === 'mitre' && <Mitre d={d} a={a} />}
              {tab === 'related' && <Related d={d} onIp={onIp} onOpen={onOpen} fetchedAt={fetchedAt} />}
              {tab === 'response' && <Response d={d} a={a} />}
            </div>
          )
        }}</Async>
      </div>
    </Drawer>
  )
}

const KV = ({ k, children }: { k: string; children: ReactNode }) => <div className="kv"><span className="k">{k}</span><span>{children}</span></div>
const Sec = ({ title, children, hint }: { title: string; children: ReactNode; hint?: string }) => <section className="isec"><h4>{title}{hint && <span className="dim"> · {hint}</span>}</h4>{children}</section>

function Overview({ d, a, fetchedAt, onIp }: { d: any; a: Row; fetchedAt: number; onIp: (ip: string) => void }) {
  const o = d.outcomes, c = d.summary.classification
  return (
    <>
      <div className="row wrap" style={{ gap: 8 }}><StateBadge state={a.life.state} /><ActivityLine r={a} /><Risk v={a.risk} />{a.reopened && <span className="badge high">Reopened</span>}<span className="dim">{a.source === 'ti' ? 'CSIRT-Fin finding' : 'NDR alert'}</span></div>
      {a.life.notice && <div className="notice" role="status">{a.life.notice}</div>}
      <Sec title="Alert summary"><p style={{ margin: 0 }}>{d.summary.text}</p>{d.summary.outcome && !d.summary.text.includes(d.summary.outcome) && <p className="dim" style={{ margin: '4px 0 0' }}>{d.summary.outcome}</p>}</Sec>
      <Sec title="Attack activity"><Timing r={a} fetchedAt={fetchedAt} /><p className="dim" style={{ margin: '6px 0 0' }}>{a.life.reason.replace(/\b(\d{3,})s\b/g, (_, s) => durText(Number(s)))}</p></Sec>
      <div className="two">
      <Sec title="Traffic outcome" hint="from firewall logs">
        {o.observed_actions.length ? <div className="row wrap" style={{ gap: 6 }}>{o.observed_actions.map((x: any) => <span key={x.action} className={`badge ${x.action === 'allowed' ? 'allow' : x.action === 'alert-only' ? 'neutral' : 'deny'}`}>{x.action} {fmtInt(x.n)}</span>)}</div> : <span className="dim">No firewall records matched this address pair in the alert window.</span>}
        <p className="dim" style={{ margin: '6px 0 0' }}>{o.basis}</p>
      </Sec>
      <Sec title="Affected assets">
        <div className="row wrap" style={{ gap: 8 }}><span>Source <IpBtn ip={a.src_ip} host={a.src_host} onIp={onIp} /></span><span>Destination <IpBtn ip={a.dst_ip} host={a.dst_host} onIp={onIp} /></span></div>
        {d.source_destination.targets.length > 0 && <ul className="plain">{d.source_destination.targets.map((t: any, i: number) => <li key={i}>{t.status === 'resolved' ? <b>{t.name}</b> : <span className="dim">unmapped</span>} <span className="mono">{t.internal_ip}</span>{t.environment && ` · ${t.environment}`}{t.criticality && ` · criticality ${t.criticality}`}</li>)}</ul>}
      </Sec>
      </div>
      <div className="two">
      <Sec title="Recommended next action"><p style={{ margin: 0 }}><b>{d.summary.recommended}</b></p>{d.summary.compromise && <p className="dim" style={{ margin: '4px 0 0' }}>Compromise assessment: {d.summary.compromise} (a rule result, not an analyst verdict)</p>}</Sec>
      <Sec title="What kind of statement is each part?">
        <ul className="plain"><li><Tag kind="evidence">Observed</Tag> {c.observed}</li><li><Tag kind="rule">Rule-based</Tag> {c.rule_based}</li><li><Tag kind="inferred">Analyst</Tag> {c.analyst_confirmed}</li></ul>
        {a.severity_raw !== a.severity && <p className="dim">Original severity label: {a.severity_raw}.</p>}
        <p className="dim" style={{ margin: 0 }}>A matched detection rule is not proof that the attack succeeded.</p>
      </Sec>
      </div>
    </>
  )
}

function SourceDest({ d, a, onIp }: { d: any; a: Row; onIp: (ip: string) => void }) {
  const s = d.source_destination
  return (
    <>
      <div className="three">
        <Sec title="Source"><KV k="IP"><IpBtn ip={s.src_ip} onIp={onIp} /></KV><KV k="Hostname">{orNA(s.src_host)}</KV><KV k="Address scope">{orNA(s.src_scope)}</KV>
          <KV k="Reputation">{s.reputation ? <span>{s.reputation.status ?? ''} {s.reputation.score != null ? `abuse confidence ${s.reputation.score}%` : ''}</span> : <span className="dim">Not looked up (cache only)</span>}</KV><KV k="Geolocation"><span className="dim">{s.geolocation}</span></KV></Sec>
        <Sec title="Destination"><KV k="IP"><IpBtn ip={s.dst_ip} onIp={onIp} /></KV><KV k="Hostname">{orNA(s.dst_host)}</KV><KV k="Address scope">{orNA(s.dst_scope)}</KV></Sec>
        <Sec title="Connection"><KV k="Network direction">{orNA(s.direction ? s.direction.replace('_', '-') : null)}</KV><KV k="Ports">{s.ports.length ? s.ports.join(', ') : NA}</KV><KV k="Protocols">{s.protocols.length ? s.protocols.join(', ') : orNA(a.protocol)}</KV><KV k="Firewall rules">{s.rules.length ? s.rules.join(', ') : NA}</KV></Sec>
      </div>
      <div className="two">
        <Sec title="Related users" hint="same firewall records">{s.users.length ? <ul className="plain">{s.users.map((u: string) => <li key={u}>{u}</li>)}</ul> : <span className="dim">No user is recorded on the matching log lines.</span>}</Sec>
        <Sec title="Related applications">{s.applications.length ? <ul className="plain">{s.applications.map((u: string) => <li key={u}>{u}</li>)}</ul> : <span className="dim">No application is recorded.</span>}</Sec>
      </div>
      <Sec title="Relationship graph" hint="IP → Host → User → Application → Alert → Incident"><Graph data={d.graph as GraphData} onIp={onIp} /></Sec>
    </>
  )
}

function Timeline({ d, a }: { d: any; a: Row }) {
  const t = d.timeline
  return (
    <>
      <Sec title="Activity over time" hint={`peak ${t.peak ? `${fmtInt(t.peak.n)} events at ${fmtTime(t.peak.t)}` : 'not available'}`}><ActivityChart histogram={t.histogram} first={a.first_seen} last={a.last_seen} /></Sec>
      <Sec title="Correlated events" hint="click an event for its log record"><EventTimeline events={t.events} /></Sec>
      {t.truncated && <div className="note warn">Showing the most recent 200 records per log type; earlier records exist.</div>}
      {t.gaps.map((g: string) => <div key={g} className="note">{g}</div>)}
    </>
  )
}

function Evidence({ d }: { d: any }) {
  const e = d.evidence
  const tbl = (cols: [string, string][], rows: any[], fmt: Record<string, (v: any) => ReactNode> = {}) => rows.length ? (
    <div className="scroll tall"><table className="mini"><thead><tr>{cols.map(([k, l]) => <th key={k}>{l}</th>)}</tr></thead><tbody>{rows.map((r, i) => <tr key={i}>{cols.map(([k]) => <td key={k}>{fmt[k] ? fmt[k](r[k]) : orNA(r[k])}</td>)}</tr>)}</tbody></table></div>
  ) : <span className="dim">None recorded for this alert.</span>
  const t = (v: any) => <span className="num">{fmtFull(v)}</span>
  return (
    <>
      <Sec title="Firewall signatures">{e.signatures.length ? <ul className="plain">{e.signatures.map((s: any, i: number) => <li key={i}><b>{s.name}</b> {s.id != null && <span className="dim mono">#{s.id}</span>} · {fmtInt(s.n)} events</li>)}</ul> : <span className="dim">No signature list is stored with this alert.</span>}</Sec>
      <Sec title="IDS / IPS detections" hint="firewall threat log">{tbl([['t', 'Time'], ['name', 'Threat'], ['category', 'Category'], ['severity', 'Severity'], ['action', 'Action'], ['session_id', 'Session']], e.ids_ips, { t })}</Sec>
      <Sec title="Network flow records" hint="firewall traffic log">{tbl([['t', 'Time'], ['application', 'Application'], ['protocol', 'Proto'], ['dst_port', 'Dst port'], ['action', 'Action'], ['rule', 'Rule'], ['bytes', 'Bytes'], ['end_reason', 'End reason']], e.flows, { t, bytes: (v) => (v ? fmtBytes(v) : NA) })}</Sec>
      <Sec title="HTTP metadata" hint="URL / filename on threat events">{tbl([['t', 'Time'], ['url_or_filename', 'URL / file'], ['threat', 'Threat']], e.http, { t })}</Sec>
      <Sec title="DNS">{tbl([['t', 'Time'], ['application', 'Application'], ['dst_port', 'Port'], ['action', 'Action']], e.dns, { t })}</Sec>
      <Sec title="Endpoint, TLS">{e.not_collected.map((n: string) => <div key={n} className="note">{n}</div>)}</Sec>
      <Sec title="Rule evidence">{e.rule_evidence.length ? <ul className="plain">{e.rule_evidence.map((x: string, i: number) => <li key={i}><Tag kind="rule">Rule</Tag> {x}</li>)}</ul> : <span className="dim">None.</span>}{e.observed && <details><summary className="dim">Observed measurements</summary><pre className="json">{JSON.stringify(e.observed, null, 2)}</pre></details>}{e.baseline && <details><summary className="dim">Baseline</summary><pre className="json">{JSON.stringify(e.baseline, null, 2)}</pre></details>}</Sec>
      <Sec title="Log references" hint="serial · sequence · session">{e.log_refs.length ? <ul className="plain mono">{e.log_refs.map((r: any, i: number) => <li key={i}>{r.type} · {fmtFull(r.t)} · serial {r.serial_number || 'n/a'} · seq {r.sequence_number || 'n/a'} · session {r.session_id || 'n/a'}</li>)}</ul> : <span className="dim">None.</span>}</Sec>
    </>
  )
}

function Mitre({ d, a }: { d: any; a: Row }) {
  const m = d.mitre.mappings
  if (!m.length) return <Empty title="No MITRE ATT&CK mapping is available for this alert" hint="The platform maps only detections whose signature category has a mapping rule. Nothing is guessed." />
  return (
    <>
      {m.map((x: any) => (
        <Sec key={x.id} title={`${x.id} · ${x.technique}`}>
          <KV k="Tactic">{x.tactic ? `${x.tactic.name} (${x.tactic.id})` : NA}</KV><KV k="Technique">{x.technique}</KV><KV k="Sub-technique">{orNA(x.sub_technique)}</KV>
          <KV k="Attack stage">{x.tactic?.name ?? NA}</KV><KV k="Confidence">{orNA(x.confidence)}</KV>
          <KV k="Supporting evidence"><span>{x.basis} Alert category: <b>{a.category.replace(/_/g, ' ')}</b>.</span></KV>
          <a className="btn sm" href={`https://attack.mitre.org/techniques/${x.id.replace('.', '/')}/`} target="_blank" rel="noreferrer">Open on MITRE</a>
        </Sec>
      ))}
      <div className="note">{d.mitre.catalog_note}</div>
    </>
  )
}

function Related({ d, onIp, onOpen, fetchedAt }: { d: any; onIp: (ip: string) => void; onOpen: (r: Row) => void; fetchedAt: number }) {
  const r = d.related
  const groups: [string, Row[], string?][] = [
    ['Other alerts from the same source IP', r.same_source], ['Other alerts against the same destination', r.same_destination], ['Same incident', r.same_incident, 'grouped by the correlation engine'],
    ['Previous incidents', r.previous, 'resolved earlier'], ['Similar attack patterns', r.similar, 'same category, other sources'],
  ]
  const empty = groups.filter(([, rows]) => !rows.length)
  return (
    <>
      {groups.filter(([, rows]) => rows.length).map(([title, rows, hint]) => (
        <Sec key={title} title={`${title} (${rows.length})`} hint={hint}>
          <div className="scroll tall"><table className="alist compact">
            <thead><tr>{['', 'Alert', 'State', 'Risk', 'Source', 'Destination', 'App / user', 'Started', 'Last activity', 'Duration', 'Events', 'Assignee'].map((h) => <th key={h}>{h}</th>)}</tr></thead>
            <tbody>{rows.map((x) => <AlertRow key={x.id} r={x} fetchedAt={fetchedAt} onOpen={onOpen} onIp={onIp} checked={false} onCheck={() => {}} />)}</tbody>
          </table></div>
        </Sec>
      ))}
      {empty.length > 0 && <Sec title="Nothing found in the last 30 days"><ul className="plain">{empty.map(([title]) => <li key={title} className="dim">{title}</li>)}</ul></Sec>}
      <div className="two"><Sec title="Related usernames">{r.users.length ? r.users.join(', ') : <span className="dim">None recorded.</span>}</Sec><Sec title="Related hostnames / applications">{[...r.hostnames, ...r.applications].join(', ') || <span className="dim">None recorded.</span>}</Sec></div>
    </>
  )
}

const ACTS: { id: string; label: string; perm: string; need?: 'reason' }[] = [
  { id: 'acknowledge', label: 'Acknowledge', perm: 'alert.acknowledge' }, { id: 'investigate', label: 'Start investigation', perm: 'alert.acknowledge' },
  { id: 'confirm_attack', label: 'Confirm attack', perm: 'alert.escalate' }, { id: 'resolve', label: 'Mark resolved', perm: 'alert.acknowledge' },
  { id: 'false_positive', label: 'Mark false positive', perm: 'alert.false_positive', need: 'reason' }, { id: 'reopen', label: 'Reopen', perm: 'alert.acknowledge' },
]
function Response({ d, a }: { d: any; a: Row }) {
  const { can } = useAuth()
  const act = useMlPost('/api/v4/ml/alert/act'), assign = useMlPost('/api/v4/ml/alert/assign'), note = useMlPost('/api/v4/ml/alert/note'), tiStatus = useMlPost('/api/v4/ti/detection/status')
  const users = useApi<{ rows: { login_id: string; full_name: string }[] }>('/api/v4/ml/assignees', {}, { enabled: can('alert.assign'), stale: 60_000 })
  const [text, setText] = useState(''), [body, setBody] = useState(''), [kind, setKind] = useState<'note' | 'evidence' | 'containment'>('note'), [who, setWho] = useState(d.workflow.assignee ?? ''), [err, setErr] = useState<string | null>(null), [ok, setOk] = useState<string | null>(null)
  const closed = a.life.state === 'RESOLVED'
  const run = async (fn: () => Promise<unknown>, msg: string) => { setErr(null); setOk(null); try { await fn(); setOk(msg); setText(''); setBody('') } catch (e) { setErr((e as Error).message) } }
  const doAct = (id: string) => run(() => a.source === 'ml'
    ? act.mutateAsync({ id: a.ref, action: id, comment: text })
    : tiStatus.mutateAsync({ id: Number(a.ref), status: ({ acknowledge: 'reviewing', investigate: 'reviewing', resolve: 'resolved', false_positive: 'false_positive', reopen: 'open' } as Record<string, string>)[id], note: text }), 'Recorded and audit logged.')
  const prefix = { note: '', evidence: '[Evidence] ', containment: '[Containment] ' }[kind]
  const available = ACTS.filter((x) => can(x.perm) && (a.source === 'ml' || ['acknowledge', 'investigate', 'resolve', 'false_positive', 'reopen'].includes(x.id)) && (closed ? x.id === 'reopen' : x.id !== 'reopen'))
  return (
    <>
      <div className="two">
      <Sec title="Status" hint="analyst workflow, separate from attack activity">
        <div className="row wrap" style={{ gap: 8 }}><StateBadge state={a.life.state} /><span className="dim">workflow: {a.status_raw.replace('_', ' ')}{d.workflow.status_by ? ` by ${d.workflow.status_by}` : ''}{d.workflow.status_at ? ` at ${fmtFull(d.workflow.status_at)}` : ''}</span></div>
        <textarea className="input" rows={2} style={{ width: '100%', height: 'auto', padding: 8, marginTop: 8 }} placeholder="Reason or comment (required for false positive)" value={text} onChange={(e) => setText(e.target.value)} />
        <div className="row wrap" style={{ marginTop: 8 }}>{available.length ? available.map((x) => <button key={x.id} className="btn sm" disabled={act.isPending || tiStatus.isPending || (x.need === 'reason' && text.trim().length < 3)} onClick={() => doAct(x.id)}>{x.label}</button>) : <span className="dim">Your role has no status actions on this alert.</span>}</div>
        {err && <div className="note warn" role="alert" style={{ marginTop: 8 }}>{err}</div>}{ok && <div className="note" role="status" style={{ marginTop: 8 }}>{ok}</div>}
      </Sec>
      <Sec title="Assignment">
        {a.source !== 'ml' ? <span className="dim">CSIRT-Fin findings are not assignable.</span> : can('alert.assign') ? (
          <div className="row wrap"><select className="select" value={who} onChange={(e) => setWho(e.target.value)} aria-label="Analyst"><option value="">Unassigned</option>{users.data?.data.rows.map((u) => <option key={u.login_id} value={u.login_id}>{u.full_name || u.login_id}</option>)}</select>
            <button className="btn sm" disabled={assign.isPending || who === (d.workflow.assignee ?? '')} onClick={() => run(() => assign.mutateAsync({ id: a.ref, assignee: who || null }), 'Assignment recorded.')}>Assign</button><span className="dim">now: {d.workflow.assignee ?? 'unassigned'}</span></div>
        ) : <span className="dim">Assigning needs the alert.assign permission. Currently: {d.workflow.assignee ?? 'unassigned'}.</span>}
      </Sec>
      </div>
      <div className="two">
      {a.source === 'ml' && can('incident.comment') && (
        <Sec title="Add note, evidence or containment action">
          <div className="seg" style={{ marginBottom: 8 }}>{(['note', 'evidence', 'containment'] as const).map((k) => <button key={k} className={kind === k ? 'on' : ''} onClick={() => setKind(k)}>{k === 'note' ? 'Investigation note' : k === 'evidence' ? 'Add evidence' : 'Containment action'}</button>)}</div>
          <textarea className="input" rows={3} style={{ display: 'block', width: '100%', marginBottom: 8 }} aria-label="Note text" placeholder="Write the note, evidence or containment action" value={body} onChange={(e) => setBody(e.target.value)} />
          <button className="btn sm primary" disabled={note.isPending || !body.trim()} onClick={() => run(() => note.mutateAsync({ id: a.ref, note: `${prefix}${body.trim()}` }), 'Saved to the investigation record.')}>Save {kind}</button>
          <p className="dim" style={{ margin: '6px 0 0' }}>Containment is recorded here as what the analyst did; this page does not change firewall policy.</p>
        </Sec>
      )}
      <Sec title="Notes and history" hint={d.response.audit_note}>
        <ol className="hist">{[...d.response.events.map((e: any) => ({ ts: e.ts, who: e.actor, text: `${e.kind}${e.from_value || e.to_value ? `: ${e.from_value ?? '—'} → ${e.to_value ?? '—'}` : ''}${e.comment ? ` — ${e.comment}` : ''}` })), ...d.response.notes.map((n: any) => ({ ts: n.ts, who: n.author, text: n.body }))].sort((x, y) => x.ts - y.ts).map((h, i) => <li key={i}><span className="num dim">{fmtFull(h.ts)}</span> <b>{h.who ?? 'system'}</b> {h.text}</li>)}</ol>
        {!d.response.events.length && !d.response.notes.length && <span className="dim">No analyst activity has been recorded.</span>}
      </Sec>
      </div>
    </>
  )
}

export { SevBadge, actionKind }
