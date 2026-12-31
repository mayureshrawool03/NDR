// Presentation pieces of the Command Center: lifecycle badge, KPI cards, the Top-10 alert card and the compact severity table row.
import { useState, type ReactNode } from 'react'
import { ChevronDown, ChevronRight, Crosshair, ShieldAlert } from 'lucide-react'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { ACTIVITY_NOTICE, SEV_LABEL, STATE_LABEL, durText, liveDuration, shortDur, useClock, type CardData, type Row, type Sev, type State } from '@/lib/command'

export const NA = <span className="dim">Not available</span>
export const orNA = (v: unknown): ReactNode => (v === null || v === undefined || v === '' ? NA : String(v))

export function StateBadge({ state, small }: { state: State; small?: boolean }) {
  return <span className={`st st-${state} ${small ? 'sm' : ''}`} title={STATE_TIP[state]}><i />{STATE_LABEL[state]}</span>
}
const STATE_TIP: Record<State, string> = {
  ACTIVE: 'Traffic for this alert is still being received and the telemetry feed is fresh.',
  STOPPED: 'No new events for longer than the inactivity threshold while other telemetry is arriving. The end is NOT confirmed: no termination event exists.',
  RESOLVED: 'An analyst investigated and closed it (resolved or false positive).',
  UNDER_INVESTIGATION: 'An analyst is investigating. Activity is shown separately.',
  REOPENED: 'It had been resolved and activity was detected again.',
  UNKNOWN: ACTIVITY_NOTICE,
}
/** The telemetry-derived activity next to the analyst workflow, so neither hides the other. */
export function ActivityLine({ r }: { r: Row }) {
  const l = r.life
  if (l.state === 'ACTIVE' || l.state === 'STOPPED' || l.state === 'UNKNOWN') return l.state === 'STOPPED' ? <span className="dim" title={l.reason}>inactivity suspected</span> : null
  return <span className="dim" title={l.reason}>activity: <b className={`act-${l.activity}`}>{l.activity.toLowerCase()}</b>{l.inactivity_suspected ? ' (inactivity suspected)' : ''}</span>
}

export function KpiCard({ id, label, sev, card, active, onClick, mode }: { id: string; label: string; sev?: Sev; card: CardData; active: boolean; onClick: () => void; mode: 'severity' | 'active' | 'resolved' }) {
  const color = sev ? `var(--sev-${sev})` : mode === 'active' ? 'var(--sev-critical)' : 'var(--ok)'
  return (
    <button className={`cmd-kpi ${active ? 'on' : ''}`} style={{ ['--k' as any]: color }} onClick={onClick} aria-pressed={active} data-kpi={id} title={card.note ?? 'Click to filter the page'}>
      <span className="l">{label}</span>
      <span className="v num">{fmtInt(card.total)}</span>
    </button>
  )
}

export function Risk({ v }: { v: number | null }) {
  if (v == null) return <span className="dim" title="This source records a severity but no risk score">no score</span>
  const c = v >= 80 ? 'critical' : v >= 60 ? 'high' : v >= 35 ? 'medium' : 'low'
  return <span className="risk" title={`Risk ${Math.round(v)} / 100`}><span className="bar"><i style={{ width: `${Math.min(100, v)}%`, background: `var(--sev-${c})` }} /></span><b className="num">{Math.round(v)}</b></span>
}

export function IpBtn({ ip, host, onIp }: { ip: string | null; host?: string | null; onIp: (ip: string) => void }) {
  if (!ip) return NA
  return <span className="iphost"><button className="ent mono" onClick={(e) => { e.stopPropagation(); onIp(ip) }} title="Show everything correlated to this IP">{ip}</button>{host && <span className="dim host">{host}</span>}</span>
}

function Field({ k, children, wide }: { k: string; children: ReactNode; wide?: boolean }) {
  return <div className={`fld ${wide ? 'wide' : ''}`}><span className="k">{k}</span><span className="vv">{children}</span></div>
}

const ACTION_LABEL: Record<string, string> = { allowed: 'Allowed', blocked: 'Blocked', reset: 'Reset', dropped: 'Dropped', 'alert-only': 'Alert only' }
export function actionKind(a: string) { return /^allow/i.test(a) ? 'allowed' : /^reset/i.test(a) ? 'reset' : /^drop/i.test(a) ? 'dropped' : /^(deny|block)/i.test(a) ? 'blocked' : /^alert/i.test(a) ? 'alert-only' : a || 'unknown' }
export function Outcomes({ r }: { r: Row }) {
  const acts = r.telemetry?.actions
  if (!acts?.length) return r.outcome ? <span>{r.outcome}</span> : NA
  const m = new Map<string, number>(); for (const a of acts) m.set(actionKind(a.action), (m.get(actionKind(a.action)) ?? 0) + a.n)
  return <span className="row wrap" style={{ gap: 4 }}>{[...m].map(([k, n]) => <span key={k} className={`badge ${k === 'allowed' ? 'allow' : k === 'alert-only' ? 'neutral' : 'deny'}`} title="Firewall action recorded on the matching events">{ACTION_LABEL[k] ?? k} {fmtInt(n)}</span>)}</span>
}

/** Live timing block: started, last activity, ended, duration, since last. Re-renders once per second from the shared clock. */
export function Timing({ r, fetchedAt, dense }: { r: Row; fetchedAt: number; dense?: boolean }) {
  const now = useClock()
  const { duration, since } = liveDuration(r, now, fetchedAt)
  const l = r.life
  return (
    <div className={`timing ${dense ? 'dense' : ''}`}>
      <Field k="Started">{fmtFull(l.started_at)}</Field>
      <Field k="Last activity">{fmtFull(l.last_activity_at)}</Field>
      <Field k="Ended">{l.ended_at ? <>{fmtFull(l.ended_at)} <span className="dim">(analyst resolution)</span></> : <span title="No termination event is recorded, so the end is not established">Not ended / not established</span>}</Field>
      <Field k="Duration"><span className="num">{durText(duration)}</span>{l.activity === 'ACTIVE' && l.state !== 'RESOLVED' && <span className="live-dot counting" title="Counting live" />}</Field>
      <Field k="Time since last event"><span className="num">{durText(since)}</span></Field>
      <Field k="Events"><span className="num">{fmtInt(r.events)}</span></Field>
    </div>
  )
}

export function AlertCard({ r, rank, fetchedAt, onOpen, onIp, selected }: { r: Row; rank?: number; fetchedAt: number; onOpen: (r: Row) => void; onIp: (ip: string) => void; selected?: boolean }) {
  const [x, setX] = useState(false)
  const l = r.life, activeNow = l.state === 'ACTIVE' || (l.activity === 'ACTIVE' && l.state !== 'RESOLVED')
  return (
    <article className={`acard sev-${r.severity} ${activeNow ? 'is-active' : ''} ${selected ? 'sel' : ''}`} data-id={r.id}>
      <header onClick={() => onOpen(r)} role="button" tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && onOpen(r)}>
        {rank != null && <span className="rank num">{rank}</span>}
        <div className="ttl"><b>{r.name}</b><span className="dim mono idtxt" title={r.id}>{r.source === 'ti' ? 'CSIRT-Fin' : 'NDR'} · {r.id.length > 22 ? `${r.id.slice(0, 20)}…` : r.id}</span></div>
        <div className="grow" />
        <span className={`badge ${r.severity}`}>{SEV_LABEL[r.severity]}</span>
        <StateBadge state={l.state} />
        <ActivityLine r={r} />
        <Risk v={r.risk} />
      </header>
      {l.notice && <div className="notice" role="status">{l.notice}</div>}
      <div className="flow">
        <IpBtn ip={r.src_ip} host={r.src_host} onIp={onIp} /><span className="arrow">→</span><IpBtn ip={r.dst_ip} host={r.dst_host} onIp={onIp} />
        <span className="dim mono">{r.dst_port != null ? `:${r.dst_port}` : ''}{r.protocol ? ` / ${r.protocol}` : ''}</span>
        <div className="grow" />
        <Outcomes r={r} />
      </div>
      <Timing r={r} fetchedAt={fetchedAt} />
      <div className="meta">
        <Field k="User">{orNA(r.user)}</Field><Field k="Application">{orNA(r.application)}</Field>
        <Field k="Technique">{orNA(r.category ? r.category.replace(/_/g, ' ') : null)}</Field>
        <Field k="MITRE ATT&CK">{r.mitre.length ? r.mitre.slice(0, 2).map((m) => <a key={m.id} className="tag rule" href={`https://attack.mitre.org/techniques/${m.id.replace('.', '/')}/`} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()} title={m.name}>{m.id}</a>) : NA}</Field>
        <Field k="Assets">{fmtInt(r.assets)}</Field>
      </div>
      <footer>
        <button className="btn sm ghost" onClick={() => setX(!x)} aria-expanded={x}>{x ? <ChevronDown size={14} /> : <ChevronRight size={14} />} Details</button>
        <span className="dim">{r.assignee ? `assigned to ${r.assignee}` : r.source === 'ml' ? 'unassigned' : ''}</span>
        <div className="grow" />
        <button className="btn sm primary" onClick={() => onOpen(r)}><Crosshair size={13} /> Investigate</button>
      </footer>
      {x && (
        <div className="xp">
          <div><span className="k">Why this rank</span><ul>{r.priority_basis.map((b) => <li key={b}>{b}</li>)}</ul><span className="dim">Priority {r.priority}. A transparent sum, shown so an analyst can disagree with it.</span></div>
          <div><span className="k">Why this activity status</span><p>{l.reason}</p></div>
          <div><span className="k">Telemetry on this pair</span>{r.telemetry ? <ul><li>Events matched: {fmtInt(r.telemetry.events)}</li><li>Users: {r.telemetry.users.join(', ') || 'none recorded'}</li><li>Applications: {r.telemetry.applications.join(', ') || 'none recorded'}</li><li>Last event received (ingested): {fmtFull(r.telemetry.last_event_received)}</li></ul> : <p className="dim">No matching telemetry was found for this address pair.</p>}</div>
          <div><span className="k">Destination port / protocol</span><p>{r.dst_port != null ? `${r.dst_port}` : 'Not available'} / {r.protocol ?? 'Not available'} · direction {r.direction ?? 'Not available'}</p></div>
        </div>
      )}
    </article>
  )
}

/** One row of a severity list. Compact, so 25–100 per page stay readable. */
export function AlertRow({ r, fetchedAt, onOpen, onIp, checked, onCheck }: { r: Row; fetchedAt: number; onOpen: (r: Row) => void; onIp: (ip: string) => void; checked: boolean; onCheck: (v: boolean) => void }) {
  const now = useClock()
  const { duration, since } = liveDuration(r, now, fetchedAt)
  return (
    <tr className={`arow ${r.life.activity === 'ACTIVE' && r.life.state !== 'RESOLVED' ? 'is-active' : ''}`} onClick={() => onOpen(r)}>
      <td onClick={(e) => e.stopPropagation()}>{r.source === 'ml' ? <input type="checkbox" checked={checked} onChange={(e) => onCheck(e.target.checked)} aria-label={`Select ${r.id}`} /> : <input type="checkbox" disabled title="CSIRT-Fin findings cannot be assigned" />}</td>
      <td><div className="ttl"><b>{r.name}</b></div><div className="dim mono idtxt" title={r.id}>{r.id.length > 18 ? `${r.id.slice(0, 16)}…` : r.id}</div></td>
      <td><StateBadge state={r.life.state} small /></td>
      <td><Risk v={r.risk} /></td>
      <td><IpBtn ip={r.src_ip} host={r.src_host} onIp={onIp} /></td>
      <td><IpBtn ip={r.dst_ip} host={r.dst_host} onIp={onIp} /><span className="dim mono">{r.dst_port != null ? `:${r.dst_port}` : ''}</span></td>
      <td className="dim">{r.application ?? r.user ?? 'n/a'}</td>
      <td title={fmtFull(r.life.started_at)} className="num">{fmtTime(r.life.started_at)}</td>
      <td title={`${fmtFull(r.life.last_activity_at)} (${durText(since)} ago)`} className="num">{fmtTime(r.life.last_activity_at)}<div className="dim">{shortDur(since)} ago</div></td>
      <td className="num" title={durText(duration)}>{shortDur(duration)}</td>
      <td className="num">{fmtInt(r.events)}</td>
      <td className="dim">{r.assignee ?? (r.source === 'ml' ? '—' : 'n/a')}</td>
    </tr>
  )
}

export const PanelIcon = ShieldAlert
