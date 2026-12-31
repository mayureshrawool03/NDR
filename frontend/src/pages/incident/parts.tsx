import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { Copy } from 'lucide-react'
import { Panel, SevBadge } from '@/ui'
import { Ent } from '@/ui/entity'
import { catLabel } from '@/lib/ml'
import { copy } from '@/lib/format'
import { cap, critTone, RISK_LABEL, targetTitle, type RiskView, type TargetView } from '@/lib/inventory'
import { CONF_LABEL, COMPROMISE_TONE, OUTCOME_TONE, istTime, sevLabel, sigLabel, type Assessment } from '@/lib/incident'

export interface Inc { available: boolean; reason?: string; incident: any; details: any; assessment?: Assessment; alert: any; detections: any[]; threat: any; sessions: any; timeline: any[]; history: any; other_sources: any[]; sections: Record<string, string>
  target_servers?: TargetView[]; session_targets?: TargetView[]; inventory_configured?: boolean; risk?: RiskView | null }
export interface AlertD { alert: any; events: any[]; notes: { id: number; ts: number; author: string; body: string }[]; deliveries: any[]; related: any[] }

export const Pill = ({ tone, children, title }: { tone?: string; children: ReactNode; title?: string }) => <span className={`pill ${tone && tone !== 'neutral' ? tone : ''}`} title={title}>{children}</span>

/** Risk 0-100 as a number and a bar. The colour follows the FINAL severity, so the bar and the badge never disagree. */
export function RiskMeter({ score, severity }: { score: number; severity: string }) {
  const v = Math.max(0, Math.min(100, Math.round(score)))
  return (
    <div className={`meter ${severity}`} role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={v} aria-label={`Risk score ${v} out of 100`}>
      <span className="n">{v}<small>/100</small></span><span className="bar"><i style={{ width: `${v}%` }} /></span>
    </div>
  )
}

/** Time in IST. */
export function TimeBoth({ t, label }: { t: number | null | undefined; label?: string }) {
  return <span>{label && <b>{label} </b>}{istTime(t)}</span>
}

/** One target: "on X". Several: name the source and the count, so the title never implies a single victim. */
export function titleOf(i: Inc): string {
  const top = i.detections[0], cat = top ? catLabel(top.category) : 'Incident'
  const targets: any[] = i.threat?.available ? i.threat.targets ?? [] : []
  const what = `${cat.charAt(0).toUpperCase()}${cat.slice(1)}`
  if (targets.length === 1) return `${what} on ${targets[0].asset}`
  if (targets.length > 1) return `${what} from ${i.incident.key_value} against ${targets.length} assets`
  return `${what}${i.incident.key_type === 'src' ? ` from ${i.incident.key_value}` : ` on ${i.incident.key_value}`}`
}

export function firewallActions(i: Inc): string {
  const a: any[] = i.threat?.available ? i.threat.actions ?? [] : []
  return a.length ? a.map((x) => `${x.action} ×${Number(x.n).toLocaleString('en-US')}`).join(', ') : 'Not available (no firewall threat events)'
}
export function destination(i: Inc): { asset: string | null; more: number; port: number | null; apps: string } {
  const th = i.threat?.available ? i.threat : null
  const app = th?.applications?.[0]
  return { asset: th?.targets?.[0]?.asset ?? null, more: Math.max(0, (th?.targets?.length ?? 0) - 1), port: app?.dst_port ?? null, apps: (th?.applications ?? []).slice(0, 3).map((x: any) => `${x.application || 'unknown'}/${x.dst_port}`).join(', ') }
}

export function IncidentHeader({ i, a, status, statusTone, assignee, onBack }: { i: Inc; a: Assessment | undefined; status: string; statusTone: string; assignee: string | null; onBack: ReactNode }) {
  const inc = i.incident, sev = a?.severity.final ?? inc.severity, d = destination(i), th = i.threat?.available ? i.threat : null
  const first = th?.signatures?.[0]
  return (
    <header className={`inc-head sev-${sev}`}>
      <div className="row wrap" style={{ gap: 8, alignItems: 'flex-start' }}>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="dim" style={{ fontSize: 12, marginBottom: 2 }}>{onBack}</div>
          <h1>{titleOf(i)}</h1>
          <div className="inc-meta">
            <span>Incident <b className="mono">{inc.id}</b> <button className="btn sm icon ghost" aria-label="Copy incident ID" onClick={() => copy(inc.id)} style={{ verticalAlign: 'middle' }}><Copy size={12} /></button></span>
            <TimeBoth t={inc.first_seen} label="Detected" />
            <TimeBoth t={inc.last_seen} label="Latest activity" />
            {a && <span><b>Duration</b> {a.duration.human}</span>}
          </div>
        </div>
        <div className="row wrap" style={{ gap: 6 }}>
          <Pill tone={statusTone} title="Investigation status (set by analysts)">{status}</Pill>
          {assignee ? <Pill title="Assigned analyst">owner: {assignee}</Pill> : <Pill title="Nobody owns this yet">unassigned</Pill>}
        </div>
      </div>
      <div className="inc-meta" style={{ marginTop: 10, gap: '4px 22px' }}>
        <span><b>Source</b> {inc.key_type === 'src' ? <Ent type="ip" value={inc.key_value} /> : <span className="dim">Not available</span>}</span>
        <span><b>Destination</b> {d.asset ? <><Ent type="ip" value={d.asset} />{d.port != null && <span className="mono">:{d.port}</span>}{d.more > 0 && <span className="dim"> +{d.more} more</span>}</> : <span className="dim">Not available</span>}</span>
        <span><b>Direction</b> {th?.events?.[0]?.direction ?? i.detections[0]?.observed?.direction ?? 'unknown'}</span>
        <span><b>Signature</b> {first ? <>{sigLabel(first.name, first.threat_id)}{th.signatures.length > 1 && <span className="dim"> +{th.signatures.length - 1} more</span>}</> : <span className="dim">Not available</span>}</span>
        <span><b>Firewall action</b> {firewallActions(i)}</span>
        <span><b>Target server</b> {primaryTarget(i)}</span>
      </div>
      {a ? (
        <div className="inc-state">
          <div><div className="l">Severity</div><div className="row" style={{ gap: 8 }}><SevBadge s={a.severity.final} />{a.severity.original_firewall && <span className="dim" title="The severity the firewall gave the signature; never changed by this engine">firewall: {sevLabel(a.severity.original_firewall)}</span>}</div><div className="s">{a.severity.differs ? 'Differs from the firewall rating; see Overview.' : 'Matches the firewall rating.'}</div></div>
          <div><div className="l">Risk score</div><RiskMeter score={a.severity.risk_score} severity={a.severity.final} /><div className="s">A 0-100 ranking aid, not a probability.</div></div>
          <div><div className="l">Firewall outcome</div><Pill tone={OUTCOME_TONE[a.outcome.state]}>{a.outcome.label}</Pill><div className="s">{a.outcome.not_blocked_events ? `${a.outcome.not_blocked_events.toLocaleString('en-US')} not blocked` : a.outcome.reset_events ? `${a.outcome.reset_events.toLocaleString('en-US')} reset` : a.outcome.dropped_events ? `${a.outcome.dropped_events.toLocaleString('en-US')} dropped` : 'no firewall action'}</div></div>
          <div><div className="l">Compromise</div><Pill tone={COMPROMISE_TONE[a.compromise.status]}>{a.compromise.label}</Pill><div className="s">{a.compromise.status === 'unverified' ? 'Not shown by available telemetry.' : a.compromise.status === 'suspected' ? 'Possible; not confirmed.' : 'Analyst decision.'}</div></div>
          <div><div className="l">Detection confidence</div><Pill tone={a.confidence.level === 'high' ? 'ok' : undefined}>{CONF_LABEL[a.confidence.level]}</Pill><div className="s">That the activity is a genuine attempt, not that it succeeded.</div></div>
        </div>
      ) : <div className="callout warn" style={{ marginTop: 12 }}>The deterministic assessment is not available from this server version; the detections below are unchanged.</div>}
    </header>
  )
}

/** The five questions an analyst asks first, each answered from the assessment and the logs. */
export function AnswerBand({ i, a }: { i: Inc; a: Assessment }) {
  const th = i.threat?.available ? i.threat : null, targets: any[] = th?.targets ?? []
  return (
    <div className="answers">
      <div><div className="q">What happened</div><div className="a">{a.headline}</div></div>
      <div><div className="q">Which assets</div><div className="a">{targets.length ? targets.slice(0, 4).map((t, k) => <span key={t.asset}>{k > 0 && ', '}<Link to={`/assets/${encodeURIComponent(t.asset)}`} className="mono">{t.asset}</Link></span>) : <span className="dim">{i.incident.key_type === 'asset' ? <Link to={`/assets/${encodeURIComponent(i.incident.key_value)}`} className="mono">{i.incident.key_value}</Link> : 'No target recorded: no firewall threat events'}</span>}{targets.length > 4 && <span className="dim"> +{targets.length - 4} more</span>}</div></div>
      <div><div className="q">What evidence</div><div className="a">{a.counts.threat_events ? `${a.counts.threat_events.toLocaleString('en-US')} firewall threat events, ${a.counts.signatures} signature${a.counts.signatures === 1 ? '' : 's'}, over ${a.duration.human}.` : `${a.counts.detections} behavioural detection${a.counts.detections === 1 ? '' : 's'} over ${a.duration.human}; no firewall threat events.`} <span className="dim">Evidence tab.</span></div></div>
      <div><div className="q">Blocked? Compromised?</div><div className="a">{a.outcome.label}{a.counts.threat_events > 0 && <span className="dim"> ({[a.outcome.not_blocked_events && `${a.outcome.not_blocked_events.toLocaleString('en-US')} not blocked`, a.outcome.reset_events && `${a.outcome.reset_events.toLocaleString('en-US')} reset`, a.outcome.dropped_events && `${a.outcome.dropped_events.toLocaleString('en-US')} dropped`].filter(Boolean).join(', ')})</span>}. Compromise: <b>{a.compromise.label.toLowerCase()}</b>.</div></div>
      <div><div className="q">What next</div><div className="a">{a.next_action}</div></div>
    </div>
  )
}

// ===================================================================================================== target server and calculated risk
/** The server the incident hit, from the inventory, or "Unknown" with the reason; never a guess. */
export function primaryTarget(i: Inc) {
  const t = i.target_servers ?? []
  if (!t.length) return <span className="dim">{i.inventory_configured === false ? 'Unknown (no server inventory imported)' : 'Unknown'}</span>
  const r = t.find((x) => x.status === 'resolved') ?? t[0]
  return r.status === 'resolved'
    ? <span><Link to={`/servers?q=${encodeURIComponent(r.name ?? '')}`}><b>{r.name}</b></Link> <span className="dim">{cap(r.environment)} · {cap(r.criticality)} criticality{t.length > 1 ? ` · +${t.length - 1} more` : ''}</span></span>
    : <span title={r.reason}>Unknown <span className="dim">({r.published_ip || r.internal_ip}{t.length > 1 ? `, +${t.length - 1} more` : ''})</span></span>
}

export function ServerCard({ t }: { t: TargetView }) {
  const r = t.status === 'resolved'
  return (
    <div className={`callout ${r ? '' : 'warn'}`} data-testid="target-server">
      <div className="row wrap" style={{ gap: 8, alignItems: 'baseline' }}>
        <b>{r ? t.name : 'Unknown server'}</b>
        {r && <><Pill tone={t.environment === 'production' ? 'warn' : undefined}>{cap(t.environment)}</Pill><Pill tone={critTone(t.criticality)}>{cap(t.criticality)} criticality</Pill>{t.role && <span className="dim">{t.role}</span>}</>}
        {r && t.confidence === 'medium' && <Pill title={t.notes?.join(' ')}>mapping: medium confidence</Pill>}
      </div>
      <ul className="fact-list" style={{ marginTop: 6 }}>
        {r && t.hostname && <li><span className="k">Hostname</span><span className="mono">{t.hostname}</span></li>}
        <li><span className="k">Public address</span><span className="mono">{t.published_ip || (r && t.public_ips?.join(', ')) || 'Unknown'}</span>{t.published_ip && <span className="dim"> as seen by the firewall</span>}</li>
        <li><span className="k">Private address</span><span className="mono">{t.internal_ip || (r && t.private_ips?.join(', ')) || 'Unknown'}</span>{t.published_ip && t.internal_ip && t.published_ip !== t.internal_ip && <span className="dim"> after NAT</span>}</li>
        <li><span className="k">Ports</span>{t.ports.length ? t.ports.join(', ') : <span className="dim">Unknown</span>}{t.events > 0 && <span className="dim"> · {t.events.toLocaleString('en-US')} events</span>}</li>
        {r && t.owner && <li><span className="k">Owner</span>{t.owner}</li>}
        {r && t.matched_by && <li><span className="k">Matched by</span><span className="dim">{t.matched_by.map((m) => m.replace(/_/g, ' ')).join(' + ')}</span></li>}
        {!r && <li><span className="k">Why unknown</span><span>{t.reason}</span></li>}
      </ul>
      {r && t.notes?.length ? <div className="dim" style={{ fontSize: 12 }}>{t.notes.join(' ')}</div> : null}
    </div>
  )
}

export function TargetServersPanel({ i }: { i: Inc }) {
  const t = i.target_servers ?? []
  return (
    <Panel title="Target servers" sub="Mapped from the firewall's published and translated addresses through the server inventory. A destination the inventory cannot name stays Unknown, with the reason.">
      {i.inventory_configured === false && <div className="note warn" role="note">No server inventory has been imported, so no destination can be named. Import one under Servers.</div>}
      <div className="stack" style={{ gap: 8 }}>
        {t.length ? t.map((x) => <ServerCard key={`${x.published_ip}>${x.internal_ip}`} t={x} />) : <div className="dim">The incident records no destination address.</div>}
      </div>
    </Panel>
  )
}

/** Calculated incident risk: every component with its points and reason. Separate from the detection severity, the firewall rating, the AI confidence and the attack outcome. */
export function RiskPanel({ risk, detection }: { risk: RiskView | null | undefined; detection: string }) {
  if (!risk) return <Panel title="Calculated risk" sub="Not available"><div className="dim">The calculated risk could not be computed for this incident (the server inventory or alert store may be unavailable). The detection severity above is unchanged.</div></Panel>
  return (
    <Panel title="Calculated incident risk" sub="Transparent and additive. Not a probability, and the AI plays no part in it.">
      <div className="row wrap" style={{ gap: 10, marginBottom: 8 }}>
        <RiskMeter score={risk.score} severity={risk.level} />
        <span className="dim">level</span><SevBadge s={risk.level} />
        <span className="dim">detection severity</span><SevBadge s={detection} />
        {risk.escalated && <Pill tone="warn" title={risk.explanation}>notification priority raised to {risk.routing_severity}</Pill>}
      </div>
      <table className="tbl dense" aria-label="Risk components"><thead><tr><th>Component</th><th className="r">Points</th><th>Why</th></tr></thead>
        <tbody>{risk.components.map((c) => <tr key={c.name}><td>{RISK_LABEL[c.name] ?? c.name}</td><td className="r mono">{c.points}/{c.max}</td><td className="dim wrap">{c.reason}</td></tr>)}</tbody></table>
      <div className="dim" style={{ fontSize: 12, marginTop: 6 }}>Not part of the score: {risk.not_included.join('; ')}.</div>
    </Panel>
  )
}
