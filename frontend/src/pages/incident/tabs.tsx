import { Fragment, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, Panel, SevBadge, SevStack, Tag, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart, type SeriesDef } from '@/charts'
import { useApi, useScoped } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { catLabel } from '@/lib/ml'
import { STATUS_LABEL, STATUS_TONE } from '@/lib/ml'
import { fmtBytes, fmtInt, fmtTime, show } from '@/lib/format'
import { useGo } from '@/lib/scope'
import { COMPROMISE_TONE, NO_FILTER, OUTCOME_TONE, REC_GROUPS, istTime, filterEvents, sigLabel, signaturesOf, sortEvents, type Assessment, type EventFilter, type EventRow, type SortKey } from '@/lib/incident'
import { cap } from '@/lib/inventory'
import { useOpenEvent } from '../events'
import { Pill, RiskMeter, RiskPanel, TargetServersPanel, TimeBoth, destination, firewallActions, primaryTarget, type AlertD, type Inc } from './parts'

const MEANING: Record<string, string> = {
  detected_not_blocked: 'Detected, not blocked: the session continued. Whether the target was affected is not established.',
  connection_reset: 'Connection reset by the firewall after the match. Data may have reached the target before the reset; compromise is not established.',
  dropped_or_blocked: 'Dropped or blocked: the payload did not reach the target through this session.',
  unknown: 'Not interpreted: the original action is authoritative.',
}
const TL: SeriesDef[] = [{ key: 'allowed', name: 'Allowed sessions', color: (t) => t.allow, stack: 's' }, { key: 'denied', name: 'Denied sessions', color: (t) => t.sev.medium, stack: 's' }, { key: 'threats', name: 'Threat events', color: (t) => t.sev.critical, type: 'line' }]
const KIND_LABEL: Record<string, string> = { firewall: 'Firewall', detection: 'Detection', correlation: 'Correlation', repeat: 'Repeat', summary: 'Summary', analyst: 'Analyst', system: 'System', ai: 'AI (advisory)' }

const Sec = ({ children }: { children: string }) => <div className="sec-label">{children}</div>
const Fact = ({ k, children }: { k: string; children: React.ReactNode }) => <li><span className="k">{k}</span><span style={{ minWidth: 0, wordBreak: 'break-word' }}>{children}</span></li>

// ===================================================================================================== Overview
export function OverviewTab({ i, a, side }: { i: Inc; a: Assessment; side: React.ReactNode }) {
  const rules = useApi<{ rules: { id: string; name: string; params: { key: string; label: string }[]; params_effective: Record<string, number> }[] }>('/api/v4/ml/rules', {}, { stale: 120_000 })
  const byId = new Map((rules.data?.data.rules ?? []).map((r) => [r.id, r]))
  const threshold = (ruleIds: string) => {
    if (rules.isError) return <span className="dim" title="Needs the detection.view permission">not shown for your role</span>
    const parts = String(ruleIds || '').split(',').filter(Boolean).map((id) => byId.get(id)).filter(Boolean) as NonNullable<ReturnType<typeof byId.get>>[]
    if (!parts.length) return <span className="dim">{ruleIds ? 'loading' : 'behavioural model, no fixed threshold'}</span>
    return <span>{parts.map((r, k) => <span key={r.id}>{k > 0 && '; '}{r.params.length ? r.params.map((p) => `${p.label ?? p.key}: ${r.params_effective[p.key]}`).join(', ') : 'any match'}</span>)}</span>
  }
  const detCols: Col<any>[] = [
    { key: 'severity', header: 'Severity', render: (x) => <SevBadge s={x.severity} /> }, { key: 'risk_score', header: 'Risk', r: true, render: (x) => Math.round(x.risk_score) },
    { key: 'category', header: 'Detection', render: (x) => catLabel(x.category) }, { key: 'observations', header: 'Matches', r: true, render: (x) => fmtInt(x.observations) },
    { key: 'threshold', header: 'Threshold', wrap: true, render: (x) => threshold(x.rule_id) },
    { key: 'kind', header: 'Type', render: (x) => <span className="tag">{x.kind === 'rule' ? 'rule' : x.kind === 'ml' ? 'ML' : x.kind === 'statistical' ? 'statistical' : 'combined'}</span> },
    { key: 'when', header: 'First → last', render: (x) => `${fmtTime(x.first_seen)} → ${fmtTime(x.last_seen)}` }]
  const mCols: Col<any>[] = [{ key: 'tactic', header: 'Tactic', render: (m) => <span>{m.tactic} <span className="dim mono">{m.tactic_id}</span></span> }, { key: 'technique_id', header: 'Technique', render: (m) => <span><b className="mono">{m.technique_id}</b> {m.technique}</span> },
    { key: 'confidence', header: 'Mapping confidence', render: (m) => <Pill tone={m.confidence === 'high' ? 'ok' : undefined}>{m.confidence}</Pill> }, { key: 'basis', header: 'Why it is mapped', wrap: true }]
  return (
    <>
    <div className="inc-body">
      <div className="stack">
        <Panel title="Severity, outcome and compromise are three separate questions" sub="Each is answered on its own evidence; none is derived from another">
          <div className="stack" style={{ gap: 12 }}>
            <div><Sec>Severity: how much attention it deserves</Sec>
              <div className="row wrap" style={{ gap: 12, marginBottom: 6 }}><span className="row" style={{ gap: 6 }}><span className="dim">Firewall rating</span>{a.severity.original_firewall ? <SevBadge s={a.severity.original_firewall} /> : <span className="dim">none</span>}</span><span className="dim">→</span><span className="row" style={{ gap: 6 }}><span className="dim">Final</span><SevBadge s={a.severity.final} /></span><span style={{ minWidth: 160 }}><RiskMeter score={a.severity.risk_score} severity={a.severity.final} /></span></div>
              <div className="callout">{a.severity.explanation}</div></div>
            <div><Sec>Outcome: what the firewall telemetry says happened</Sec>
              <div className="row" style={{ gap: 8, marginBottom: 4 }}><Pill tone={OUTCOME_TONE[a.outcome.state]}>{a.outcome.label}</Pill></div>
              <div>{a.outcome.statement}</div>
              {a.outcome.basis.length > 0 && <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>{a.outcome.basis.map((b, k) => <li key={k} className="dim">{b}</li>)}</ul>}</div>
            <div><Sec>Compromise: whether anything shows the target was compromised</Sec>
              <div className="row" style={{ gap: 8, marginBottom: 4 }}><Pill tone={COMPROMISE_TONE[a.compromise.status]}>{a.compromise.label}</Pill></div><div>{a.compromise.statement}</div></div>
            <div><Sec>Detection confidence</Sec><div><Pill tone={a.confidence.level === 'high' ? 'ok' : undefined}>{a.confidence.level}</Pill> <span className="dim">{a.confidence.reason}</span></div></div>
          </div>
        </Panel>
        <RiskPanel risk={i.risk} detection={a.severity.final} />
      </div>
      <div className="stack inc-side">{side}</div>
    </div>
    <div className="stack" style={{ marginTop: 12 }}>
        <Panel title="Detections in this incident" sub="Each detection applies a rule or a model to observed facts. Matches = observation windows or signature matches counted by the rule" flush>
          <DataTable dense cols={detCols} rows={i.detections} rowKey={(x) => x.detection_id} empty={<Empty title="No detections" />} />
        </Panel>
        <Panel title="MITRE ATT&CK mapping" sub="Mapped by rule from the signature family or the detection rule, as an ATTEMPTED technique. Execution on a host is never mapped: it needs telemetry that is not available" flush>
          <DataTable dense cols={mCols} rows={a.mitre} rowKey={(m) => m.technique_id} empty={<Empty title="No technique is mapped" hint="The evidence does not directly name an ATT&CK technique, and none is guessed." />} />
        </Panel>
    </div>
    </>
  )
}

export function KeyFacts({ i, a }: { i: Inc; a: Assessment }) {
  const d = destination(i), th = i.threat?.available ? i.threat : null
  return (
    <Panel title="Key facts" sub="Read from the logs">
      <ul className="fact-list">
        <Fact k="Source">{i.incident.key_type === 'src' ? <Ent type="ip" value={i.incident.key_value} /> : <span className="dim">Not available</span>}</Fact>
        <Fact k="Destination">{d.asset ? <><Ent type="ip" value={d.asset} />{d.port != null && <span className="mono">:{d.port}</span>}{d.more > 0 && <span className="dim"> +{d.more} more (Asset Context)</span>}</> : <span className="dim">Not available</span>}</Fact>
        <Fact k="Applications">{d.apps || <span className="dim">Not available</span>}</Fact>
        <Fact k="Direction">{th?.events?.[0]?.direction ?? i.detections[0]?.observed?.direction ?? 'unknown'}</Fact>
        <Fact k="Signatures">{th?.signatures?.length ? th.signatures.slice(0, 3).map((s: any) => <div key={s.threat_id}>{sigLabel(s.name, s.threat_id)} <span className="dim">(×{fmtInt(s.n)})</span></div>) : <span className="dim">Not available</span>}</Fact>
        <Fact k="Firewall actions">{firewallActions(i)}</Fact>
        <Fact k="Signature matches">{a.counts.threat_events ? fmtInt(a.counts.threat_events) : <span className="dim">0 (behavioural detection)</span>}</Fact>
        <Fact k="Related detections">{fmtInt(a.counts.detections)} <span className="dim">({(i.incident.categories ?? []).length} categories)</span></Fact>
        <Fact k="Target server">{primaryTarget(i)}</Fact>
        <Fact k="Owner">{i.target_servers?.find((x) => x.status === 'resolved')?.owner || <span className="dim">Not provided</span>}</Fact>
      </ul>
    </Panel>
  )
}

// ===================================================================================================== Evidence
export function EvidenceTab({ i, a }: { i: Inc; a: Assessment }) {
  const [open, setOpen] = useState<string | null>(null)
  const th = i.threat?.available ? i.threat : null, evs: EventRow[] = th?.events ?? []
  const sev: Record<string, number> = {}; for (const x of th?.severity ?? []) sev[x.severity] = Number(x.n)
  const returned = evs.reduce((s, e) => s + (Number(e.traffic_matched) ? Number(e.traffic_bytes_received) || 0 : 0), 0)
  const sessions = new Set(evs.filter((e) => Number(e.traffic_matched)).map((e) => `${e.serial_number}/${e.session_id}`)).size
  const sc = i.detections[0]?.score_components ?? {}, comps = Object.entries<any>(sc.components ?? {})
  const detCols: Col<any>[] = [{ key: 'severity', header: 'Severity', render: (x) => <SevBadge s={x.severity} /> }, { key: 'original_severity', header: 'Firewall (orig.)', render: (x) => (x.original_severity ? <SevBadge s={x.original_severity} /> : <span className="dim">none</span>) },
    { key: 'risk_score', header: 'Risk', r: true, render: (x) => Math.round(x.risk_score) }, { key: 'category', header: 'Category', render: (x) => catLabel(x.category) }, { key: 'evidence', header: 'Evidence', wrap: true, render: (x) => <span>{x.evidence?.[0]}</span> },
    { key: 'obs', header: 'Events', r: true, render: (x) => fmtInt(x.observations) }, { key: 'when', header: 'First → last', render: (x) => `${fmtTime(x.first_seen)} → ${fmtTime(x.last_seen)}` }]
  const opened = i.detections.find((x) => x.detection_id === open)
  return (
    <div className="stack">
      <div className="callout"><span className="t">Observed evidence.</span>Everything on this tab is read from firewall logs or computed from them by a fixed rule. The AI assessment is on its own tab and is never mixed in here.</div>
      <div className="grid g-kpi">
        <Kpi label="Firewall threat events" value={th ? fmtInt(a.counts.threat_events) : '—'} sub={<span>{th ? `${th.signatures.length} signature${th.signatures.length === 1 ? '' : 's'}` : 'none linked'}</span>} />
        <Kpi label="Window" value={a.duration.human} sub={<span>first to latest activity</span>} />
        <Kpi label="Targets" value={th ? fmtInt(th.targets.length) : '—'} sub={<span>internal assets (after NAT)</span>} />
        <Kpi label="Sessions with a signature" value={th ? fmtInt(a.counts.sessions ?? sessions) : '—'} sub={<span>joined by firewall serial and session id</span>} />
        <Kpi label="Bytes returned (sample)" value={th ? fmtBytes(returned) : '—'} sub={<span>volume only: not evidence of success</span>} />
      </div>
      {th && <div className="grid g-main">
        <Panel title="Signatures matched" sub="Names and IDs exactly as the firewall logged them" flush>
          <DataTable dense cols={[{ key: 'name', header: 'Signature', wrap: true }, { key: 'threat_id', header: 'ID', r: true }, { key: 'severity', header: 'Firewall severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'family', header: 'Family' },
            { key: 'actions', header: 'Actions', render: (x: any) => (x.actions ?? []).join(', ') }, { key: 'n', header: 'Matches', r: true, render: (x: any) => fmtInt(x.n) }, { key: 'targets', header: 'Targets', r: true, render: (x: any) => fmtInt(x.targets) }]} rows={th.signatures} rowKey={(x: any) => String(x.threat_id)} maxHeight={300} />
        </Panel>
        <div className="stack">
          <Panel title="Firewall severity of matches"><SevStack counts={{ critical: sev.critical ?? 0, high: sev.high ?? 0, medium: sev.medium ?? 0, low: sev.low ?? 0, informational: sev.informational ?? 0 }} /></Panel>
          <Panel title="Firewall actions and what they mean">
            {th.actions.map((x: any, k: number) => <div key={k} style={{ marginBottom: 8 }}><span className="badge neutral">{x.action}</span> <b>{fmtInt(x.n)}</b><div className="dim" style={{ fontSize: 12 }}>{MEANING[x.interpretation]}</div></div>)}
          </Panel>
        </div>
      </div>}
      <Panel title="Detections and their evidence" sub="Click a row for the evidence text and how the severity was weighed" flush>
        <DataTable dense cols={detCols} rows={i.detections} rowKey={(x) => x.detection_id} onRow={(x) => setOpen(open === x.detection_id ? null : x.detection_id)} selected={open} />
        {opened && <div className="ev-detail"><div className="callout" style={{ marginBottom: 8 }}>{opened.score_components?.severity_reason}</div>
          <ul style={{ margin: '0 0 8px', paddingLeft: 18 }}>{opened.evidence.map((e: string, k: number) => <li key={k}>{e}</li>)}</ul>
          <table className="tbl dense"><thead><tr><th>Evidence component</th><th className="r">Strength</th><th className="r">Weight</th><th className="r">Contribution</th></tr></thead><tbody>{Object.entries<any>(opened.score_components?.components ?? {}).map(([k, c]) => <tr key={k}><td>{k.replace('_', ' ')}</td><td className="r">{c.unavailable ? 'n/a' : c.value.toFixed(2)}</td><td className="r">{c.weight.toFixed(2)}</td><td className="r">{c.unavailable ? 'n/a' : c.contribution.toFixed(2)}</td></tr>)}</tbody></table>
          {opened.classification && <div className="callout" style={{ marginBottom: 8 }}><span className="t">Supervised opinion (model {opened.classification.model_version}).</span>
            {opened.classification.predicted_class === 'insufficient_evidence' ? ` The classifier abstained: ${opened.classification.reason ?? 'evidence below its minimums'}.` : ` Predicted: ${opened.classification.predicted_class.replace(/_/g, ' ')}${opened.classification.confidence != null ? ` (vote share ${(opened.classification.confidence * 100).toFixed(0)}%, not a calibrated probability)` : ''}.`}
            {opened.classification.alternatives?.length > 0 && <span> Alternatives: {opened.classification.alternatives.map((a: any) => `${a.class.replace(/_/g, ' ')} ${(a.probability * 100).toFixed(0)}%`).join(', ')}.</span>}
            <div className="dim">Trained on analyst-reviewed detections only; a hypothesis from flow features, not a verdict. {opened.classification.evidence_needed}</div></div>}
          <div className="dim" style={{ marginTop: 6 }}>Rule {opened.rule_id} {opened.rule_version}. {opened.event_refs?.length ? `${opened.event_refs.length} threat event reference(s) stored with this detection.` : ''}</div></div>}
      </Panel>
      {comps.length > 0 && <Panel title="How the top detection was scored" sub="Configurable weights over normalised evidence components; the original firewall severity is a floor, not an input that can be lowered"><div className="callout" style={{ marginBottom: 8 }}>{sc.severity_reason}</div>
        <table className="tbl dense"><thead><tr><th>Evidence</th><th className="r">Strength (0-1)</th><th className="r">Weight</th><th className="r">Contribution</th><th>Status</th></tr></thead><tbody>{comps.map(([k, c]) => <tr key={k}><td>{k.replace('_', ' ')}</td><td className="r">{c.unavailable ? '—' : c.value.toFixed(2)}</td><td className="r">{c.weight.toFixed(2)}</td><td className="r">{c.unavailable ? '—' : c.contribution.toFixed(2)}</td><td className="dim">{c.unavailable ? `unavailable: ${c.note ?? ''}` : c.present ? 'present' : 'absent'}{!c.unavailable && c.note ? ` · ${c.note}` : ''}</td></tr>)}</tbody></table></Panel>}
      {i.details?.stages?.length > 0 && <Panel title="Correlated stages" sub="The order comes from real timestamps; calling it an attack chain is an analyst judgement">
        <div className="stack" style={{ gap: 6 }}>{i.details.stages.map((x: any, k: number) => <div key={k} className="row wrap" style={{ gap: 10 }}><b style={{ minWidth: 150 }}>{k + 1}. {String(x.stage).replace(/_/g, ' ')}</b><TimeBoth t={x.start} /><span className="dim">{x.basis}</span></div>)}</div></Panel>}
      <Panel title="Missing telemetry" sub="What would raise or lower confidence, and is not available in this deployment">
        <ul style={{ margin: 0, paddingLeft: 18 }}>{a.missing_telemetry.map((m, k) => <li key={k}>{/: Not available$/.test(m) ? <><span>{m.replace(/: Not available$/, '')}: </span><span className="dim">Not available</span></> : m}</li>)}</ul>
      </Panel>
    </div>
  )
}

// ===================================================================================================== Timeline
export function TimelineTab({ i, a, al, ai }: { i: Inc; a: Assessment; al: AlertD | undefined; ai: { finished_at: number; model: string; trigger: string } | null | undefined }) {
  const rows = useMemo(() => {
    const tl = a.timeline.map((x) => ({ ...x }))
    for (const e of al?.events ?? []) if (e.kind !== 'created') tl.push({ t: e.ts, kind: e.actor === 'engine' || e.actor === 'notifier' ? 'system' : 'analyst', text: `${e.actor}: ${e.kind}${e.from_value ? ` ${e.from_value} →` : ''} ${e.to_value ?? ''}${e.comment ? ` · "${e.comment}"` : ''}` })
    if (ai) tl.push({ t: ai.finished_at, kind: 'ai', text: `AI analysis completed (${ai.model}, ${ai.trigger}). Advisory; hypotheses are not facts.` })
    return tl.sort((x, y) => x.t - y.t)
  }, [a, al, ai])
  const [kinds, setKinds] = useState<string[]>([])
  const shown = kinds.length ? rows.filter((r) => kinds.includes(r.kind)) : rows
  const present = [...new Set(rows.map((r) => r.kind))]
  return (
    <div className="stack">
      <Panel title="Investigation timeline" sub={`Real timestamps only. All times are IST. Duration of the activity: ${a.duration.human}`} flush
        actions={<span className="row wrap">{present.map((k) => <button key={k} className={`btn sm ${kinds.includes(k) ? 'primary' : ''}`} onClick={() => setKinds((c) => (c.includes(k) ? c.filter((x) => x !== k) : [...c, k]))}>{KIND_LABEL[k] ?? k}</button>)}</span>}>
        <DataTable dense cols={[{ key: 'local', header: 'Time (IST)', render: (x: any) => istTime(x.t) },
          { key: 'kind', header: 'Source', render: (x: any) => <span><span className={`tl-dot ${x.kind}`} />{KIND_LABEL[x.kind] ?? x.kind}</span> }, { key: 'text', header: 'Event', wrap: true }]} rows={shown} rowKey={(_: any, k: number) => String(k)} maxHeight={420} empty={<Empty title="No timeline rows" />} />
        <div className="dim" style={{ padding: '6px 12px' }}>Repeated attempts are summarised (first, first per action, busiest hour, latest) rather than listed one by one; every individual event is on the Raw Events tab.</div>
      </Panel>
      <Panel title="Activity over time" sub="Allowed and denied sessions from the source, with firewall threat events (hourly)">
        {i.timeline.length ? <TimeChart points={i.timeline} series={TL} interval={3600} from={Math.min(...i.timeline.map((x) => x.t)) - 1800} to={Math.max(...i.timeline.map((x) => x.t)) + 5400} label="Incident activity" /> : <Empty title="No activity rows in the incident window" />}
      </Panel>
    </div>
  )
}

// ===================================================================================================== Network activity
export function NetworkTab({ i }: { i: Inc }) {
  const nav = useNavigate(); const open = useOpenEvent()
  const th = i.threat?.available ? i.threat : null
  const [q, setQ] = useState(''); const [act, setAct] = useState(''); const [sort, setSort] = useState<{ field: string; dir: 'asc' | 'desc' }>({ field: 't', dir: 'desc' })
  const rows: any[] = (i.sessions?.available ? i.sessions.rows : []).filter((x: any) => (!act || x.action === act) && (!q || [x.dst_ip, x.nat_dst_ip, x.dst_port, x.application, x.rule_name, x.dst_zone].some((v) => String(v ?? '').toLowerCase().includes(q.toLowerCase()))))
  const sorted = [...rows].sort((a, b) => { const x = a[sort.field], y = b[sort.field]; const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x ?? '').localeCompare(String(y ?? '')); return sort.dir === 'asc' ? c : -c })
  const srvOf = (x: any) => { const internal = x.nat_dst_ip && !['0.0.0.0', '::', ''].includes(x.nat_dst_ip) ? x.nat_dst_ip : x.dst_ip; return (i.session_targets ?? []).find((t) => t.internal_ip === internal) }
  const sc: Col<any>[] = [{ key: 't', sort: 't', header: 'Time', render: (x) => fmtTime(x.t) }, { key: 'dst_ip', sort: 'dst_ip', header: 'Destination', render: (x) => <span><Ent type="ip" value={x.dst_ip} />{x.nat_dst_ip && x.nat_dst_ip !== '0.0.0.0' && <span className="dim"> → {x.nat_dst_ip}</span>}</span> },
    { key: 'server', header: 'Server', render: (x) => { const t = srvOf(x); return t?.status === 'resolved' ? <span title={`${t.hostname} · ${t.environment}`}>{t.name}</span> : <span className="dim" title={t?.reason}>Unknown</span> } },
    { key: 'dst_port', sort: 'dst_port', header: 'Port', render: (x) => `${x.dst_port}/${x.protocol}` }, { key: 'application', sort: 'application', header: 'Application' }, { key: 'action', sort: 'action', header: 'Traffic action', render: (x) => <span className={`badge ${x.action === 'allow' ? 'allow' : 'deny'}`}>{x.action}</span> },
    { key: 'session_end_reason', header: 'Ended' }, { key: 'rule_name', header: 'Rule', wrap: true }, { key: 'bytes_received', sort: 'bytes_received', header: 'Returned', r: true, render: (x) => fmtBytes(x.bytes_received) },
    { key: 'raw', header: '', render: (x) => <button className="btn sm ghost" onClick={(e) => { e.stopPropagation(); open('traffic', { event_time: x.t, sequence_number: x.sequence_number, serial_number: x.serial_number, session_id: x.session_id, src_ip: x.src_ip, dst_ip: x.dst_ip }) }}>Raw</button> }]
  const apps: any[] = th?.applications ?? []
  return (
    <div className="stack">
      {i.sessions?.available ? (
        <Panel title="Traffic sessions from the source" sub="Allowed and denied sessions side by side. Joined to threat events only by firewall serial number and session id" flush>
          <div className="filters"><input className="input" placeholder="Search destination, port, application, rule" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search sessions" style={{ width: 280 }} />
            <select className="input" value={act} onChange={(e) => setAct(e.target.value)} aria-label="Filter by traffic action"><option value="">Any action</option>{[...new Set<string>((i.sessions.rows as any[]).map((x) => x.action))].map((x) => <option key={x}>{x}</option>)}</select>
            <span className="dim">{fmtInt(sorted.length)} of {fmtInt(i.sessions.rows.length)} sessions (newest 300 of the window)</span></div>
          <DataTable dense cols={sc} rows={sorted} rowKey={(x, k) => `${x.serial_number}/${x.session_id}/${k}`} sort={sort} onSort={(f) => setSort((s) => ({ field: f, dir: s.field === f && s.dir === 'desc' ? 'asc' : 'desc' }))} maxHeight={380} empty={<Empty title="No sessions match" />} />
        </Panel>) : <Panel title="Traffic sessions"><Empty title="Not available for an asset incident" hint="Sessions are listed per source address. Open the asset page to see inbound traffic." /></Panel>}
      <div className="grid g-2">
        <Panel title="Ports and applications" flush><DataTable dense cols={[{ key: 'application', header: 'Application', render: (x: any) => x.application || <span className="dim">unknown</span> }, { key: 'dst_port', header: 'Port', r: true }, { key: 'n', header: 'Events', r: true, render: (x: any) => fmtInt(x.n) }]} rows={apps} rowKey={(x: any) => `${x.application}/${x.dst_port}`} empty={<Empty title="No threat events" />} /></Panel>
        <Panel title="Source history" sub="Historical behaviour of this address (retained history only)">
          {i.history ? <table className="kv"><tbody><tr><td>First seen (90 d)</td><td><TimeBoth t={i.history.first_seen} /></td></tr><tr><td>Last seen</td><td><TimeBoth t={i.history.last_seen} /></td></tr><tr><td>Sessions / destinations</td><td>{fmtInt(i.history.events)} sessions to {fmtInt(i.history.dsts)} destinations</td></tr><tr><td>Allowed / denied</td><td>{fmtInt(i.history.allowed)} / {fmtInt(i.history.denied)}</td></tr><tr><td>Threat events ever</td><td>{fmtInt(i.history.threats_ever)}{i.history.first_threat ? ` (first ${fmtTime(i.history.first_threat)})` : ''}</td></tr></tbody></table> : <div className="dim">Not applicable for an asset incident.</div>}
        </Panel>
      </div>
      <div className="dim">Byte counts are volume measurements. They are not evidence that an exploit worked or failed. <Link to={`/ip/${encodeURIComponent(i.incident.key_value)}`} onClick={(e) => { e.preventDefault(); nav(`/ip/${encodeURIComponent(i.incident.key_value)}`) }}>Open the full IP investigation</Link></div>
    </div>
  )
}

// ===================================================================================================== Related alerts
export function RelatedTab({ i, selfId }: { i: Inc; selfId: string }) {
  const nav = useNavigate()
  const q = useApi<{ rows: any[]; total: number }>('/api/v4/ml/alerts', { q: i.incident.key_value, limit: 25, sort: 'severity' }, { stale: 20_000 })
  const rows = (q.data?.data.rows ?? []).filter((r) => r.id !== selfId)
  return (
    <div className="stack">
      <Panel title="Correlation" sub="How this incident was assembled">
        <ul className="fact-list"><Fact k="Grouped by">{i.incident.key_type === 'src' ? 'source address' : 'target asset'} <span className="mono">{i.incident.key_value}</span> (one incident per episode, not per calendar day)</Fact>
          <Fact k="Detections">{fmtInt(i.detections.length)} in {(i.incident.categories ?? []).length} categories: {(i.incident.categories ?? []).map(catLabel).join(', ')}</Fact>
          <Fact k="Correlation status">{i.details?.stages?.length > 1 ? `${i.details.stages.length} ordered stages` : 'single stage'}<span className="dim"> · duplicates of the same signature are counted once as repeated activity, not as independent proof</span></Fact></ul>
      </Panel>
      <Panel title="Other alerts for this address" sub="Alerts whose source, asset or category matches this incident's address" flush>
        <Async q={q} what="related alerts" rows={4}>{() => (
          <DataTable dense cols={[{ key: 'severity', header: 'Severity', render: (x: any) => <SevBadge s={x.severity} /> }, { key: 'risk', header: 'Risk', r: true, render: (x: any) => Math.round(x.risk) }, { key: 'category', header: 'Category', render: (x: any) => catLabel(x.category) },
            { key: 'status', header: 'Status', render: (x: any) => <span className={`badge ${STATUS_TONE[x.status] ?? 'neutral'}`}>{STATUS_LABEL[x.status] ?? x.status}</span> }, { key: 'asset', header: 'Asset', render: (x: any) => <span className="mono">{x.asset || x.src_ip}</span> }, { key: 'last_seen', header: 'Last seen', render: (x: any) => fmtTime(x.last_seen) }]}
            rows={rows} rowKey={(x: any) => x.id} onRow={(x: any) => nav(`/ml/alerts/${x.id}`)} empty={<Empty title="No other alerts for this address" />} />)}</Async>
      </Panel>
      <Panel title="Other sources against the same targets" sub="From the firewall threat events in the incident window" flush>
        <DataTable dense cols={[{ key: 'src_ip', header: 'Source', render: (x: any) => <Ent type="ip" value={x.src_ip} /> }, { key: 'n', header: 'Events', r: true, render: (x: any) => fmtInt(x.n) }, { key: 'sigs', header: 'Signatures', r: true, render: (x: any) => fmtInt(x.sigs) }]} rows={i.other_sources} rowKey={(x: any) => x.src_ip} onRow={(x: any) => nav(`/ip/${encodeURIComponent(x.src_ip)}`)} empty={<Empty title="None in this window" />} />
      </Panel>
    </div>
  )
}

// ===================================================================================================== Asset context
export function AssetTab({ i }: { i: Inc }) {
  const targets: any[] = i.threat?.available ? i.threat.targets : i.incident.key_type === 'asset' ? [{ asset: i.incident.key_value, n: 0 }] : []
  const [pick, setPick] = useState(targets[0]?.asset ?? '')
  const asset = pick || targets[0]?.asset || ''
  const q = useScoped<any>('/api/v4/asset', { asset }, { enabled: !!asset })
  if (!asset) return <Panel title="Asset context"><Empty title="No target asset is recorded" hint="This incident has no firewall threat events, so no internal target is known. Open the source's IP investigation instead." /></Panel>
  return (
    <div className="stack">
      <TargetServersPanel i={i} />
      <Panel title="Affected assets" sub="Internal addresses (after NAT) that the activity targeted" flush>
        <DataTable dense cols={[{ key: 'asset', header: 'Asset', render: (x: any) => <Link to={`/assets/${encodeURIComponent(x.asset)}`} className="mono">{x.asset}</Link> }, { key: 'published_ip', header: 'Published address', render: (x: any) => x.published_ip ? <Ent type="ip" value={x.published_ip} /> : <span className="dim">—</span> }, { key: 'n', header: 'Events', r: true, render: (x: any) => fmtInt(x.n) }, { key: 'ports', header: 'Ports', r: true, render: (x: any) => fmtInt(x.ports) },
          { key: 'sel', header: '', render: (x: any) => <button className="btn sm" onClick={() => setPick(x.asset)} disabled={x.asset === asset}>{x.asset === asset ? 'Shown below' : 'Show context'}</button> }]} rows={targets} rowKey={(x: any) => x.asset} />
      </Panel>
      <Panel title={<span>Context for <span className="mono">{asset}</span></span>} sub="Traffic and alert data from the selected time range, plus the inventory entry when the server is mapped" q={q}
        actions={<span className="row"><Link className="btn sm" to={`/assets/${encodeURIComponent(asset)}`}>Open asset page</Link><Link className="btn sm" to={`/ml/baseline/${encodeURIComponent(asset)}`}>ML baseline</Link></span>}>
        <Async q={q} what="this asset" rows={6}>{(d) => (
          <div className="stack">
            <div className="grid g-kpi">
              <Kpi label="Inbound sessions" value={fmtInt(d.inbound?.sessions)} sub={<span>{fmtInt(d.inbound?.peers)} unique sources</span>} />
              <Kpi label="Denied inbound" value={fmtInt(d.inbound?.denied)} sub={<span>firewall policy outcome</span>} />
              <Kpi label="Threat events (target)" value={fmtInt(d.threats?.events)} sub={<span>{fmtInt(d.threats?.signatures)} signatures</span>} />
              <Kpi label="Open alerts" value={fmtInt(d.alerts?.open)} tone={d.alerts?.open ? 'crit' : undefined} sub={<span>this and other incidents</span>} />
            </div>
            <ul className="fact-list">
              <Fact k="Server (inventory)">{(() => { const t = i.target_servers?.find((x) => x.internal_ip === asset); return t?.status === 'resolved' ? <span><b>{t.name}</b> <span className="dim">{t.hostname}</span></span> : <span className="dim">Unknown{t?.reason ? `: ${t.reason}` : ''}</span> })()}</Fact>
              <Fact k="Criticality / owner">{(() => { const t = i.target_servers?.find((x) => x.internal_ip === asset); return t?.status === 'resolved' ? <span>{cap(t.criticality)} · {t.owner || 'owner not provided'}</span> : <span className="dim">Not available</span> })()}</Fact>
              <Fact k="Zone">{show(d.zone_inbound ?? d.zone_outbound)}</Fact><Fact k="Environment">{d.environments?.length ? d.environments.join(', ') : <span className="dim">not configured (Notifications page)</span>}</Fact>
              <Fact k="First / last seen">{d.history?.first_ever ? <TimeBoth t={d.history.first_ever} /> : <span className="dim">Not available</span>}{d.history?.last_ever ? <span className="dim"> → {fmtTime(d.history.last_ever)}</span> : null}</Fact>
              <Fact k="Services seen inbound">{(d.services ?? []).slice(0, 5).map((s: any) => `${s.application || 'unknown'}/${s.port}/${s.protocol} (${fmtInt(s.sessions)})`).join(', ') || <span className="dim">Not available</span>}</Fact>
            </ul>
            <div className="dim" style={{ fontSize: 12 }}>Not available in this deployment: {(d.not_available ?? d.telemetry?.not_available ?? []).join('; ')}.</div>
          </div>)}</Async>
      </Panel>
    </div>
  )
}

// ===================================================================================================== Recommended actions
export function ActionsTab({ i, a, aiActions }: { i: Inc; a: Assessment; aiActions: string[] }) {
  const go = useGo()
  return (
    <div className="stack">
      <div className="callout"><span className="t">Specific to this event.</span>These steps use the targets, ports, signatures and times of this incident. They are suggestions for people: nothing here changes a firewall or isolates a host automatically.</div>
      {REC_GROUPS.map(([k, title, sub]) => (
        <section key={k} className="rec-group"><h4>{title}<span>{sub}</span></h4>{a.recommendations[k].length ? <ol>{a.recommendations[k].map((t, n) => <li key={n}>{t}</li>)}</ol> : <div className="dim" style={{ padding: 12 }}>Nothing specific to add.</div>}</section>
      ))}
      {aiActions.length > 0 && <section className="ai-frame"><div className="ai-banner"><Tag kind="inferred">AI-generated</Tag>Model suggestions: advisory, from the AI assessment</div><div className="ai-body"><ul style={{ margin: 0, paddingLeft: 18 }}>{aiActions.map((t, n) => <li key={n}>{t}</li>)}</ul></div></section>}
      <div className="row wrap">{i.incident.key_type === 'src' && <button className="btn sm" onClick={() => go(`/ip/${encodeURIComponent(i.incident.key_value)}`)}>Investigate {i.incident.key_value}</button>}<button className="btn sm" onClick={() => go('/threats', { src: i.incident.key_value })}>Threat Center</button><button className="btn sm" onClick={() => go('/traffic/inbound')}>Inbound traffic</button></div>
    </div>
  )
}

// ===================================================================================================== Raw events
export function RawEventsTab({ i }: { i: Inc }) {
  const { can } = useAuth(); const open = useOpenEvent()
  const all: EventRow[] = i.threat?.available ? i.threat.events : []
  const [f, setF] = useState<EventFilter>(NO_FILTER); const [sort, setSort] = useState<{ key: SortKey; dir: 'asc' | 'desc' }>({ key: 't', dir: 'desc' }); const [expanded, setExpanded] = useState<string | null>(null)
  const sigs = useMemo(() => signaturesOf(all), [all])
  const rows = useMemo(() => sortEvents(filterEvents(all, f), sort.key, sort.dir), [all, f, sort])
  const th = (key: SortKey, label: string) => <th className="sortable" onClick={() => setSort((s) => ({ key, dir: s.key === key && s.dir === 'desc' ? 'asc' : 'desc' }))} aria-sort={sort.key === key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>{label}{sort.key === key ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : ''}</th>
  const toEpoch = (v: string) => (v ? Math.floor(new Date(v).getTime() / 1000) : null)
  if (!i.threat?.available) return <Panel title="Raw events"><Empty title="No firewall threat events are linked to this incident" hint="This is a behavioural detection. Its supporting traffic sessions are on the Network Activity tab, each with a Raw button." /></Panel>
  return (
    <Panel title="Firewall threat events" sub={`Original records as normalised by the engine: names, IDs and actions exactly as logged. Newest 300 of the incident window. "Original log" opens the unmodified stored line`} flush>
      <div className="filters" role="search">
        <input className="input" placeholder="Search all fields" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} aria-label="Search events" style={{ width: 200 }} />
        {['critical', 'high', 'medium', 'low', 'informational'].map((s) => <button key={s} className={`btn sm ${f.severity.includes(s) ? 'primary' : ''}`} onClick={() => setF({ ...f, severity: f.severity.includes(s) ? f.severity.filter((x) => x !== s) : [...f.severity, s] })}>{s === 'informational' ? 'info' : s}</button>)}
        <input className="input" placeholder="Source IP" value={f.src} onChange={(e) => setF({ ...f, src: e.target.value })} aria-label="Filter by source IP" style={{ width: 120 }} />
        <input className="input" placeholder="Destination IP" value={f.dst} onChange={(e) => setF({ ...f, dst: e.target.value })} aria-label="Filter by destination IP" style={{ width: 120 }} />
        <select className="input" value={f.signature} onChange={(e) => setF({ ...f, signature: e.target.value })} aria-label="Filter by signature" style={{ maxWidth: 220 }}><option value="">Any signature</option>{sigs.map((s) => <option key={s.id} value={String(s.id)}>{s.name.slice(0, 60)} ({s.n})</option>)}</select>
        <label className="dim">From <input className="input" type="datetime-local" aria-label="From (local time)" onChange={(e) => setF({ ...f, from: toEpoch(e.target.value) })} /></label>
        <label className="dim">To <input className="input" type="datetime-local" aria-label="To (local time)" onChange={(e) => setF({ ...f, to: toEpoch(e.target.value) })} /></label>
        <button className="btn sm ghost" onClick={() => setF(NO_FILTER)}>Clear</button>
        <span className="dim" role="status">{fmtInt(rows.length)} of {fmtInt(all.length)} events</span>
      </div>
      <div className="tbl-wrap" style={{ ['--tbl-max' as string]: '460px' }}>
        <table className="tbl dense"><thead><tr><th style={{ width: 24 }} />{th('t', 'Time')}{th('severity', 'Severity')}{th('threat_name', 'Signature')}<th className="r">ID</th>{th('action', 'Firewall action')}{th('src_ip', 'Source')}<th>Destination</th>{th('dst_port', 'Port')}<th>Session</th></tr></thead>
          <tbody>{rows.map((x) => { const key = x.event_id, isOpen = expanded === key; return (
            <Fragment key={key}>
              <tr className="click" onClick={() => setExpanded(isOpen ? null : key)} aria-expanded={isOpen}>
                <td>{isOpen ? '▾' : '▸'}</td><td>{istTime(x.t)}</td><td><SevBadge s={x.severity === 'unknown' ? undefined : x.severity} /></td><td className="wrap" title={`${x.threat_category} · family ${x.family}`}>{x.threat_name}</td><td className="r">{x.threat_id}</td>
                <td><span className="badge neutral" title={MEANING[x.interpretation]}>{x.action}</span></td><td><Ent type="ip" value={x.src_ip} /></td><td><Ent type="ip" value={x.dst_ip} />{x.asset && x.asset !== x.dst_ip && <span className="dim"> → {x.asset}</span>}</td><td>{x.dst_port}/{x.protocol}</td>
                <td>{Number(x.traffic_matched) ? <span title={`serial ${x.serial_number} · session ${x.session_id}`}>{x.traffic_action} · {fmtBytes(x.traffic_bytes_received)} back</span> : <span className="dim">no session match</span>}</td></tr>
              {isOpen && <tr><td colSpan={10} style={{ padding: 0 }}><div className="ev-detail">
                <div className="row wrap" style={{ marginBottom: 8, gap: 8 }}><b>Event {x.event_id.slice(0, 12)}</b><span className="dim">{MEANING[x.interpretation]}</span><span className="grow" />
                  {can('network.connections.view') && <button className="btn sm" onClick={() => open('threat', { event_time: x.t, sequence_number: x.sequence_number, serial_number: x.serial_number, session_id: x.session_id, src_ip: x.src_ip, dst_ip: x.dst_ip })}>Original log</button>}</div>
                <pre>{JSON.stringify(x, null, 2)}</pre></div></td></tr>}
            </Fragment>) })}</tbody></table>
        {!rows.length && <Empty title="No events match these filters" />}
      </div>
    </Panel>
  )
}
