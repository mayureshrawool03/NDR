// Notification content. Built only from the stored alert summary (derived from ClickHouse detections); nothing is fabricated, missing fields are omitted
// or shown as "not available". No credentials, cookies or request parameters are ever part of a payload.
import { maskSecrets } from './policy.ts'
import type { Brief } from './brief.ts'
import type { Risk } from './risk.ts'
import type { TargetView } from '../inventory/targets.ts'
import type { RepBrief } from '../intel/service.ts'
import { AWS_NOTE, awsLine, type AwsBrief } from '../aws/context.ts'
import { sigLabel } from '../v4/assess.ts'

/** The validated, advisory AI assessment. It is labelled as analysis everywhere it is shown; hypotheses are never presented as facts. */
export interface AiBrief { summary: string; assessment: string; facts: string[]; supporting: string[]; contradictory: string[]; hypotheses: string[]; benign: string[]; actions: string[]; missing: string[]; confidence: string; model: string; at: number; warnings: string[]; disagrees?: string
  outcomeView?: string; confidenceReason?: string; conclusions?: { claim: string; basis: string[] }[] }
export type AiStatus = 'completed' | 'pending' | 'running' | 'unavailable' | 'failed' | 'not_configured'
export interface AlertSummary {
  detection_id: string; category: string; severity: string; risk_score: number; direction: string
  src_ip: string; dst_ip: string; asset: string; first_seen: number; last_seen: number; observations: number
  observed: Record<string, unknown>; baseline: Record<string, unknown>; evidence: string[]; severity_reason: string
  model: { name: string; version: string } | null; algorithms: string[]; rule_id: string; investigation_id: string; related_count: number
  hostname?: string | null; request_path?: string | null
  /** firewall threat context, present for threat-derived incidents; the original severity is never changed */
  threat?: { names: string[]; families: string[]; actions: string[]; dst_ports: number[]; interpretation: string } | null
  original_severity?: string
  incident?: { detections: number; categories: string[] } | null
  ai?: AiBrief | null
  ai_status?: AiStatus
  /** deterministic, evidence-based brief (outcome, compromise status, next action); computed by the notifier from firewall threat aggregates */
  brief?: Brief | null
  /** destinations mapped through the server inventory; an unmapped destination carries status 'unknown' and the reason */
  targets_resolved?: TargetView[]
  inventory_configured?: boolean
  /** cached AbuseIPDB reputation of the source address (cache only: the alert path never waits for a lookup); null when none exists */
  reputation?: RepBrief | null
  /** AWS range context for the public source and destination, read from the in-memory feed at detection time; context only, never part of the risk */
  aws?: AwsBrief[]
  /** every destination key ever included in this incident's notifications (bounded); a destination not in it is new evidence */
  seen_targets?: string[]
  risk?: Risk | null
}
export interface Payload {
  test: boolean; alert_id: string; detected_at: string; last_seen_at: string; severity: string; risk_score: number; category: string
  source_ip: string | null; destination_ip: string | null; affected_asset: string | null; direction: string; hostname: string | null; request_path: string | null
  observed: Record<string, number>; baseline: string; explanation: string; evidence: string[]; severity_reason: string
  related_alerts: number; model: string | null; algorithms: string[]; link: string; note: string
  ai: AiBrief | null; ai_status: AiStatus | null
  destination_port: number | null; threat_name: string | null; threat_category: string | null; firewall_action: string | null; original_firewall_severity: string | null; incident_detections: number | null
  headline: string | null; outcome: { state: string; label: string; statement: string } | null; compromise: { status: string; label: string } | null; next_action: string | null
  signatures: { id: number | null; name: string; n: number }[]; targets: string[]; event_count: number | null; duration: string | null; detection_confidence: string | null; action_breakdown: string | null
  severity_explanation: string | null; mitre: { id: string; name: string; confidence: string }[]; first_seen_unix: number; last_seen_unix: number
  /** set when an already-notified incident gained a detection category or a destination server it did not have before */
  new_activity: { categories: string[]; targets?: string[] } | null
  /** set when the incident's notification priority rose after it was first sent */
  update: { kind: 'severity_increase'; from: string; to: string } | null
  target_servers: TargetView[]; inventory_configured: boolean
  /** provider reputation of the source address with its lookup status; absent on payloads queued by an older build */
  reputation?: RepBrief | null
  /** AWS range context (context only); absent on payloads queued by an older build */
  aws?: AwsBrief[] | null
  risk: { score: number; level: string; detection_severity: string; routing_severity: string; escalated: boolean; explanation: string; top: { name: string; points: number; max: number }[] } | null
  attempts: number | null
  protocol: string | null
  success: { value: 'unknown' | 'attempted' | 'possible' | 'confirmed'; text: string }
  investigation: string[]; mitigation: string[]; basis: string[]; missing: string[]; timeline: { t: number; text: string }[]
}

const iso = (s: number) => new Date(s * 1000).toISOString().replace('.000Z', 'Z')
const pretty = (c: string) => c.replace(/_/g, ' ')

function baselineText(b: Record<string, any>): string {
  const parts: string[] = []
  for (const [k, v] of Object.entries(b ?? {})) {
    if (v && typeof v === 'object' && typeof v.median === 'number') parts.push(`${k}: typical ${Math.round(v.median).toLocaleString('en-US')} (median of ${v.n ?? '?'} windows, ${String(v.level ?? '').replace(/_/g, ' ') || 'baseline'})`)
  }
  return parts.slice(0, 4).join('; ') || 'no baseline was available for this signal'
}

/** Inventory text is administrator-supplied, but it still ends up in chat messages and model prompts: bound it and remove markup. */
const t1 = (v: unknown, n = 120) => String(v ?? '').replace(/[\u0000-\u001f\u007f<>`]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n)
/** Provider text ends up in chat messages: bound it and remove markup, and keep only the fields the template prints. */
const cleanRep = (r: RepBrief): RepBrief => ({ status: r.status, score: Number.isInteger(r.score) ? r.score : null, total_reports: Number.isInteger(r.total_reports) ? r.total_reports : null, last_reported_at: r.last_reported_at ? t1(r.last_reported_at, 40) : null,
  country: r.country ? t1(r.country, 60) : null, isp: r.isp ? t1(r.isp, 100) : null, usage_type: r.usage_type ? t1(r.usage_type, 80) : null, is_tor: typeof r.is_tor === 'boolean' ? r.is_tor : null, looked_up_at: Number.isFinite(r.looked_up_at) ? r.looked_up_at : null, fresh: r.fresh === true })
/** Feed-supplied text ends up in chat messages: bound it and remove markup, and keep only the fields the templates print. */
const cleanAws = (a: AwsBrief): AwsBrief => ({ role: a.role === 'destination' ? 'destination' : 'source', ip: t1(a.ip, 45), status: a.status, label: t1(a.label, 100), range: a.range ? t1(a.range, 50) : null, service: a.service ? t1(a.service, 64) : null,
  services: (a.services ?? []).slice(0, 6).map((x) => t1(x, 64)), region: a.region ? t1(a.region, 64) : null, network_border_group: a.network_border_group ? t1(a.network_border_group, 64) : null,
  feed_create_date: a.feed_create_date ? t1(a.feed_create_date, 20) : null, feed_sync_token: a.feed_sync_token ? t1(a.feed_sync_token, 64) : null, feed_stale: a.feed_stale === true, looked_up_at: Number.isFinite(a.looked_up_at) ? a.looked_up_at : 0 })
const cleanTarget = (t: TargetView): TargetView => ({ ...t, name: t.name ? t1(t.name, 100) : undefined, hostname: t.hostname ? t1(t.hostname, 200) : undefined, role: t.role ? t1(t.role, 80) : undefined, owner: t.owner ? t1(t.owner, 80) : undefined,
  reason: t.reason ? maskSecrets(t1(t.reason, 400)) : undefined, notes: (t.notes ?? []).slice(0, 3).map((n) => t1(n, 240)), candidates: (t.candidates ?? []).slice(0, 5).map((n) => t1(n, 100)) })

/**
 * The "attack success assessment" shown to the analyst. It is derived from the deterministic outcome and compromise status, never from the AI and never from a signature, a reset or
 * a byte count alone: `confirmed` exists only when an analyst recorded it; `possible` needs the target to have returned data inside a signature session.
 */
export function attackSuccess(outcome: string | null | undefined, compromise: string | null | undefined): Payload['success'] {
  if (compromise === 'confirmed_by_analyst') return { value: 'confirmed', text: 'An analyst recorded this incident as a confirmed attack.' }
  if (compromise === 'suspected' || outcome === 'possible_exploitation') return { value: 'possible', text: 'The target returned data inside a session that matched an attack signature. This is a lead, not proof; check the target.' }
  if (outcome === 'blocked_or_reset') return { value: 'attempted', text: 'The firewall reports the sessions were reset or dropped. Whether anything reached the server first is not established by the available logs.' }
  if (outcome === 'attempt_observed') return { value: 'attempted', text: 'The attack was seen and at least some of it was logged as allowed. A signature match alone does not show the exploit worked.' }
  return { value: 'unknown', text: 'The available telemetry cannot show whether the attempt reached or affected the target.' }
}

export function buildPayload(a: AlertSummary, publicUrl: string, test = false): Payload {
  const observed: Record<string, number> = {}
  for (const [k, v] of Object.entries(a.observed ?? {})) if (typeof v === 'number' && Number.isFinite(v) && Object.keys(observed).length < 8) observed[k] = v
  const ev = (a.evidence ?? []).slice(0, 3).map((e) => maskSecrets(e).slice(0, 300))
  const base = publicUrl.replace(/\/$/, '')
  return {
    test, alert_id: a.detection_id, detected_at: iso(a.first_seen), last_seen_at: iso(a.last_seen), severity: a.severity, risk_score: Math.round(a.risk_score),
    category: a.category, source_ip: a.src_ip || null, destination_ip: a.dst_ip || null, affected_asset: a.asset || null, direction: a.direction || 'unknown',
    hostname: a.hostname ?? null, request_path: a.request_path ?? null, observed, baseline: baselineText(a.baseline as Record<string, any>),
    explanation: ev[0] ?? 'no explanation text was recorded', evidence: ev, severity_reason: a.severity_reason ?? '', related_alerts: a.related_count, model: a.model ? `${a.model.name} ${a.model.version}` : null,
    ai: a.ai ? { ...a.ai, summary: maskSecrets(a.ai.summary).slice(0, 500), facts: a.ai.facts.slice(0, 4).map((x) => maskSecrets(x).slice(0, 240)), supporting: a.ai.supporting.slice(0, 3).map((x) => maskSecrets(x).slice(0, 240)), contradictory: a.ai.contradictory.slice(0, 3).map((x) => maskSecrets(x).slice(0, 240)),
      hypotheses: a.ai.hypotheses.slice(0, 3).map((x) => maskSecrets(x).slice(0, 240)), benign: a.ai.benign.slice(0, 3).map((x) => maskSecrets(x).slice(0, 240)), actions: a.ai.actions.slice(0, 4).map((x) => maskSecrets(x).slice(0, 240)), missing: a.ai.missing.slice(0, 4).map((x) => maskSecrets(x).slice(0, 200)) } : null,
    ai_status: a.ai_status ?? null,
    headline: a.brief ? maskSecrets(a.brief.headline).slice(0, 700) : null,
    outcome: a.brief ? { state: a.brief.outcome_state, label: a.brief.outcome_label, statement: maskSecrets(a.brief.outcome_statement).slice(0, 500) } : null,
    compromise: a.brief ? { status: a.brief.compromise_status, label: a.brief.compromise_label } : null, next_action: a.brief?.next_action ? maskSecrets(a.brief.next_action).slice(0, 400) : null,
    signatures: (a.brief?.signatures ?? []).slice(0, 3).map((x) => ({ id: x.id, name: maskSecrets(x.name).slice(0, 120), n: x.n })), targets: (a.brief?.targets ?? []).slice(0, 5), event_count: a.brief ? a.brief.threat_events : null, duration: a.brief?.duration ?? null, detection_confidence: a.brief?.confidence ?? null,
    action_breakdown: a.brief?.actions?.length ? a.brief.actions.slice(0, 4).map((x) => `${x.action} x${x.n.toLocaleString('en-US')}`).join(', ') : null, severity_explanation: a.brief?.severity_explanation ? maskSecrets(a.brief.severity_explanation).slice(0, 500) : null,
    mitre: a.brief?.mitre ?? [], first_seen_unix: a.first_seen, last_seen_unix: a.last_seen, new_activity: null, update: null,
    reputation: a.reputation ? cleanRep(a.reputation) : null,
    aws: (a.aws ?? []).slice(0, 2).map(cleanAws),
    target_servers: (a.targets_resolved ?? []).slice(0, 10).map(cleanTarget), inventory_configured: a.inventory_configured ?? false, attempts: a.brief ? a.brief.threat_events : (a.observations ?? null), protocol: a.brief?.protocol ?? null, success: attackSuccess(a.brief?.outcome_state, a.brief?.compromise_status),
    investigation: (a.brief?.investigation ?? []).map((x) => maskSecrets(x).slice(0, 300)), mitigation: (a.brief?.mitigation ?? []).map((x) => maskSecrets(x).slice(0, 300)), basis: (a.brief?.basis ?? []).map((x) => maskSecrets(x).slice(0, 240)),
    missing: (a.brief?.missing ?? []).map((x) => maskSecrets(x).slice(0, 200)), timeline: (a.brief?.timeline ?? []).slice(0, 5).map((x) => ({ t: x.t, text: maskSecrets(x.text).slice(0, 220) })),
    risk: a.risk ? { score: a.risk.score, level: a.risk.level, detection_severity: a.risk.detection_severity, routing_severity: a.risk.routing_severity, escalated: a.risk.escalated, explanation: maskSecrets(a.risk.explanation).slice(0, 400),
      top: [...a.risk.components].filter((c) => c.points > 0).sort((x, y) => y.points - x.points).slice(0, 4).map((c) => ({ name: c.name, points: c.points, max: c.max })) } : null,
    destination_port: a.brief?.ports?.[0] ?? a.threat?.dst_ports?.[0] ?? null, threat_name: a.brief?.signatures?.[0]?.name ?? a.threat?.names?.[0] ?? null, threat_category: a.threat?.families?.join(', ') || null, firewall_action: a.threat?.actions?.join(', ') || (a.brief?.actions ?? []).map((x) => x.action).join(', ') || null,
    original_firewall_severity: a.original_severity || null, incident_detections: a.incident?.detections ?? null,
    algorithms: a.algorithms ?? [], link: `${base}/ml/alerts/${encodeURIComponent(a.detection_id)}`,
    note: test ? 'TEST NOTIFICATION: sent by an administrator to verify this channel. It is not a real detection.' : (a.threat ? 'A firewall signature match indicates an attempted attack; it does not show the target was compromised. Risk score is a 0-100 ranking aid, not a probability.' : 'Risk score is a 0-100 ranking aid, not a probability of compromise. Anomalies are not confirmed attacks.'),
  }
}

export const testSummary = (): AlertSummary => ({
  detection_id: 'test-notification', category: 'test_notification', severity: 'low', risk_score: 0, direction: 'unknown', src_ip: '', dst_ip: '', asset: '',
  first_seen: Math.floor(Date.now() / 1000), last_seen: Math.floor(Date.now() / 1000), observations: 1, observed: {}, baseline: {}, evidence: ['Channel test initiated by an administrator'],
  severity_reason: 'test event', model: null, algorithms: [], rule_id: '', investigation_id: '', related_count: 0,
})

const line = (k: string, v: string | null | undefined) => (v ? `${k}: ${v}` : '')

function aiText(p: Payload): string[] {
  if (!p.ai) return p.ai_status === 'pending' || p.ai_status === 'unavailable' ? [`AI analysis: ${p.ai_status} (the alert above is from the deterministic detection and is complete without it)`] : []
  const a = p.ai, li = (t: string, xs: string[]) => (xs.length ? [`${t}:`, ...xs.map((x) => `  - ${x}`)] : [])
  return ['', `AI ANALYSIS (${a.model}; advisory, not confirmed fact; confidence ${a.confidence})`, a.summary, ...li('Facts (from the evidence)', a.facts), ...li('Hypotheses (not established)', a.hypotheses), ...li('Supporting', a.supporting), ...li('Contradicting', a.contradictory), ...li('Benign explanations to consider', a.benign),
    ...li('Suggested investigation', a.actions), ...li('Missing telemetry', a.missing), ...(a.warnings.length ? [`Validation warnings: ${a.warnings.join('; ')}`] : []), ...(a.disagrees ? [`Disagrees with the detection: ${a.disagrees}`] : []), '']
}

const sevLabel = (v: string | null | undefined) => (v ? v.charAt(0).toUpperCase() + v.slice(1) : '')
const utc = (t: number) => new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ') + ' UTC'
const sigText = (p: Payload) => (p.signatures.length ? `${sigLabel(p.signatures[0].name, p.signatures[0].id)}${p.signatures.length > 1 ? ` +${p.signatures.length - 1} more` : ''}` : p.threat_name)
const sevText = (p: Payload) => `${sevLabel(p.severity)}${p.original_firewall_severity && p.original_firewall_severity !== p.severity ? ` (firewall rated ${sevLabel(p.original_firewall_severity)})` : ''}`
const eventsText = (p: Payload) => (p.event_count ? `${p.event_count.toLocaleString('en-US')} firewall event${p.event_count === 1 ? '' : 's'}${p.duration ? ` over ${p.duration}` : ''}${p.incident_detections ? `, ${p.incident_detections} detection${p.incident_detections === 1 ? '' : 's'}` : ''}` : null)
const titleOf = (p: Payload) => `${pretty(p.category)}${p.affected_asset ? ` on ${p.affected_asset}` : p.source_ip ? ` from ${p.source_ip}` : p.targets[0] ? ` on ${p.targets[0]}` : ''}`
const destOf = (p: Payload) => {
  const t = p.targets.length ? p.targets : [p.affected_asset ?? p.destination_ip].filter(Boolean) as string[]
  if (!t.length) return null
  return `${t.slice(0, 2).join(', ')}${t.length > 2 ? ` +${t.length - 2} more` : ''}${p.destination_port != null ? `:${p.destination_port}` : ''}`
}

/** AWS context lines for text channels (email, webhook text). Nothing is printed when the payload carries none. */
const awsText = (p: Pick<Payload, 'aws'>): string[] => (p.aws?.length ? [`AWS context (not a verdict):\n${p.aws.map((a) => `  ${awsLine(a)}`).join('\n')}\n  ${AWS_NOTE}`] : [])

export function renderText(p: Payload): string {
  const head = `${p.test ? '[TEST] ' : ''}${p.new_activity ? '[NEW ACTIVITY] ' : ''}[${p.severity.toUpperCase()}] ${titleOf(p)} (risk ${p.risk_score}/100)`
  return [head, p.new_activity ? `New in this incident: ${p.new_activity.categories.map(pretty).join(', ')}` : '', p.headline ?? '', line('Incident', p.alert_id), line('Detected', utc(p.first_seen_unix)), line('Direction', p.direction), line('Source', p.source_ip), line('Destination', destOf(p)),
    line('Signature', sigText(p)), line('Threat category', p.threat_category), line('Firewall action', p.action_breakdown ?? p.firewall_action), line('Severity', sevText(p)), line('Outcome', p.outcome ? `${p.outcome.label}. ${p.outcome.statement}` : null),
    line('Compromise', p.compromise?.label), line('Activity', eventsText(p)), line('Confidence', p.detection_confidence ? `${p.detection_confidence} (that the activity is a genuine attempt, not that it succeeded)` : null),
    p.headline ? '' : line('Why', p.explanation), line('Why this severity', p.severity_explanation ?? p.severity_reason), line('Asset', p.affected_asset), line('Host', p.hostname),
    line('Observed', Object.entries(p.observed).map(([k, v]) => `${k}=${Math.round(v).toLocaleString('en-US')}`).join(', ')), line('Baseline', p.baseline), line('Related alerts', String(p.related_alerts)), line('Model', p.model), ...awsText(p),
    line('Next action', p.next_action), ...aiText(p), `Investigate: ${p.link}`, '', p.note].filter(Boolean).join('\n')
}

// Slack mrkdwn treats & < > as control characters and <!channel> / <!here> / <@U..> as mentions. Anything that came from logs (threat names, applications) is escaped so it can never
// notify a channel or break a link.
export const slackEsc = (v: unknown) => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
const SEV_ICON: Record<string, string> = { critical: ':red_circle:', high: ':large_orange_circle:', medium: ':large_yellow_circle:', low: ':large_blue_circle:', informational: ':white_circle:' }

export const renderSlack = (p: Payload) => {
  const fields: [string, string | null][] = [['Incident ID', p.alert_id], ['Severity', sevText(p)], ['Source', p.source_ip], ['Destination', destOf(p)], ['Signature', sigText(p)], ['Firewall action', p.action_breakdown ?? p.firewall_action],
    ['Outcome', p.outcome?.label ?? null], ['Compromise', p.compromise?.label ?? null], ['Activity', eventsText(p)], ['Detected', `<!date^${p.first_seen_unix}^{date_short_pretty} {time}|${utc(p.first_seen_unix)}> (${utc(p.first_seen_unix)})`]]
  const summary = p.headline ?? p.explanation
  return {
    text: `${p.test ? '[TEST] ' : ''}[${p.severity.toUpperCase()}] ${titleOf(p)} (risk ${p.risk_score}/100)`.slice(0, 300),
    blocks: [
      { type: 'header', text: { type: 'plain_text', text: `${p.test ? '[TEST] ' : ''}${p.severity.toUpperCase()} | Risk ${p.risk_score}/100 | ${titleOf(p)}`.slice(0, 150), emoji: false } },
      ...(p.new_activity ? [{ type: 'context', elements: [{ type: 'mrkdwn', text: `:new: *New activity on an open incident:* ${slackEsc(p.new_activity.categories.map(pretty).join(', '))}` }] }] : []),
      { type: 'section', text: { type: 'mrkdwn', text: `${SEV_ICON[p.severity] ?? ''} ${slackEsc(summary).slice(0, 900)}` } },
      { type: 'section', fields: fields.filter(([, v]) => v).map(([k, v]) => ({ type: 'mrkdwn', text: `*${k}*\n${k === 'Detected' ? v : slackEsc(v)}`.slice(0, 1900) })) },
      ...(p.next_action ? [{ type: 'section', text: { type: 'mrkdwn', text: `*Next action:* ${slackEsc(p.next_action).slice(0, 500)}` } }] : []),
      ...(p.ai ? [{ type: 'section', text: { type: 'mrkdwn', text: `*AI assessment* (advisory, ${slackEsc(p.ai.model)}, confidence ${slackEsc(p.ai.confidence)})\n${slackEsc(p.ai.summary).slice(0, 500)}${p.ai.hypotheses.length ? `\n_Hypotheses, not established:_ ${slackEsc(p.ai.hypotheses.slice(0, 2).join('; ')).slice(0, 400)}` : ''}` } }] : []),
      { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open investigation' }, url: p.link, ...(['critical', 'high'].includes(p.severity) ? { style: 'danger' } : {}) }] },
      { type: 'context', elements: [{ type: 'mrkdwn', text: slackEsc(p.note) }] },
    ],
  }
}

export const renderTeams = (p: Payload) => ({
  '@type': 'MessageCard', '@context': 'https://schema.org/extensions', summary: `${p.severity} ${pretty(p.category)}`, themeColor: { critical: 'B91C1C', high: 'DC2626', medium: 'D97706', low: '2563EB', informational: '6B7280' }[p.severity] ?? '6B7280',
  title: `${p.test ? '[TEST] ' : ''}${p.new_activity ? '[NEW ACTIVITY] ' : ''}${p.severity.toUpperCase()}: ${titleOf(p)} (risk ${p.risk_score}/100)`,
  sections: [{ text: p.headline ?? p.explanation, facts: [['Incident ID', p.alert_id], ['Severity', sevText(p)], ['Direction', p.direction], ['Source', p.source_ip], ['Destination', destOf(p)], ['Signature', sigText(p)], ['Firewall action', p.action_breakdown ?? p.firewall_action], ['Outcome', p.outcome?.label ?? null], ['Compromise', p.compromise?.label ?? null],
    ['Activity', eventsText(p)], ['Detected', utc(p.first_seen_unix)], ['Next action', p.next_action], ['Model', p.model], ['AWS context (not a verdict)', p.aws?.length ? p.aws.map(awsLine).join(' | ') : null], ['AI analysis (advisory)', p.ai ? `${p.ai.summary} Hypotheses (not established): ${p.ai.hypotheses.slice(0, 2).join('; ')}` : null]]
    .filter(([, v]) => v).map(([name, value]) => ({ name, value })) }],
  potentialAction: [{ '@type': 'OpenUri', name: 'Open the investigation', targets: [{ os: 'default', uri: p.link }] }],
})

export interface DigestItem { alert_id: string; severity: string; category: string; asset: string | null; risk_score: number; link: string }
export function renderDigestText(items: DigestItem[], total: number, hours: number): string {
  const rows = items.map((i) => `- [${i.severity.toUpperCase()}] ${pretty(i.category)} on ${i.asset ?? 'n/a'} (risk ${Math.round(i.risk_score)}): ${i.link}`)
  return `NDR alert digest: ${total} alert(s) in the last ${hours} h${total > items.length ? ` (first ${items.length} shown)` : ''}\n\n${rows.join('\n')}`
}

// ------------------------------------------------------------------ operational notices and analyst updates
/** An operational notice about the NDR itself (telemetry, pipeline, detection, notification). It is never a security detection and says so. */
export interface OpsPayload {
  state: 'open' | 'resolved' | 'reminder'; key: string; category: string; severity: string; title: string; detail: string
  opened_at: string; link: string; note: string
}
export const OPS_CATEGORIES = ['telemetry', 'pipeline', 'detection', 'ml', 'notification', 'watchdog'] as const
export function buildOpsPayload(f: { key: string; category: string; severity: string; title: string; detail: string; opened_at: number }, state: OpsPayload['state'], publicUrl: string): OpsPayload {
  return {
    state, key: f.key, category: f.category, severity: f.severity, title: maskSecrets(f.title).slice(0, 200), detail: maskSecrets(f.detail).slice(0, 600), opened_at: iso(f.opened_at),
    link: `${publicUrl.replace(/\/$/, '')}/health`,
    note: state === 'resolved' ? 'The condition has cleared. Detections made while it was open may be incomplete or late.' : 'This is an OPERATIONAL notice about the NDR itself, not a security detection. While it is open, "no alerts" does not mean "no suspicious activity".',
  }
}
const opsHead = (p: OpsPayload) => `${p.state === 'resolved' ? '[RESOLVED] ' : p.state === 'reminder' ? '[STILL OPEN] ' : ''}NDR OPERATIONS [${p.severity.toUpperCase()}] ${p.title}`
export const renderOpsText = (p: OpsPayload) => [opsHead(p), `Area: ${p.category}`, `Since: ${p.opened_at}`, p.detail, `Details: ${p.link}`, '', p.note].filter(Boolean).join('\n')
export const renderOpsSlack = (p: OpsPayload) => ({
  text: opsHead(p),
  blocks: [
    { type: 'section', text: { type: 'mrkdwn', text: `*${p.state === 'resolved' ? ':white_check_mark: RESOLVED' : ':warning: NDR OPERATIONS'} (${p.severity.toUpperCase()}): ${p.title}*\n${p.detail}` } },
    { type: 'section', fields: [{ type: 'mrkdwn', text: `*Area*\n${p.category}` }, { type: 'mrkdwn', text: `*Since*\n${p.opened_at}` }, { type: 'mrkdwn', text: `*State*\n${p.state}` }] },
    { type: 'section', text: { type: 'mrkdwn', text: `<${p.link}|Open Data Health>` } },
    { type: 'context', elements: [{ type: 'mrkdwn', text: p.note }] },
  ],
})
export const renderOpsTeams = (p: OpsPayload) => ({
  '@type': 'MessageCard', '@context': 'https://schema.org/extensions', summary: opsHead(p), themeColor: p.state === 'resolved' ? '15803D' : p.severity === 'critical' ? 'B91C1C' : p.severity === 'high' ? 'DC2626' : 'D97706',
  title: opsHead(p), sections: [{ text: p.detail, facts: [{ name: 'Area', value: p.category }, { name: 'Since', value: p.opened_at }] }],
  potentialAction: [{ '@type': 'OpenUri', name: 'Open Data Health', targets: [{ os: 'default', uri: p.link }] }],
})

/** A short follow-up when an analyst resolves or assigns an alert. */
export interface UpdatePayload { alert_id: string; event: 'resolved' | 'assigned'; severity: string; category: string; asset: string | null; actor: string; assignee: string | null; comment: string; link: string; at: string }
export function buildUpdatePayload(a: { id: string; severity: string; category: string; asset?: string | null; src_ip?: string | null }, event: UpdatePayload['event'], actor: string, assignee: string | null, comment: string, publicUrl: string): UpdatePayload {
  return { alert_id: a.id, event, severity: a.severity, category: a.category, asset: a.asset || a.src_ip || null, actor, assignee, comment: maskSecrets(comment).slice(0, 300), link: `${publicUrl.replace(/\/$/, '')}/ml/alerts/${encodeURIComponent(a.id)}`, at: iso(Math.floor(Date.now() / 1000)) }
}
const updHead = (p: UpdatePayload) => (p.event === 'resolved' ? `[RESOLVED] ${pretty(p.category)} on ${p.asset ?? 'n/a'} resolved by ${p.actor}` : `[ASSIGNED] ${pretty(p.category)} on ${p.asset ?? 'n/a'} assigned to ${p.assignee ?? 'nobody'} by ${p.actor}`)
export const renderUpdateText = (p: UpdatePayload) => [updHead(p), p.comment ? `Note: ${p.comment}` : '', `Alert: ${p.alert_id}`, `Open: ${p.link}`].filter(Boolean).join('\n')
export const renderUpdateSlack = (p: UpdatePayload) => ({ text: updHead(p), blocks: [{ type: 'section', text: { type: 'mrkdwn', text: `*${updHead(p)}*${p.comment ? `\n${p.comment}` : ''}\n<${p.link}|Open the investigation>` } }] })

/** Jobs queued by an older build, or a damaged payload, may lack list fields. Normalise once before any renderer runs so one odd job cannot throw and strand an alert. */
const list = <T>(v: T[] | null | undefined): T[] => (Array.isArray(v) ? v : [])
export function normalizePayload(p: Payload): Payload {
  const ai = p.ai && typeof p.ai === 'object' ? { ...p.ai, summary: String(p.ai.summary ?? ''), assessment: String(p.ai.assessment ?? ''), model: String(p.ai.model ?? ''), confidence: String(p.ai.confidence ?? ''),
    facts: list(p.ai.facts), supporting: list(p.ai.supporting), contradictory: list(p.ai.contradictory), hypotheses: list(p.ai.hypotheses), benign: list(p.ai.benign), actions: list(p.ai.actions), missing: list(p.ai.missing), warnings: list(p.ai.warnings) } : null
  return { ...p, ai, reputation: p.reputation ?? null, aws: Array.isArray(p.aws) ? p.aws.slice(0, 2) : null, target_servers: list(p.target_servers), update: p.update ?? null, risk: p.risk ?? null, protocol: p.protocol ?? null, success: p.success ?? attackSuccess(p.outcome?.state, p.compromise?.status), investigation: list(p.investigation), mitigation: list(p.mitigation), basis: list(p.basis), missing: list(p.missing), timeline: list(p.timeline), inventory_configured: !!p.inventory_configured, attempts: p.attempts ?? null, signatures: list(p.signatures), targets: list(p.targets), mitre: list(p.mitre), evidence: list(p.evidence), algorithms: list(p.algorithms), observed: p.observed && typeof p.observed === 'object' ? p.observed : {} }
}
