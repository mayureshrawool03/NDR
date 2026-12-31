// The Slack incident message: one message per incident, laid out as the analyst template (NDR SECURITY ALERT / ATTACK SOURCE / TARGET SERVER / ATTACK DETAILS / AI INVESTIGATION).
// It renders only what the Payload holds: the deterministic brief, the inventory mapping, the calculated risk and (when it exists) the validated AI assessment. A value that is not
// known prints as "Unknown" or "Not available", never as a guess. Every string that came from logs or the inventory is escaped (slackEsc) so it can never mention a channel.
// NOTIFY_SLACK_FORMAT=standard selects the older compact layout (payload.ts renderSlack).
import { sigLabel } from '../v4/assess.ts'
import { slackEsc, type Payload } from './payload.ts'
import { AWS_NOTE, awsLine } from '../aws/context.ts'

const U = 'Unknown', NA = 'Not available'
const cap = (v: string | null | undefined) => (v ? v.charAt(0).toUpperCase() + v.slice(1) : U)
const ist = (t: number) => `${new Date((t + 19800) * 1000).toISOString().slice(0, 16).replace('T', ' ')} IST`
const e = (v: unknown, max = 300) => slackEsc(v).slice(0, max)
const arr = <T>(v: T[] | null | undefined): T[] => (Array.isArray(v) ? v : [])
const bullets = (xs: string[], n: number, max = 220) => xs.slice(0, n).map((x) => `   ◦ ${e(x, max)}`).join('\n')
const place = (label: string, value: string) => `• *${label}:* ${value}`
const SEV_ICON: Record<string, string> = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', info: '⚪' }
/** Shorten at a sentence boundary so a clipped sentence never reads as a different claim. */
const clip = (t: string, max: number) => { if (t.length <= max) return t; const cut = t.slice(0, max); const i = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('; ')); return (i > max * 0.5 ? cut.slice(0, i + 1) : cut.replace(/\s+\S*$/, '') + '…') }
/**
 * The attack timeline, chronological: when the activity began, which server it reached first, when it began reaching each further server, and the latest event. Server times are the
 * first firewall event per destination; lines without a known time are left out rather than invented.
 */
export function attackTimeline(p: Payload): { t: number; text: string }[] {
  const lines: { t: number; text: string }[] = []
  const known = [...p.target_servers].filter((t) => t.first_seen).sort((a, b) => (a.first_seen ?? 0) - (b.first_seen ?? 0))
  known.slice(0, 4).forEach((t, i) => lines.push({ t: t.first_seen!, text: `${i === 0 ? 'First targeted' : 'Began targeting'} ${targetLine(t)}${t.ports.length ? ` on port ${t.ports.slice(0, 3).join(', ')}` : ''}` }))
  const base = p.timeline.length ? p.timeline : [{ t: p.first_seen_unix, text: 'First event in this incident' }, { t: p.last_seen_unix, text: 'Latest event in this incident' }]
  const merged = [base[0], ...lines, ...(base.length > 1 ? [base[base.length - 1]] : [])]
  const seen = new Set<string>()
  return merged.filter((x) => x && !seen.has(`${x.t}|${x.text}`) && seen.add(`${x.t}|${x.text}`)).sort((a, b) => a.t - b.t).slice(0, 6)
}
const pretty = (c: string) => c.replace(/_/g, ' ')

/**
 * One honest line about the source address's reputation. A score is printed only when AbuseIPDB returned one; every other state says what is missing. "Not checked", "Lookup failed"
 * and "Not applicable" are never worded so that they could be read as a clean address, and a score is labelled as context, not as proof about this traffic.
 */
export function reputationLine(p: Pick<Payload, 'reputation' | 'source_ip'>): string {
  const r = p.reputation
  if (r === undefined || r === null) return `${NA} (no reputation data is attached to this alert; nothing is implied about this address)`
  const age = r.looked_up_at ? `checked ${ist(r.looked_up_at)}, ${r.fresh ? 'current' : 'STALE'}` : ''
  if (r.status === 'ok' || r.status === 'stale') {
    const bits = [`AbuseIPDB abuse confidence *${r.score ?? U}/100*`, r.total_reports != null ? `${r.total_reports} report${r.total_reports === 1 ? '' : 's'}` : '', r.last_reported_at ? `last reported ${ist(Date.parse(r.last_reported_at) / 1000)}` : '',
      r.country ? e(r.country, 60) : '', r.isp ? e(r.isp, 100) : '', r.is_tor ? 'Tor exit node' : '', age].filter(Boolean)
    return `${bits.join(' · ')}\n   _Context only: a reputation score is not the NDR risk score and does not show that this traffic was malicious. A score of 0 does not mean safe._`
  }
  const text: Record<string, string> = {
    not_applicable: 'Not applicable (private or non-routable address; internal inventory and NDR history apply)', not_checked: 'Not checked',
    disabled: 'Not checked (AbuseIPDB lookups are not enabled)', not_configured: 'Not checked (AbuseIPDB is not configured)',
    lookup_failed: 'Lookup failed (this is not a clean result)', rate_limited: 'Lookup paused by the rate limit or budget (this is not a clean result)',
  }
  return text[r.status] ?? 'Not checked'
}

/** Server text for a resolved or unresolved target. */
function targetLine(t: Payload['target_servers'][number]): string {
  if (t.status === 'resolved') return `${e(t.name)}${t.hostname ? ` (${e(t.hostname, 120)})` : ''}`
  return `${t.published_ip || t.internal_ip || U} (not in inventory)`
}

export function renderSlackIncident(input: Payload) {
  const p: Payload = { ...input, signatures: arr(input.signatures), targets: arr(input.targets), mitre: arr(input.mitre), target_servers: arr(input.target_servers), investigation: arr(input.investigation), mitigation: arr(input.mitigation),
    basis: arr(input.basis), missing: arr(input.missing), timeline: arr(input.timeline),
    ai: input.ai ? { ...input.ai, facts: arr(input.ai.facts), supporting: arr(input.ai.supporting), contradictory: arr(input.ai.contradictory), hypotheses: arr(input.ai.hypotheses), benign: arr(input.ai.benign), missing: arr(input.ai.missing), actions: arr(input.ai.actions), conclusions: arr(input.ai.conclusions) } : null }
  const sev = (p.risk?.routing_severity ?? p.severity).toUpperCase()
  const ts = p.target_servers
  const primary = ts.find((t) => t.status === 'resolved') ?? ts[0] ?? null
  const others = ts.filter((t) => t !== primary)
  const ai = p.ai
  const category = cap(pretty(p.category))

  const tags = [
    p.test ? ':test_tube: *TEST NOTIFICATION* (not a real detection)' : '',
    p.update ? `:arrow_up: *UPDATE:* notification priority raised from ${e(p.update.from).toUpperCase()} to ${e(p.update.to).toUpperCase()}` : '',
    p.new_activity ? `:new: *NEW ACTIVITY* on this incident: ${e([...p.new_activity.categories.map(pretty), ...(p.new_activity.targets ?? []).map((x) => `server ${x}`)].join(', '))}` : '',
  ].filter(Boolean).join('\n')
  const sevExtra = [p.risk && p.risk.routing_severity !== p.severity ? `detection severity ${cap(p.severity)}` : '', p.original_firewall_severity ? `firewall rated ${cap(p.original_firewall_severity)}` : '', p.risk ? `calculated risk ${p.risk.score}/100 (${p.risk.level})` : `risk ${p.risk_score}/100`].filter(Boolean).join(' · ')
  const header = `${tags ? `${tags}\n` : ''}*Severity:* ${SEV_ICON[sev.toLowerCase()] ?? ''} *${sev}*  _(${e(sevExtra, 200)})_\n*Incident ID:* \`${e(p.alert_id, 64)}\`\n*Attack category:* ${e(category)}`

  const awsBlock = p.aws?.length ? `\n${place('AWS address context', '\n   ◦ ' + p.aws.map((a) => e(awsLine(a), 400)).join('\n   ◦ '))}\n   _${e(AWS_NOTE, 300)}_` : ''
  const source = `*ATTACK SOURCE*\n${place('Source IP', p.source_ip ? `\`${e(p.source_ip, 60)}\`` : U)}\n${place('Threat intelligence', reputationLine(p))}${awsBlock}`

  let target: string
  if (primary) {
    const r = primary.status === 'resolved'
    const pub = primary.published_ip || primary.public_ips?.join(', ') || U, priv = primary.internal_ip || primary.private_ips?.join(', ') || U
    const lines = r
      ? [place('Hostname', targetLine(primary)), place('Environment', `${e(cap(primary.environment))}${primary.role ? ` · Role: ${e(primary.role, 80)}` : ''} · Criticality: ${e(cap(primary.criticality))}`),
        place('Public IP', e(pub)), place('Private IP', e(priv)), place('Destination port', primary.ports.length ? primary.ports.join(', ') : (p.destination_port != null ? String(p.destination_port) : U)), place('Protocol', p.protocol ? e(p.protocol.toUpperCase(), 10) : U),
        ...(primary.confidence === 'medium' && primary.notes?.length ? [`• _Mapping note: ${e(primary.notes[0], 220)}_`] : [])]
      : [place('Hostname', `Unknown — ${e(primary.reason ?? 'the destination is not in the server inventory', 260)}`), place('Environment', U),
        place('Public IP', `${e(pub)}${primary.published_ip ? ' (as seen by the firewall)' : ''}`), place('Private IP', `${e(priv)}${primary.internal_ip && primary.published_ip && primary.internal_ip !== primary.published_ip ? ' (translated address from the firewall)' : ''}`),
        place('Destination port', primary.ports.length ? primary.ports.join(', ') : (p.destination_port != null ? String(p.destination_port) : U)), place('Protocol', p.protocol ? e(p.protocol.toUpperCase(), 10) : U)]
    target = `*TARGET SERVER*\n${lines.join('\n')}`
  } else {
    const d = p.targets[0] ?? p.affected_asset ?? p.destination_ip
    target = `*TARGET SERVER*\n${place('Hostname', `Unknown — ${p.inventory_configured ? 'the event names no destination address to look up' : 'no server inventory has been imported'}`)}\n${place('Private IP', d ? e(d) : U)}\n${place('Destination port', p.destination_port != null ? String(p.destination_port) : U)}\n${place('Protocol', p.protocol ? e(p.protocol.toUpperCase(), 10) : U)}`
  }

  const attempting = ai?.hypotheses[0] ? `${e(ai.hypotheses[0], 260)} _(AI hypothesis, not established)_`
    : p.mitre[0] ? `Possible ${e(p.mitre[0].name, 80)} (${e(p.mitre[0].id, 12)}), an attempted technique inferred from the signature family; ${e(p.mitre[0].confidence, 10)} confidence` : U
  const sigs = p.signatures.length ? p.signatures.slice(0, 2).map((s) => sigLabel(s.name, s.id)).join('; ') : (p.threat_name ?? '')
  const attempts = p.attempts ? `${p.attempts.toLocaleString('en-US')} ${p.signatures.length || p.threat_name ? 'firewall threat events' : 'events'}${p.duration ? ` over ${p.duration}` : ''}${p.incident_detections && p.incident_detections > 1 ? `, ${p.incident_detections} detections` : ''}` : U
  const otherServers = others.length ? `${others.slice(0, 3).map(targetLine).join(', ')}${others.length > 3 ? ` +${others.length - 3} more` : ''}` : 'None observed in this incident'
  const details = `*ATTACK DETAILS*\n${place('What was observed', e(clip(`${p.headline ?? p.explanation}${sigs ? ` Signature: ${sigs}.` : ''}`, 480), 560))}\n${place('What the attacker may be attempting', attempting)}\n${place('Number of attempts', e(attempts))}\n` +
    `${place('Other targeted servers', otherServers)}\n${place('Firewall action', e(p.action_breakdown ?? p.firewall_action ?? U))}\n${place('Attack success assessment', `*${cap(p.success.value)}* — ${e(p.success.text, 260)}`)}`

  const evidenceLines = [...p.basis, ...(ai ? (ai.conclusions ?? []).slice(0, 2).map((c) => `${c.claim} (basis: ${c.basis.slice(0, 2).join('; ')})`) : [])]
  // the scorer's own 0-100 number is the "detection score"; the calculated risk is the only "risk" figure shown, so the two are never confused
  const why = [p.risk?.explanation, p.severity_explanation ?? p.severity_reason].filter(Boolean).join(' ').replace(/\brisk (\d{1,3}) falls/g, 'detection score $1 falls')
  const invest = [...(ai?.actions ?? []), ...p.investigation].filter((x, i, a) => a.indexOf(x) === i)
  const limits = [...(ai?.missing ?? []), ...p.missing].filter((x, i, a) => a.indexOf(x) === i)
  const aiHead = ai ? `*AI INVESTIGATION* _(advisory · ${e(ai.model, 40)} · confidence ${e(ai.confidence, 10)})_`
    : `*AI INVESTIGATION* _(${p.ai_status === 'pending' ? 'AI analysis pending; the facts below come from the deterministic detection and are complete without it' : p.ai_status === 'unavailable' || p.ai_status === 'failed' ? 'AI analysis unavailable; the facts below come from the deterministic detection' : 'AI analysis not configured; the facts below come from the deterministic detection'})_`
  const investigation = [aiHead,
    // without an AI summary the deterministic text is already shown under "What was observed"; repeating it only lengthens the message
    ...(ai?.summary ? [place('Incident summary', e(clip(ai.summary, 520), 600))] : []),
    `• *Timeline (IST):*\n${attackTimeline(p).map((x) => `   ◦ ${ist(x.t)}: ${e(x.text, 200)}`).join('\n')}`,
    `• *Evidence:*\n${evidenceLines.length ? bullets(evidenceLines, 3, 240) : `   ◦ ${e(p.explanation, 240)}`}`,
    place('Why the alert was generated', e(clip(why || p.explanation, 520), 600)),
    `• *Recommended investigation:*\n${invest.length ? bullets(invest, 3) : `   ◦ ${e(p.next_action ?? NA)}`}`,
    `• *Recommended mitigation:* _(advisory; nothing is changed automatically)_\n${p.mitigation.length ? bullets(p.mitigation, 3) : `   ◦ ${NA}`}`,
    `• *Limitations and missing telemetry:*\n${limits.length ? bullets(limits, 3, 200) : `   ◦ ${NA}`}`,
    ...(ai?.warnings.length ? [`• _AI validation warnings: ${e(ai.warnings.slice(0, 2).join('; '), 240)}_`] : []),
  ].join('\n')

  const when = `First event: ${ist(p.first_seen_unix)} · Latest: ${ist(p.last_seen_unix)}`
  const sections = [header, source, target, details, investigation]
  return {
    text: `[${sev}] ${category}${p.source_ip ? ` from ${p.source_ip}` : ''}${primary ? ` against ${primary.status === 'resolved' ? primary.name : primary.published_ip || primary.internal_ip}` : ''} (risk ${p.risk?.score ?? p.risk_score}/100)`.slice(0, 300),
    blocks: [
      // a divider between sections so each one is visibly separate, even where a client drops the spacing between blocks or a copy/paste joins their text
      { type: 'header', text: { type: 'plain_text', text: '🚨 NDR SECURITY ALERT', emoji: true } },
      ...sections.flatMap((t, i) => [...(i ? [{ type: 'divider' }] : []), { type: 'section', text: { type: 'mrkdwn', text: t.slice(0, 2950) } }]),
      { type: 'context', elements: [{ type: 'mrkdwn', text: when }] },
      { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open incident in NDR' }, url: p.link, ...(['critical', 'high'].includes(sev.toLowerCase()) ? { style: 'danger' } : {}) }] },
      { type: 'context', elements: [{ type: 'mrkdwn', text: `${e(p.note, 300)} AI analysis is advisory. Validate the evidence before declaring compromise or taking disruptive action.` }] },
    ],
  }
}
