// The analyst-template alert for one CSIRT-Fin finding: the same layout as the NDR incident alert (SECURITY ALERT / source / target / details / investigation), built ONLY from the
// finding's own stored evidence, the server inventory and the cached reputation. A value that is not known prints "Unknown" or "Not available"; nothing is guessed, no ownership
// is asserted, and the advisory text is clear that nothing changes a firewall. Pure: data in, structure out (unit-tested); render.ts turns it into Slack, Teams and text.
import { reputationLine } from '../notify/incidentFormat.ts'
import type { RepBrief } from '../intel/service.ts'
import type { TiAlert } from './render.ts'
import type { TiAnalysis } from './ai.ts'

const U = 'Unknown', NA = 'Not available'
const ist = (t: number | null | undefined) => (t ? `${new Date((t + 19800) * 1000).toISOString().slice(0, 16).replace('T', ' ')} IST` : NA)
const pretty = (s: string) => s.replace(/_/g, ' ')
const cap = (s: string | null | undefined) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : U)
const dur = (a: number, b: number) => { const s = Math.max(0, b - a); return s < 90 ? `${Math.max(1, s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 129600 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} d` }

/** What each rule is, the technique it could correspond to (an INFERRED, attempted technique), and what an analyst should check and consider. */
const KNOW: Record<string, { category: string; mitre: string; investigate: string[]; mitigate: string[] }> = {
  ioc_ip_match: { category: 'Contact with an address listed by a CSIRT-Fin advisory', mitre: 'Possible Application Layer Protocol / Command and Control (T1071) when the host reached a listed address; Exploit Public-Facing Application (T1190) when a listed address reached a server',
    investigate: ['Identify what on the host opened these sessions (the firewall shows the session, not the process) and whether the destination is expected.', 'Check the host\'s other findings and its firewall history on the Host Investigation page.', 'Confirm with the server owner; record a decision on the finding (reviewing, resolved, false positive).'],
    mitigate: ['If the host is not expected to reach this address, isolate it and preserve it for forensics before changing it.', 'Blocking is a firewall-team decision. Assess it first on Block Safety: it never recommends a network range or a CDN/cloud range, and shows UNKNOWN where it cannot tell.'] },
  ioc_url_match: { category: 'Listed domain seen in a logged URL', mitre: 'Possible Command and Control over web protocols (T1071.001); an attempted technique inferred from the indicator', investigate: ['Find which user or process on the host requested this URL (the firewall shows only that it was logged).', 'Check whether the domain is expected for this host.'], mitigate: ['Block the domain at the proxy or DNS layer only after the domain has been reviewed; the NDR does not change the firewall.'] },
  ioc_filename_match: { category: 'Listed file name seen (weak indicator)', mitre: 'None inferred: a file name alone is not evidence of a technique', investigate: ['A file name proves nothing alone. Look for the file on the host and compare its SHA-256 hash with the advisory hashes.'], mitigate: ['No action is justified by the name alone.'] },
  c2_beacon_port: { category: 'Repeated outbound connections (possible beaconing)', mitre: 'Possible Application Layer Protocol (T1071.001) / Non-Standard Port (T1571); an attempted technique inferred from the connection pattern',
    investigate: ['Identify the service on the host that connects to this destination and whether port 8080 is expected (development and admin services use it).', 'Look at the regularity of the connections on the host page and at whether the destination is listed by the advisories.'],
    mitigate: ['If the connection is not expected, isolate the host and preserve it for forensics; a block of the destination is a firewall-team decision (assess it on Block Safety).'] },
  outbound_repeated: { category: 'Repeated outbound connections to one destination', mitre: 'Possible Non-Standard Port (T1571); inferred from the connection pattern', investigate: ['Find out which application on the host repeatedly contacts this destination and port, and whether it is new.'], mitigate: ['If unexpected, restrict egress for this host to approved destinations (a firewall-team decision).'] },
  unusual_port_outbound: { category: 'Outbound traffic on an unusual port', mitre: 'Possible Non-Standard Port (T1571); inferred', investigate: ['Find out which application on the host started using this port and whether a change explains it.'], mitigate: ['If unexpected, restrict egress ports for this host (a firewall-team decision).'] },
  new_destination_server: { category: 'Server contacted a new external destination', mitre: 'None inferred: new destinations are common (updates, new integrations)', investigate: ['Ask the server owner whether a deployment or integration explains the new destination.'], mitigate: ['If unexpected, apply egress allow-listing for production servers (an advisory recommendation).'] },
  outbound_volume_spike: { category: 'Outbound traffic volume spike', mitre: 'Possible Exfiltration Over C2 Channel (T1041) only if the destination is also suspicious; a volume spike alone is not evidence of it', investigate: ['Check for a backup, deployment or replication job at that time; the firewall does not show what was sent.', 'Check the destination: a known backup or cloud target, or an unknown address.'], mitigate: ['If the transfer is unexplained, isolate the host and preserve it for forensics; do not infer exfiltration from volume alone.'] },
  repeated_denied: { category: 'Repeated refused connections', mitre: 'Possible Network Service Discovery / scanning (T1046) for inbound; a retrying client for outbound', investigate: ['For outbound: identify the application retrying a refused destination (a misconfiguration is common). For inbound: this is background scanning the firewall already stopped.'], mitigate: ['Refused traffic was blocked: no action is needed unless it recurs from the same source across days.'] },
  api_abuse_rate: { category: 'Abnormal request volume to a web or API service', mitre: 'Possible Brute Force / Endpoint Denial of Service (T1110 / T1499) or automated API abuse; the firewall cannot tell which', investigate: ['Check the web or API access logs for this source address: endpoints, status codes, tokens and request rate (the NDR cannot see them).', 'The address may be shared (mobile-carrier or office NAT); check whether it also carries normal user traffic.'], mitigate: ['Apply rate limiting at the application or WAF first. A block of a shared address can cut off real users: assess it on Block Safety before anyone proposes it.'] },
  payment_egress: { category: 'Unexpected outbound traffic from a payment or application host', mitre: 'Possible abuse of payment APIs from whitelisted infrastructure (the original advisory\'s pattern)', investigate: ['Confirm with the payment team whether this destination is an approved integration; review the host\'s payment API credentials.'], mitigate: ['If unapproved, treat as suspected compromise: isolate the host, rotate the payment and bank API credentials it holds, preserve logs.'] },
  payment_endpoint_access: { category: 'Payment endpoint contacted by an unexpected host', mitre: 'Possible direct invocation of payment APIs (the original advisory\'s pattern)', investigate: ['Confirm whether this host is meant to call the payment endpoint; check its application and API audit logs.'], mitigate: ['If unexpected, isolate the host and rotate the credentials it can reach.'] },
  multi_indicator_host: { category: 'Several independent findings on one host', mitre: 'Several techniques are suggested by the individual findings listed below', investigate: ['Open the host page and read every finding together; this correlation is not a verdict.'], mitigate: ['The addendum treats corroborated alerts as suspected compromise: isolate the host and preserve it for forensics if the findings hold.'] },
}


/** State of the optional AI analysis for an alert. `undefined` means this alert type does not use AI at all. */
export interface AiInfo { status: 'completed' | 'pending' | 'unavailable' | 'failed' | 'not_configured' | 'none'; model?: string | null; analysis?: TiAnalysis | null; warnings?: string[] }
/** The investigation header says what is true: whether an AI analysis is attached, still pending, unavailable or not configured, or not part of this alert type. Plain facts never depend on it. */
export function aiHeader(ai: AiInfo | undefined, basis: string, what: string): { head: string; ai?: NonNullable<TiAlert['investigation']['ai']> } {
  if (!ai) return { head: `INVESTIGATION (deterministic; AI analysis is not performed on ${what}; the facts below come from the ${basis})` }
  if (ai.status === 'completed' && ai.analysis) {
    const a = ai.analysis
    return { head: `AI INVESTIGATION (advisory, from ${ai.model ?? 'the local model'}: hypotheses and checks, not evidence; the facts below come from the ${basis})`,
      ai: { summary: a.summary, hypotheses: a.hypotheses.map((h) => `${h.statement} (confidence ${h.confidence}; ${h.based_on.length ? `based on ${h.based_on.join(', ')}` : 'not tied to a specific evidence line'})`), checks: a.recommended_checks, gaps: a.gaps } }
  }
  const why = ai.status === 'pending' ? `AI analysis pending; the facts below come from the ${basis} and are complete without it`
    : ai.status === 'unavailable' || ai.status === 'failed' ? `AI analysis unavailable; the facts below come from the ${basis}`
      : ai.status === 'none' ? `AI analysis not requested for this severity; the facts below come from the ${basis}`
        : `AI analysis is not configured; the facts below come from the ${basis}`
  return { head: `AI INVESTIGATION (${why})` }
}

export interface AlertInput {
  d: any                                                // the ti_detections row
  host: { name: string | null; hostname?: string | null; env: string | null; criticality: string | null; role?: string | null; public_ips?: string[]; private_ips?: string[]; services?: string[] } | null
  others: { host_ip: string; name: string | null }[]   // other hosts this peer touched
  reputation: RepBrief | null | undefined
  indicator: { classification: string | null; review_status: string | null; sources: string[] } | null
  link: string
  severityNote?: string
  ai?: AiInfo                                          // the AI analysis state for this finding (see aiHeader); omitted = not part of this alert
  followup?: boolean                                   // the second message, sent when the AI analysis finished after the first alert
}

/** The success wording follows the firewall action: an allowed session is NOT shown as a compromise, a refused one is NOT shown as proof the attack failed. */
export function successAssessment(d: any): { value: string; text: string } {
  const out = d.direction === 'outbound'
  if (d.action === 'denied') return { value: 'attempted', text: `The firewall refused ${out ? 'the outbound sessions' : 'the inbound sessions'}. Whether anything was exchanged before a refusal is not established by the available logs.` }
  if (d.action === 'allowed') return { value: 'not established', text: `The firewall allowed the sessions, so the traffic could flow. The logs do not show what was sent or received, or whether it was malicious.` }
  if (d.action === 'mixed') return { value: 'not established', text: 'The firewall allowed some sessions and refused others. The logs do not show what was exchanged.' }
  return { value: 'not established', text: 'The firewall action does not apply to this kind of finding; nothing here shows success or failure.' }
}

export function buildDetectionAlert(x: AlertInput): TiAlert {
  const { d, host } = x
  const k = KNOW[d.rule] ?? { category: pretty(d.rule), mitre: 'None inferred', investigate: ['Review the finding on the host page.'], mitigate: ['No change is made automatically.'] }
  const o = d.evidence?.observed ?? {}
  const outbound = d.direction === 'outbound'
  const sev = String(d.severity)
  const peerLabel = outbound ? 'Destination' : d.direction === 'inbound' ? 'Source' : 'Peer'
  const source: string[] = [`${peerLabel} IP: ${d.peer_ip ?? NA}`]
  if (d.indicator) source.push(`Listed indicator: ${d.indicator}${x.indicator?.sources?.length ? ` (${x.indicator.sources.join(', ').replace('CSIRT-FIN-261830103401-ADD1', 'CSIRT-Fin ADD.1').replace('CSIRT-FIN-261830103401', 'CSIRT-Fin 261830103401')})` : ''}`)
  if (x.indicator) source.push(`Advisory review: ${cap((x.indicator.review_status ?? 'pending').replace('_', ' '))}${x.indicator.review_status === 'pending' ? ' (nobody has reviewed this indicator yet)' : ''}${x.indicator.classification ? ` · classification from the advisory: ${x.indicator.classification}` : ''}`)
  source.push(`Threat intelligence: ${d.peer_ip && x.reputation !== undefined ? reputationLine({ reputation: x.reputation, source_ip: d.peer_ip }) : NA}`)
  source.push('Ownership: not used. A listed or reported address may belong to shared cloud, CDN or hosting infrastructure; the NDR draws no conclusion from who owns it.')

  const target: string[] = host?.name
    ? [`Hostname: ${host.name}${host.hostname ? ` (${host.hostname})` : ''}`, `Environment: ${cap(host.env)}${host.role ? ` · Role: ${host.role}` : ''} · Criticality: ${cap(host.criticality)}`, ...(host.public_ips?.length ? [`Public IP: ${host.public_ips.join(', ')}`] : []), `Private IP: ${host.private_ips?.length ? host.private_ips.join(', ') : d.host_ip ?? U}`]
    : [`Hostname: Unknown${d.host_ip ? ' — the address is not in the server inventory' : ' — the finding is not attributed to a single host'}`, `Environment: ${U}`, `${host ? 'Private' : 'Internal'} IP: ${d.host_ip ?? U}`]
  target.push(`${outbound ? 'Destination' : 'Destination'} port: ${d.dst_port ?? (Array.isArray(o.ports) && o.ports.length ? o.ports.slice(0, 4).join(', ') : U)}`, `Protocol: ${d.protocol ? String(d.protocol).toUpperCase() : U}`)

  const success = successAssessment(d)
  const attempts = `${Number(d.events).toLocaleString('en-US')} ${o.allowed_sessions != null || o.denied_sessions != null ? 'firewall sessions' : 'events'} over ${dur(d.first_seen, d.last_seen)}`
  const details: string[] = [`What was observed: ${String(d.evidence?.verdict ?? d.evidence?.severity_basis ?? pretty(d.rule)).slice(0, 460)}${o.firewall_threat_events?.names?.length ? ` The firewall also logged: ${o.firewall_threat_events.names.slice(0, 2).join('; ')}.` : ''}`,
    `What the activity may correspond to: ${k.mitre} (inferred, not established)`, `Number of attempts: ${attempts}`,
    `Other hosts involved: ${x.others.length ? x.others.slice(0, 3).map((h) => (h.name ? `${h.name} (${h.host_ip})` : h.host_ip)).join(', ') + (x.others.length > 3 ? ` +${x.others.length - 3} more` : '') : 'None observed in the last 24 hours'}`,
    `Firewall action: ${d.action ? `${d.action}${o.allowed_sessions != null ? ` (allowed ${o.allowed_sessions}, refused ${o.denied_sessions ?? 0})` : ''}` : NA}`, `Attack success assessment: ${cap(success.value)} — ${success.text}`]

  const evidence: string[] = []
  if (o.allowed_sessions != null) evidence.push(`${o.allowed_sessions} allowed and ${o.denied_sessions ?? 0} refused session(s) between ${d.host_ip ?? 'the host'} and ${d.peer_ip ?? 'the peer'}${o.bytes_sent != null ? `; ${o.bytes_sent} bytes sent, ${o.bytes_received ?? 0} received` : ''}`)
  for (const [key, v] of Object.entries(o)) if (evidence.length < 4 && v != null && typeof v !== 'object' && !['allowed_sessions', 'denied_sessions', 'bytes_sent', 'bytes_received', 'direction'].includes(key)) evidence.push(`${pretty(key)}: ${String(v).slice(0, 120)}`)
  if (!evidence.length) evidence.push(String(d.evidence?.verdict ?? 'See the finding in the NDR.').slice(0, 220))

  const limits = [...(d.evidence?.limitations ?? [])]
  for (const m of ['HTTP request path, method, headers and status code: Not available', 'TLS metadata (server name, certificate, fingerprint): Not available', 'Host or endpoint events (processes started, files written, accounts used) on the host: Not available'] as string[]) if (!limits.includes(m)) limits.push(m)

  return {
    severity: sev, severity_note: x.severityNote ?? `${d.confidence === 'exact_indicator' ? 'exact indicator match' : d.confidence === 'behavioral' ? 'behavioural rule on firewall flow data' : d.confidence === 'weak' ? 'weak indicator' : 'configured policy'}${d.host_env ? ` · ${d.host_env} host` : ''}${x.followup ? ' · follow-up: AI analysis added' : ''}`,
    finding_id: `#${d.id}`, category: k.category, source, target, details,
    investigation: { ...aiHeader(x.ai, 'deterministic detection', 'threat-intelligence findings'),timeline: [`${ist(d.first_seen)}: first event of this finding (${pretty(d.rule)})`, `${ist(d.last_seen)}: latest activity. ${d.action === 'denied' ? 'Blocked or refused (firewall report).' : d.action === 'allowed' ? 'Allowed by the firewall.' : 'Mixed firewall outcome.'}`], evidence,
      why: String(d.evidence?.severity_basis ?? d.evidence?.verdict ?? `Rule ${pretty(d.rule)} matched.`).slice(0, 520), investigate: k.investigate, mitigate: k.mitigate, limits },
    first_last: `First event: ${ist(d.first_seen)} · Latest: ${ist(d.last_seen)}`, link: x.link,
  }
}

export interface HostAlertInput {
  ip: string; host: AlertInput['host']; classification: { level: string; label: string; meaning: string; evidence: string[]; analyst?: { by: string | null; at: number | null; basis: string | null } | null }
  findings: { confidence?: string; id: number; rule: string; severity: string; indicator: string | null; peer_ip: string | null; direction: string | null; action: string | null; events: number; first_seen: number; last_seen: number }[]
  link: string
}
/** The same analyst template for a HOST-level alert (classified HIGH RISK, or an analyst verdict). The classification is stated as what it is: a summary of findings, or a person's verdict. */
export function buildHostAlert(x: HostAlertInput): TiAlert {
  const confirmed = x.classification.level === 'CONFIRMED_COMPROMISE'
  const f = x.findings.filter((y) => ['medium', 'high', 'critical'].includes(y.severity) && y.confidence !== 'weak')   // weak and low-severity findings (a refused scan, a bare file name) are not cited as evidence of a high-risk host.sort((a, b) => a.first_seen - b.first_seen)
  const first = f.length ? Math.min(...f.map((y) => y.first_seen)) : 0, last = f.length ? Math.max(...f.map((y) => y.last_seen)) : 0
  const peers = [...new Set(f.map((y) => y.peer_ip).filter((p): p is string => !!p))]
  const host = x.host
  return {
    severity: confirmed ? 'critical' : 'high', severity_note: confirmed ? 'analyst verdict recorded' : 'classification from this module\'s own findings', finding_id: confirmed ? 'host verdict' : 'host classification', category: `Host classified ${x.classification.label.toUpperCase()}`,
    source: [peers.length ? `Peers involved: ${peers.slice(0, 5).join(', ')}${peers.length > 5 ? ` +${peers.length - 5} more` : ''}` : 'Peers involved: none (the findings are not tied to one peer)', `Listed indicators involved: ${[...new Set(f.map((y) => y.indicator).filter(Boolean))].slice(0, 5).join(', ') || 'none'}`, 'Ownership: not used. Cloud, CDN or hosting ownership of any address is not evidence.'],
    target: host?.name ? [`Hostname: ${host.name}${host.hostname ? ` (${host.hostname})` : ''}`, `Environment: ${cap(host.env)}${host.role ? ` · Role: ${host.role}` : ''} · Criticality: ${cap(host.criticality)}`, `Private IP: ${host.private_ips?.length ? host.private_ips.join(', ') : x.ip}`, ...(host.public_ips?.length ? [`Public IP: ${host.public_ips.join(', ')}`] : [])]
      : [`Hostname: Unknown — the address is not in the server inventory`, `Environment: ${U}`, `IP: ${x.ip}`],
    details: [`What was observed: ${x.classification.meaning} ${x.classification.evidence[0] ?? ''}`.slice(0, 520), `What the activity may correspond to: see the individual findings (several techniques may apply); nothing is inferred beyond them`, `Number of findings: ${f.length} (${[...new Set(f.map((y) => y.rule.replace(/_/g, ' ')))].slice(0, 4).join(', ')})`,
      `Firewall actions: ${[...new Set(f.map((y) => y.action).filter(Boolean))].join(', ') || NA}`, confirmed ? `Attack success assessment: Established by an analyst. ${x.classification.analyst?.by ?? 'An authorised analyst'} recorded a confirmed-compromise verdict: ${(x.classification.analyst?.basis ?? '').slice(0, 220)}`
        : 'Attack success assessment: Not established — a HIGH RISK classification means several independent signals, not a confirmed compromise. Only an analyst verdict can confirm one.'],
    investigation: { ...aiHeader(undefined, 'deterministic classification', 'host classifications'), timeline: f.slice(0, 5).map((y) => `${ist(y.first_seen)}: ${y.rule.replace(/_/g, ' ')}${y.indicator ? ` (${y.indicator})` : ''}${y.peer_ip ? ` with ${y.peer_ip}` : ''}, ${y.events} event(s)`),
      evidence: x.classification.evidence.slice(0, 4), why: `${x.classification.meaning} ${x.classification.evidence[0] ?? ''}`.slice(0, 520),
      investigate: ['Open the host page and read every finding together with the connection timeline.', 'Identify what runs on the host and who owns it; the firewall shows sessions, not processes, files, users or persistence.', 'Record a verdict (confirmed compromise, false positive or benign) with a written basis so the next analyst knows the state.'],
      mitigate: ['If the findings hold, isolate the host from the network and preserve it for forensics before changing it.', 'Any block is a firewall-team decision; assess each address on Block Safety first. This system never changes the firewall.'],
      limits: ['HTTP request path, method, headers and status code: Not available', 'TLS metadata (server name, certificate, fingerprint): Not available', 'Host or endpoint events (processes started, files written, accounts used) on the host: Not available'] },
    first_last: `First event: ${ist(first)} · Latest: ${ist(last)}`, link: x.link,
  }
}
