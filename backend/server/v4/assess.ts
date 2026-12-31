// Deterministic incident assessment. Everything an analyst needs to answer "what happened, was it blocked, is compromise confirmed, what next" that can be derived from the
// telemetry this deployment actually has (Palo Alto traffic and threat logs) and from the detection engine's own output. No model is involved: this is plain code over measured
// facts, so it is repeatable and testable. The AI layer (server/ai) receives this as context and is validated against it; it can never overrule it.
//
// Three concepts are kept apart on purpose and never folded into one number:
//   severity    how much attention the incident deserves (engine result, with the original firewall severity kept beside it)
//   outcome     what the firewall telemetry says happened to the attempt (attempt observed / reset / not blocked / possible exploitation / inconclusive)
//   compromise  whether anything shows the target was compromised. Firewall logs cannot show that, so this is "unverified" unless an analyst records a decision.

export type Outcome = 'attempt_observed' | 'blocked_or_reset' | 'possible_exploitation' | 'inconclusive'
export type Compromise = 'unverified' | 'suspected' | 'confirmed_by_analyst'
export type Level = 'low' | 'medium' | 'high'
const SEV = ['informational', 'low', 'medium', 'high', 'critical']
const rank = (s: string) => SEV.indexOf(s)

export interface AssessInput {
  incident: { id: string; key_type: string; key_value: string; severity: string; original_severity?: string; risk_score: number; first_seen: number; last_seen: number }
  detections: { category: string; severity: string; original_severity?: string; risk_score: number; observations: number; severity_reason?: string; signals?: string[] }[]
  /** firewall threat events grouped by logged action; `interpretation` is the engine's reading of that action */
  actions: { action: string; interpretation: string; n: number }[]
  signatures: { id?: number | null; name: string; family: string; severity: string; n: number; actions?: string[] }[]
  targets: { asset: string; ports?: number[]; applications?: string[]; n: number }[]
  /** threat-event summary; bytes_returned is what the target sent back in the sessions carrying a signature */
  threat: { total: number; first?: number; last?: number; sessions?: number; bytes_returned?: number } | null
  traffic?: { allowed: number; denied: number } | null
  events?: { t: number; action: string; interpretation: string; severity: string; name: string }[]
  hourly?: { t: number; threats: number }[]
  stages?: { stage: string; start: number; end: number; basis: string }[]
  /** incident-wide destination ports and applications (used when `targets` does not carry them per asset) */
  ports?: number[]; applications?: string[]
  direction?: string
  analyst?: { confirmed_attack?: boolean; suspicious?: boolean }
}

export interface MitreEntry { tactic: string; tactic_id: string; technique: string; technique_id: string; confidence: Level; basis: string; evidenced_as: 'attempt' }
export interface Recommendations { immediate: string[]; evidence_collection: string[]; containment: string[]; remediation: string[]; validation: string[] }
export interface Assessment {
  headline: string
  severity: { final: string; original_firewall: string | null; risk_score: number; differs: boolean; explanation: string }
  outcome: { state: Outcome; label: string; statement: string; basis: string[]; not_blocked_events: number; reset_events: number; dropped_events: number; unknown_events: number }
  compromise: { status: Compromise; label: string; statement: string }
  confidence: { level: Level; reason: string }
  duration: { seconds: number; human: string; first: number; last: number }
  counts: { threat_events: number; signatures: number; targets: number; detections: number; sessions: number | null }
  mitre: MitreEntry[]
  timeline: { t: number; kind: string; text: string }[]
  recommendations: Recommendations
  missing_telemetry: string[]
  /** short action line used by notifications */
  next_action: string
}

// ---------------------------------------------------------------------------------------------------- time
const pad = (n: number) => String(n).padStart(2, '0')
/** Human duration from whole seconds. "300 seconds" is 5 min, never "one hour": the text is always computed from the numbers. */
export function fmtDuration(sec: number): string {
  const s = Math.max(0, Math.floor(Number.isFinite(sec) ? sec : 0))
  if (s === 0) return 'a single instant'
  if (s < 60) return `${s} s`
  if (s < 3600) { const m = Math.floor(s / 60), r = s % 60; return r ? `${m} min ${r} s` : `${m} min` }
  if (s < 86400) { const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60); return m ? `${h} h ${m} min` : `${h} h` }
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600); return h ? `${d} d ${h} h` : `${d} d`
}
export const isoUtc = (t: number) => new Date(t * 1000).toISOString().replace('.000Z', 'Z')
/** "Name(35374)" already carries its ID: do not print it twice. */
export const sigLabel = (name: string, id: number | null | undefined) => (id == null || name.includes(`(${id})`) ? name : `${name} (ID ${id})`)
export const stamp = (t: number) => { const d = new Date(t * 1000); return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC` }

// ---------------------------------------------------------------------------------------------------- vocabulary
const PRIORITY: Record<string, string> = { critical: 'Critical-priority', high: 'High-priority', medium: 'Medium-priority', low: 'Low-priority', informational: 'Informational' }
const ACTIVITY: Record<string, string> = {
  critical_exploit_attempt: 'exploitation attempts', repeated_exploitation: 'repeated exploitation attempts', repeated_rce_indicators: 'remote-code-execution attempts', repeated_command_injection: 'command-injection attempts',
  exploit_not_blocked: 'exploitation attempts that were not blocked', exploit_possible_response: 'exploitation attempts with a server response', multiple_exploit_categories: 'exploitation attempts across several categories',
  repeated_attacks_same_application: 'repeated attacks on one application', one_source_many_targets: 'one source attacking many targets', one_source_many_ports: 'one source probing many ports', port_scan: 'port scanning',
  slow_horizontal_scan: 'slow horizontal scanning', persistent_probing: 'persistent probing', repeated_denied_connections: 'repeated denied connections', repeated_service_access_attempts: 'repeated attempts on remote-access and database services',
  distributed_targeting: 'distributed targeting of one asset', threat_from_internal_asset: 'a threat signature from an internal asset', allowed_then_blocked: 'activity that was allowed and later blocked', multi_stage_source_activity: 'multi-stage activity',
  periodic_connections: 'periodic connections', outbound_volume_anomaly: 'unusual outbound volume', lateral_movement_indicator: 'a lateral-movement indicator', new_external_destinations: 'new external destinations',
}
const EXPLOIT_CATEGORIES = new Set(['critical_exploit_attempt', 'repeated_exploitation', 'repeated_rce_indicators', 'repeated_command_injection', 'exploit_not_blocked', 'exploit_possible_response', 'multiple_exploit_categories', 'repeated_attacks_same_application'])
const WEB_PORTS = new Set([80, 443, 8000, 8080, 8081, 8443, 8888])
const REMOTE_PORTS = new Set([22, 23, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 27017])
const pretty = (c: string) => c.replace(/_/g, ' ')
const list = (xs: string[], max = 3) => (xs.length <= max ? xs.join(', ') : `${xs.slice(0, max).join(', ')} and ${xs.length - max} more`)
const plural = (n: number, w: string) => `${n.toLocaleString('en-US')} ${w}${n === 1 ? '' : 's'}`

// ---------------------------------------------------------------------------------------------------- MITRE ATT&CK
// Mapped only from what the firewall signature family or the detection rule directly names, and always as an ATTEMPTED technique: nothing here shows a technique was executed.
// Techniques that need telemetry this deployment does not have (execution on a host, credential use, persistence) are deliberately not mapped.
const TA = { recon: ['Reconnaissance', 'TA0043'], initial: ['Initial Access', 'TA0001'], cred: ['Credential Access', 'TA0006'], impact: ['Impact', 'TA0040'], c2: ['Command and Control', 'TA0011'], exfil: ['Exfiltration', 'TA0010'], lateral: ['Lateral Movement', 'TA0008'], persist: ['Persistence', 'TA0003'] } as const
const mk = (ta: readonly [string, string], technique: string, id: string, confidence: Level, basis: string): MitreEntry => ({ tactic: ta[0], tactic_id: ta[1], technique, technique_id: id, confidence, basis, evidenced_as: 'attempt' })
const FAMILY_MAP: Record<string, (inbound: boolean, name: string) => MitreEntry | null> = {
  command_injection: (i, n) => mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', i ? 'high' : 'medium', `Firewall signature "${n}" identifies a command-injection attempt${i ? ' against a published service' : ' (direction is not inbound, so less certain)'}.`),
  rce: (i, n) => mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', i ? 'high' : 'medium', `Firewall signature "${n}" identifies a remote-code-execution attempt${i ? ' against a published service' : ''}.`),
  sql_injection: (i, n) => mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', i ? 'high' : 'medium', `Firewall signature "${n}" identifies a SQL-injection attempt.`),
  overflow: (i, n) => mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', 'medium', `Firewall signature "${n}" identifies an overflow exploit attempt.`),
  info_leak: (_i, n) => mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', 'low', `Firewall signature "${n}" is an information-disclosure probe; it may be reconnaissance of a vulnerable service.`),
  brute_force: (_i, n) => mk(TA.cred, 'Brute Force', 'T1110', 'medium', `Firewall signature "${n}" is in the brute-force category. Whether any credential was guessed is not visible.`),
  dos: (_i, n) => mk(TA.impact, 'Network Denial of Service', 'T1498', 'medium', `Firewall signature "${n}" is in the denial-of-service category.`),
  webshell: (_i, n) => mk(TA.persist, 'Server Software Component: Web Shell', 'T1505.003', 'low', `Firewall signature "${n}" relates to a web shell. Installation of one is not shown by this telemetry.`),
}
const CATEGORY_MAP: Record<string, MitreEntry> = {
  port_scan: mk(TA.recon, 'Active Scanning', 'T1595', 'medium', 'Detection rule: one source contacted many ports.'),
  one_source_many_ports: mk(TA.recon, 'Active Scanning', 'T1595', 'medium', 'Detection rule: one source reached many ports in the firewall threat log.'),
  slow_horizontal_scan: mk(TA.recon, 'Active Scanning: Scanning IP Blocks', 'T1595.001', 'medium', 'Detection rule: one source contacted many internal addresses slowly over time.'),
  one_source_many_targets: mk(TA.recon, 'Active Scanning: Scanning IP Blocks', 'T1595.001', 'low', 'Detection rule: one source triggered signatures against many internal targets.'),
  repeated_service_access_attempts: mk(TA.recon, 'Active Scanning', 'T1595', 'low', 'Repeated attempts on SSH, RDP or database ports were seen. Authentication events are not available, so credential attacks (T1110) are not mapped.'),
  web_sensitive_path_probing: mk(TA.recon, 'Active Scanning: Wordlist Scanning', 'T1595.003', 'low', 'Requests for sensitive paths. The request text shows probing; whether the path exists is not established.'),
  web_path_traversal_indicators: mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', 'low', 'Directory-traversal strings in requests. The log does not show whether the application is vulnerable.'),
  web_sql_injection_indicators: mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', 'low', 'SQL-injection-like strings in requests. The log does not show whether any injection worked.'),
  web_xss_indicators: mk(TA.initial, 'Exploit Public-Facing Application', 'T1190', 'low', 'Script-injection-like strings in requests. Success is not visible.'),
  web_auth_endpoint_abuse: mk(TA.cred, 'Brute Force', 'T1110', 'low', 'Repeated 401/403 answers on login endpoints. Account names are not in the web log.'),
  repeated_authentication_failures: mk(TA.cred, 'Brute Force: Password Guessing', 'T1110.001', 'medium', 'Repeated failed logins recorded in the authentication log. A forgotten password looks the same.'),
  password_spraying_indicator: mk(TA.cred, 'Brute Force: Password Spraying', 'T1110.003', 'medium', 'One source failed logins for many accounts. Shared workstations can look similar.'),
  distributed_account_targeting: mk(TA.cred, 'Brute Force', 'T1110', 'low', 'One account failed logins from many sources.'),
  success_after_failures: mk(TA.cred, 'Valid Accounts', 'T1078', 'low', 'A login succeeded after repeated failures from the same source. An observed sequence, not confirmed compromise.'),
  dns_tunneling_indicators: mk(TA.c2, 'Application Layer Protocol: DNS', 'T1071.004', 'low', 'Unique-subdomain volume with long or high-entropy names. Indicators only; payload is not visible.'),
  dns_nxdomain_burst: mk(TA.c2, 'Dynamic Resolution: Domain Generation Algorithms', 'T1568.002', 'low', 'Many failed lookups; also caused by misconfiguration.'),
  repeated_denied_connections: mk(TA.recon, 'Active Scanning', 'T1595', 'low', 'Repeated denied connections from one source; purpose is not established.'),
  periodic_connections: mk(TA.c2, 'Application Layer Protocol', 'T1071', 'low', 'Statistically regular connection timing. Regularity alone does not show command and control.'),
  outbound_volume_anomaly: mk(TA.exfil, 'Exfiltration Over Alternative Protocol', 'T1048', 'low', 'Outbound volume well above this asset\'s baseline. Content and intent are not visible.'),
  lateral_movement_indicator: mk(TA.lateral, 'Remote Services', 'T1021', 'low', 'Internal asset contacting several internal peers on remote-service ports.'),
}
const CONF_RANK: Record<Level, number> = { low: 0, medium: 1, high: 2 }
export function mapMitre(i: Pick<AssessInput, 'detections' | 'signatures' | 'direction'>): MitreEntry[] {
  const out = new Map<string, MitreEntry>()
  const add = (m: MitreEntry | null | undefined) => {
    if (!m) return
    const k = m.technique_id, cur = out.get(k)
    if (!cur) { out.set(k, m); return }
    if (CONF_RANK[m.confidence] > CONF_RANK[cur.confidence]) out.set(k, { ...m, basis: `${m.basis} ${cur.basis}`.slice(0, 500) })
    else if (!cur.basis.includes(m.basis)) out.set(k, { ...cur, basis: `${cur.basis} ${m.basis}`.slice(0, 500) })
  }
  const inbound = (i.direction ?? 'inbound') === 'inbound'
  for (const s of [...i.signatures].sort((a, b) => b.n - a.n)) add(FAMILY_MAP[s.family]?.(inbound, s.name.slice(0, 90)))
  for (const d of i.detections) add(CATEGORY_MAP[d.category])
  return [...out.values()].sort((a, b) => CONF_RANK[b.confidence] - CONF_RANK[a.confidence] || a.technique_id.localeCompare(b.technique_id))
}

// ---------------------------------------------------------------------------------------------------- outcome and compromise
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0)
export function outcomeOf(i: AssessInput): Assessment['outcome'] {
  const by = (k: string) => sum(i.actions.filter((a) => a.interpretation === k).map((a) => a.n))
  const notBlocked = by('detected_not_blocked'), reset = by('connection_reset'), dropped = by('dropped_or_blocked'), unknown = by('unknown')
  const total = notBlocked + reset + dropped + unknown
  const names = (k: string) => list([...new Set(i.actions.filter((a) => a.interpretation === k).map((a) => a.action))], 4)
  const basis: string[] = []
  const returned = i.threat?.bytes_returned ?? 0
  const possibleResponse = i.detections.some((d) => d.category === 'exploit_possible_response')
  const base = { not_blocked_events: notBlocked, reset_events: reset, dropped_events: dropped, unknown_events: unknown }
  if (total === 0) {
    return { state: 'attempt_observed', label: 'Attempt observed', statement: 'The detection comes from traffic behaviour. No firewall threat signature matched in this window, so there is no firewall action to report and no evidence about the outcome.', basis: ['No firewall threat events are linked to this incident.'], ...base }
  }
  if (notBlocked) basis.push(`${plural(notBlocked, 'event')} logged with action ${names('detected_not_blocked')} (detected, not blocked: the session continued)`)
  if (reset) basis.push(`${plural(reset, 'event')} with action ${names('connection_reset')} (connection reset by the firewall after the signature matched)`)
  if (dropped) basis.push(`${plural(dropped, 'event')} with action ${names('dropped_or_blocked')} (dropped or blocked)`)
  if (unknown) basis.push(`${plural(unknown, 'event')} with an action the engine does not interpret`)
  if (possibleResponse) basis.push(`the target returned ${returned ? `${returned.toLocaleString('en-US')} bytes` : 'data'} in sessions that carried a signature`)
  if (unknown === total) return { state: 'inconclusive', label: 'Inconclusive', statement: 'The firewall actions recorded for this activity are not ones the engine can interpret, so the outcome cannot be judged from the available telemetry.', basis, ...base }
  if (possibleResponse) {
    return { state: 'possible_exploitation', label: 'Possible exploitation', statement: 'The target returned data in sessions that carried an exploit signature. That is consistent with a request being processed, but a response alone does not prove the exploit worked. Check the target before drawing a conclusion.', basis, ...base }
  }
  if (notBlocked === 0 && unknown === 0) {
    const act = list([...new Set(i.actions.map((a) => a.action))], 3)
    return { state: 'blocked_or_reset', label: 'Blocked or reset (firewall report)', statement: `The firewall reports ${act} actions. Successful exploitation has not been established by the available telemetry, and a reset does not by itself prove the attempt failed: data can reach a target before a connection is reset.`, basis, ...base }
  }
  return { state: 'attempt_observed', label: 'Attempt observed', statement: `${notBlocked ? `${plural(notBlocked, 'matching event')} ${notBlocked === 1 ? 'was' : 'were'} logged without blocking, so the session${notBlocked === 1 ? '' : 's'} continued. ` : ''}${reset + dropped ? `${plural(reset + dropped, 'other event')} ${reset + dropped === 1 ? 'was' : 'were'} reset or dropped. ` : ''}Whether the target was affected is not established by the available telemetry.`.trim(), basis, ...base }
}

export function compromiseOf(o: Assessment['outcome'], a: AssessInput['analyst']): Assessment['compromise'] {
  if (a?.confirmed_attack) return { status: 'confirmed_by_analyst', label: 'Confirmed by an analyst', statement: 'An analyst recorded a confirmed-attack decision. This is a human conclusion; the firewall telemetry alone does not establish compromise.' }
  if (o.state === 'possible_exploitation' || a?.suspicious) return { status: 'suspected', label: 'Suspected', statement: a?.suspicious && o.state !== 'possible_exploitation' ? 'An analyst marked this suspicious. Compromise is not confirmed.' : 'Telemetry is consistent with a processed request, which makes compromise possible. It is not confirmed.' }
  return { status: 'unverified', label: 'Unverified', statement: 'Nothing in the available telemetry shows the target was compromised, and nothing proves it was not. Host and application evidence is needed to decide.' }
}

// ---------------------------------------------------------------------------------------------------- severity explanation
export function explainSeverity(i: AssessInput, o: Assessment['outcome']): Assessment['severity'] {
  const final = i.incident.severity, orig = i.incident.original_severity || i.detections.map((d) => d.original_severity ?? '').filter(Boolean).sort((a, b) => rank(b) - rank(a))[0] || ''
  const reason = (i.detections.find((d) => d.severity_reason)?.severity_reason ?? '').trim()
  const risk = Math.round(i.incident.risk_score)
  const differs = !!orig && orig !== final
  let ex: string
  if (!orig) ex = `No firewall severity applies: this is a behavioural detection. Detection score ${risk}/100 places it at ${final}.`
  else if (!differs) ex = `Final severity ${final} matches the firewall's own ${orig} rating. Detection score ${risk}/100.`
  else if (rank(final) < rank(orig)) {
    const mitigated = o.state === 'blocked_or_reset'
    ex = `The firewall rated the signature ${orig}; the final severity is ${final} (detection score ${risk}/100). ${mitigated ? 'Every matching event was reset or dropped by the firewall and no evidence shows the attempt reached the target, so the engine caps the incident one level below the vendor rating. This is not a claim that the attack failed.' : 'The engine lowered it because the behaviour evidence is weaker than the vendor rating alone implies.'} The original ${orig} rating is kept on the record.`
  } else ex = `The firewall rated the signature ${orig}; the final severity is ${final} (detection score ${risk}/100) because correlated evidence (${list(i.detections.slice(0, 3).map((d) => pretty(d.category)))}) raised it.`
  const topRisk = Math.round(Math.max(0, ...i.detections.map((d) => d.risk_score)))
  if (reason) ex += ` Highest-risk detection (${pretty(i.detections.find((d) => d.severity_reason)?.category ?? 'detection')}): ${reason}.`
  if (i.detections.length > 1 && risk > topRisk) ex += ` The incident score (${risk}) is higher than that detection's own score (${topRisk}) because each additional correlated category adds 5 points, up to 100; correlation raises the score but never changes what the firewall did.`
  return { final, original_firewall: orig || null, risk_score: risk, differs, explanation: ex }
}

// ---------------------------------------------------------------------------------------------------- detection confidence
/** Confidence that the detected ACTIVITY is real and was an attack attempt. It is not confidence that the attack succeeded. */
export function confidenceOf(i: AssessInput): Assessment['confidence'] {
  const signals = new Set(i.detections.flatMap((d) => d.signals ?? []))
  const n = signals.size, hasRule = signals.has('rule') || signals.has('firewall') || signals.has('threat_intel')
  const events = i.threat?.total ?? 0
  const level: Level = n >= 3 && hasRule ? 'high' : n >= 2 && hasRule ? 'medium' : hasRule && events >= 10 ? 'medium' : 'low'
  const parts = [`${plural(n, 'independent signal')} present${n ? ` (${[...signals].join(', ')})` : ''}`, events ? `${plural(events, 'firewall threat event')}` : 'no firewall threat events']
  return { level, reason: `${parts.join('; ')}. This is confidence that the activity is a genuine attack attempt, not that it succeeded.` }
}

// ---------------------------------------------------------------------------------------------------- recommendations and missing telemetry
const CVE = /CVE-\d{4}-\d{4,7}/gi
function ctxOf(i: AssessInput) {
  const portsAll = [...new Set([...i.targets.flatMap((t) => t.ports ?? []), ...(i.ports ?? [])])]
  const apps = [...new Set([...i.targets.flatMap((t) => t.applications ?? []), ...(i.applications ?? [])])]
  const cves = [...new Set(i.signatures.flatMap((s) => s.name.match(CVE) ?? []).map((c) => c.toUpperCase()))]
  const families = new Set(i.signatures.map((s) => s.family))
  const web = portsAll.some((p) => WEB_PORTS.has(p)) || apps.some((a) => /web|http|ssl|tls/i.test(a))
  const remote = portsAll.some((p) => REMOTE_PORTS.has(p)) || i.detections.some((d) => d.category === 'repeated_service_access_attempts')
  const assets = i.targets.map((t) => t.asset).filter(Boolean)
  return { portsAll, apps, cves, families, web, remote, assets, exploit: i.detections.some((d) => EXPLOIT_CATEGORIES.has(d.category)) || [...families].some((f) => ['command_injection', 'rce', 'sql_injection', 'overflow'].includes(f)) }
}
export function recommend(i: AssessInput, o: Assessment['outcome']): Recommendations {
  const c = ctxOf(i), src = i.incident.key_type === 'src' ? i.incident.key_value : (i.signatures.length ? 'the source addresses' : 'the source')
  const top = [...i.signatures].sort((a, b) => b.n - a.n)[0]
  const when = `${stamp(i.incident.first_seen)} to ${stamp(i.incident.last_seen)}`
  const tgt = c.assets.length ? list(c.assets, 3) : 'the targeted asset'
  const imm: string[] = [], evi: string[] = [], con: string[] = [], rem: string[] = [], val: string[] = []
  if (c.exploit && top) imm.push(`Identify what runs on ${tgt}${c.portsAll.length ? ` (port ${list(c.portsAll.map(String), 3)}${c.apps.length ? `, ${list(c.apps, 2)}` : ''})` : ''} and whether it is the product named by "${top.name}"${c.cves.length ? ` (${list(c.cves)})` : ''}.`)
  if (o.not_blocked_events) imm.push(`Start with the ${plural(o.not_blocked_events, 'event')} that were logged without a reset: the session continued, so ${o.reset_events + o.dropped_events > 0 ? 'those targets come before the ones whose sessions were reset' : 'those targets are the priority'}.`)
  else if (o.reset_events && c.exploit) imm.push('Treat the reset as a firewall outcome, not proof of failure: confirm on the target that nothing was processed before the reset.')
  if (o.state === 'possible_exploitation') imm.push(`Review the sessions where the target returned data${i.threat?.bytes_returned ? ` (${i.threat.bytes_returned.toLocaleString('en-US')} bytes in total)` : ''} (Raw Events tab) and check the target for the matching request.`)
  if (!c.exploit && i.detections.some((d) => /scan|probing|denied|service_access/.test(d.category))) imm.push(`Check whether ${src} is a known scanner, partner or authorised test. If it is, record a scoped, expiring false positive with a reason instead of tuning the rule.`)
  if (!i.analyst?.confirmed_attack) imm.push('Record a decision on the incident (acknowledge, investigating, suspicious or false positive) so the next analyst knows its state.')
  evi.push(`Pull the firewall session records for the listed events (serial number and session id are in the Raw Events tab) for ${when}.`)
  if (c.web && c.exploit) evi.push(`Collect web or application server access logs for ${tgt} for ${when}: look for requests that match "${top?.name ?? 'the signature'}", the response status codes, and any new files or processes afterwards.`)
  if (c.remote) evi.push(`Collect authentication logs (SSH, RDP, database) for ${tgt} for ${when}: look for successful logons after the failed attempts.`)
  evi.push(`List all traffic from ${tgt} to external addresses after ${stamp(i.incident.first_seen)}: new destinations or an outbound connection to ${i.incident.key_type === 'src' ? i.incident.key_value : 'the source'} would raise the suspicion.`)
  evi.push('If the host is managed, request endpoint process, file and account events for the same window.')
  con.push(`Only if the target is vulnerable, shows signs of compromise, or the activity keeps recurring: isolate the host from the network and preserve it for forensics before changing it.`)
  con.push(`Blocking ${i.incident.key_type === 'src' ? i.incident.key_value : 'the source'} at the perimeter is a firewall-team decision; this system never changes the firewall. Repeated activity from one source across days supports it.`)
  if (c.exploit && top) rem.push(`Patch or mitigate the software targeted by "${top.name}"${c.cves.length ? ` (${list(c.cves)})` : ''}; apply the vendor advisory or a virtual patch on the firewall for that signature.`)
  if (o.not_blocked_events) rem.push('Change the threat-prevention action for high and critical signatures of this family from alert to reset or drop, so they are not merely logged.')
  if (c.exploit || c.remote) rem.push(`Check whether ${c.portsAll.length ? `port ${list(c.portsAll.map(String), 3)}` : 'this service'} on ${tgt} needs to be reachable from the internet; restrict it to required sources, or place it behind a VPN or reverse proxy.`)
  val.push(`Re-test ${tgt} for the vulnerability after the fix and confirm the signature no longer matches.`)
  val.push(`Watch for the same signatures from ${src} for the next 7 days; this console reopens a resolved alert if the activity is observed again.`)
  val.push(`Confirm there are no unexplained outbound connections from ${tgt} in the week after the fix.`)
  return { immediate: imm, evidence_collection: evi, containment: con, remediation: rem, validation: val }
}

export function missingTelemetry(i: AssessInput, extra: string[] = []): string[] {
  const c = ctxOf(i), out: string[] = []
  if (c.web || c.exploit) out.push('HTTP request path, method, headers and status code: Not available', 'TLS metadata (server name, certificate, fingerprint): Not available')
  if (c.remote) out.push('Authentication events (successful or failed logons): Not available')
  out.push('Host or endpoint events (processes started, files written, accounts used) on the target: Not available', 'Application and server logs for the target: Not available', 'DNS queries made by the source or the target: Not available',
    'Packet capture or payload content for the signature matches: Not available', 'Asset inventory: hostname, owner, role and criticality: Not available', 'Threat-intelligence reputation used in this assessment (it is shown separately, with its lookup status): Not available')
  for (const e of extra) if (e && !out.some((x) => x.toLowerCase().includes(e.toLowerCase().slice(0, 30)))) out.push(e)
  return out
}

// ---------------------------------------------------------------------------------------------------- timeline
export function timelineOf(i: AssessInput, o: Assessment['outcome']): Assessment['timeline'] {
  const tl: Assessment['timeline'] = []
  const ev = [...(i.events ?? [])].sort((a, b) => a.t - b.t)
  const capped = ev.length >= 300 ? ' (within the newest 300 events)' : ''
  for (const s of i.stages ?? []) tl.push({ t: s.start, kind: 'correlation', text: `Stage "${pretty(s.stage)}" begins: ${s.basis}` })
  if (ev.length) {
    tl.push({ t: ev[0].t, kind: 'firewall', text: `First firewall threat event${capped}: ${ev[0].name} (${ev[0].severity}, action ${ev[0].action})` })
    const seen = new Set([ev[0].action])
    for (const e of ev) if (!seen.has(e.action)) { seen.add(e.action); tl.push({ t: e.t, kind: 'firewall', text: `First event with action ${e.action}: ${e.name} (${e.severity})` }) }
    const last = ev[ev.length - 1]
    if (last.t !== ev[0].t) tl.push({ t: last.t, kind: 'firewall', text: `Latest firewall threat event${capped}: ${last.name} (${last.severity}, action ${last.action})` })
  }
  const peak = [...(i.hourly ?? [])].sort((a, b) => b.threats - a.threats)[0]
  if (peak && peak.threats > 1 && (i.hourly?.length ?? 0) > 1) tl.push({ t: peak.t, kind: 'repeat', text: `Busiest hour: ${plural(peak.threats, 'threat event')} starting ${stamp(peak.t)}` })
  for (const d of i.detections) tl.push({ t: i.incident.first_seen, kind: 'detection', text: `Detection window opened: ${pretty(d.category)} (${d.severity}, detection score ${Math.round(d.risk_score)}, ${plural(d.observations, 'observation')})` })
  tl.push({ t: i.incident.last_seen, kind: 'summary', text: `Latest activity in this incident. ${o.label}.` })
  // dedupe identical detection rows that share the incident start time, keep order stable
  return tl.sort((a, b) => a.t - b.t)
}

// ---------------------------------------------------------------------------------------------------- the assessment
export function assess(i: AssessInput): Assessment {
  const outcome = outcomeOf(i), compromise = compromiseOf(outcome, i.analyst), severity = explainSeverity(i, outcome), confidence = confidenceOf(i)
  const secs = Math.max(0, i.incident.last_seen - i.incident.first_seen)
  const cats = [...new Set(i.detections.sort((a, b) => b.risk_score - a.risk_score).map((d) => ACTIVITY[d.category] ?? pretty(d.category)))]
  // one lead activity, then a count: a list of ten detection types is not a readable sentence
  const what = !cats.length ? 'suspicious activity' : cats.length === 1 ? cats[0] : `${cats[0]} (plus ${cats.length - 1} other detection type${cats.length === 2 ? '' : 's'})`
  const total = i.threat?.total ?? 0
  const where = i.targets.length ? ` against ${list(i.targets.map((t) => t.asset), 2)}` : ''
  const who = i.incident.key_type === 'src' ? ` from ${i.incident.key_value}` : ''
  const scale = total ? ` (${plural(total, 'firewall event')} over ${fmtDuration(secs)})` : ` (over ${fmtDuration(secs)})`
  const headline = `${PRIORITY[severity.final] ?? 'Unrated'} ${what} detected${where}${who}${scale}. ${outcome.state === 'blocked_or_reset' ? outcome.statement.split('. ')[0] + '. Successful exploitation has not been established by the available telemetry.' : outcome.statement}`.replace(/\.\./g, '.')
  const recs = recommend(i, outcome)
  return {
    headline, severity, outcome, compromise, confidence,
    duration: { seconds: secs, human: fmtDuration(secs), first: i.incident.first_seen, last: i.incident.last_seen },
    counts: { threat_events: total, signatures: i.signatures.length, targets: i.targets.length, detections: i.detections.length, sessions: i.threat?.sessions ?? null },
    mitre: mapMitre(i), timeline: timelineOf(i, outcome), recommendations: recs,
    missing_telemetry: missingTelemetry(i), next_action: recs.immediate[0] ?? recs.evidence_collection[0],
  }
}

// ---------------------------------------------------------------------------------------------------- adapter from the incident API rows
const num = (v: unknown) => { const n = Number(v); return Number.isFinite(n) ? n : 0 }
/** Rows as returned by the incident endpoint -> the pure assessment input. `returned` is an exact aggregate over all of the incident's threat events (not the 300-row sample). */
export function inputFromIncident(o: {
  inc: Record<string, any>; detections: Record<string, any>[]; threat: Record<string, any> | null; hourly?: { t: number; threats: number }[]; returned?: { sessions?: number; bytes?: number } | null
  stages?: AssessInput['stages']; analyst?: AssessInput['analyst']; traffic?: AssessInput['traffic']
}): AssessInput {
  const th = o.threat?.available ? o.threat : null
  const evs: any[] = th?.events ?? []
  const dirs = new Map<string, number>(); for (const e of evs) dirs.set(e.direction, (dirs.get(e.direction) ?? 0) + 1)
  const direction = [...dirs.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? o.detections.map((d) => d.observed?.direction).find(Boolean) ?? 'unknown'
  const actions = (th?.actions ?? []).map((a: any) => ({ action: String(a.action), interpretation: String(a.interpretation), n: num(a.n) }))
  return {
    incident: { id: String(o.inc.id), key_type: String(o.inc.key_type), key_value: String(o.inc.key_value), severity: String(o.inc.severity), original_severity: String(o.inc.original_severity ?? ''), risk_score: num(o.inc.risk_score), first_seen: num(o.inc.first_seen), last_seen: num(o.inc.last_seen) },
    detections: o.detections.map((d) => ({ category: String(d.category), severity: String(d.severity), original_severity: String(d.original_severity ?? ''), risk_score: num(d.risk_score), observations: num(d.observations), severity_reason: d.score_components?.severity_reason,
      signals: Object.entries<any>(d.score_components?.components ?? {}).filter(([, c]) => c?.present).map(([k]) => k) })),
    actions,
    signatures: (th?.signatures ?? []).map((s: any) => ({ id: s.threat_id != null ? num(s.threat_id) : null, name: String(s.name ?? ''), family: String(s.family ?? 'other'), severity: String(s.severity ?? ''), n: num(s.n), actions: s.actions ?? [] })),
    targets: (th?.targets ?? []).map((t: any) => ({ asset: String(t.asset), n: num(t.n) })),
    ports: [...new Set<number>((th?.applications ?? []).map((a: any) => num(a.dst_port)).filter((p: number) => p > 0))], applications: [...new Set<string>((th?.applications ?? []).map((a: any) => String(a.application)).filter(Boolean))],
    threat: th ? { total: sum(actions.map((a: { n: number }) => a.n)), sessions: o.returned?.sessions, bytes_returned: o.returned?.bytes } : null,
    traffic: o.traffic ?? null,
    events: evs.map((e) => ({ t: num(e.t), action: String(e.action), interpretation: String(e.interpretation), severity: String(e.severity), name: String(e.threat_name ?? '') })),
    hourly: o.hourly, stages: o.stages, direction, analyst: o.analyst,
  }
}
