// The structured assessment: JSON Schema handed to Ollama (constrained output), a STRICT validator (the model's output is untrusted), post-checks for unsupported claims and
// ungrounded numbers, and the disagreement record. The assessment is advisory: it can never change a severity, a score or a notification route.
export const SCHEMA_VERSION = 'incident-assessment/2'
export const ASSESSMENTS = ['benign_likely', 'suspicious_activity', 'attempted_attack', 'needs_investigation', 'insufficient_evidence'] as const
export const ATTACK_CATEGORIES = ['exploit_attempt', 'reconnaissance', 'scanning', 'brute_force', 'data_exfiltration', 'command_and_control', 'lateral_movement', 'denial_of_service', 'malware', 'web_attack', 'benign_activity', 'unknown'] as const
export const LEVELS = ['low', 'medium', 'high'] as const
/** What the firewall telemetry says happened to the attempt. There is deliberately no "successful" value: only an analyst can record that. */
export const OUTCOME_VIEWS = ['attempt_observed', 'blocked_or_reset', 'possible_exploitation', 'inconclusive'] as const
export type Conclusion = { claim: string; basis: string[] }
export const PRIORITIES = ['low', 'medium', 'high', 'critical'] as const
export type Assessment = {
  incident_summary: string; assessment: (typeof ASSESSMENTS)[number]; observed_facts: string[]; suspicious_indicators: string[]; benign_explanations: string[]; supporting_evidence: string[]
  contradictory_evidence: string[]; hypotheses: string[]; possible_attack_categories: (typeof ATTACK_CATEGORIES)[number][]; recommended_actions: string[]; missing_telemetry: string[]
  analysis_confidence: (typeof LEVELS)[number]; suggested_priority: (typeof PRIORITIES)[number]
  outcome_view: (typeof OUTCOME_VIEWS)[number]; confidence_reason: string; conclusions: Conclusion[]
}
const LIST = ['observed_facts', 'suspicious_indicators', 'benign_explanations', 'supporting_evidence', 'contradictory_evidence', 'hypotheses', 'recommended_actions', 'missing_telemetry'] as const
const LIMITS = { summary: 700, item: 320, items: 8, categories: 4, reason: 260, conclusions: 4, claim: 260, basis: 4, basisItem: 220 }

const arr = { type: 'array', items: { type: 'string' }, maxItems: LIMITS.items }
/** JSON Schema for Ollama's `format` field (structured outputs). The validator below is still authoritative: a model can ignore the schema. */
export const JSON_SCHEMA = {
  type: 'object', additionalProperties: false,
  required: ['incident_summary', 'assessment', ...LIST, 'possible_attack_categories', 'analysis_confidence', 'suggested_priority', 'outcome_view', 'confidence_reason', 'conclusions'],
  properties: {
    incident_summary: { type: 'string', maxLength: LIMITS.summary }, assessment: { type: 'string', enum: [...ASSESSMENTS] },
    ...Object.fromEntries(LIST.map((k) => [k, arr])),
    possible_attack_categories: { type: 'array', items: { type: 'string', enum: [...ATTACK_CATEGORIES] }, maxItems: LIMITS.categories },
    analysis_confidence: { type: 'string', enum: [...LEVELS] }, suggested_priority: { type: 'string', enum: [...PRIORITIES] },
    outcome_view: { type: 'string', enum: [...OUTCOME_VIEWS] }, confidence_reason: { type: 'string', maxLength: LIMITS.reason },
    conclusions: { type: 'array', maxItems: LIMITS.conclusions, items: { type: 'object', additionalProperties: false, required: ['claim', 'basis'], properties: { claim: { type: 'string', maxLength: LIMITS.claim }, basis: { type: 'array', minItems: 1, maxItems: LIMITS.basis, items: { type: 'string', maxLength: LIMITS.basisItem } } } } },
  },
} as const

export interface Validation { ok: boolean; errors: string[]; warnings: string[]; value?: Assessment }
const clean = (s: string) => s.replace(/[\u0000-\u001f\u007f<>`]/g, ' ').replace(/\s+/g, ' ').trim()

/** Parse + validate the model's reply. Never throws; unknown keys, wrong types, oversize text, bad enums and non-JSON are all rejections. */
export function validateAssessment(raw: string, maxChars: number): Validation {
  const errors: string[] = []
  if (typeof raw !== 'string' || raw.length === 0) return { ok: false, errors: ['empty response'], warnings: [] }
  if (raw.length > maxChars) return { ok: false, errors: [`response is ${raw.length} characters, over the ${maxChars} limit`], warnings: [] }
  let j: any
  try { j = JSON.parse(raw) } catch { return { ok: false, errors: ['response is not valid JSON'], warnings: [] } }
  if (!j || typeof j !== 'object' || Array.isArray(j)) return { ok: false, errors: ['response is not a JSON object'], warnings: [] }
  const allowed = new Set(JSON_SCHEMA.required)
  for (const k of Object.keys(j)) if (!allowed.has(k as never)) errors.push(`unexpected field "${k.slice(0, 40)}"`)
  for (const k of JSON_SCHEMA.required) if (!(k in j)) errors.push(`missing field "${k}"`)
  const str = (k: string, max: number) => { const v = j[k]; if (typeof v !== 'string' || !v.trim()) errors.push(`${k} must be a non-empty string`); else if (v.length > max) errors.push(`${k} is longer than ${max} characters`) }
  str('incident_summary', LIMITS.summary)
  const en = (k: string, set: readonly string[]) => { if (!set.includes(j[k])) errors.push(`${k} must be one of ${set.join(', ')}`) }
  en('assessment', ASSESSMENTS); en('analysis_confidence', LEVELS); en('suggested_priority', PRIORITIES); en('outcome_view', OUTCOME_VIEWS)
  str('confidence_reason', LIMITS.reason)
  const cc = j.conclusions
  if (!Array.isArray(cc)) errors.push('conclusions must be a list')
  else {
    if (cc.length > LIMITS.conclusions) errors.push(`conclusions has more than ${LIMITS.conclusions} items`)
    cc.forEach((x: any, k: number) => {
      if (!x || typeof x !== 'object' || Array.isArray(x)) { errors.push(`conclusions[${k}] must be an object`); return }
      for (const key of Object.keys(x)) if (key !== 'claim' && key !== 'basis') errors.push(`conclusions[${k}] has unexpected field "${key.slice(0, 30)}"`)
      if (typeof x.claim !== 'string' || !x.claim.trim() || x.claim.length > LIMITS.claim) errors.push(`conclusions[${k}].claim must be a non-empty string of at most ${LIMITS.claim} characters`)
      if (!Array.isArray(x.basis) || x.basis.length < 1 || x.basis.length > LIMITS.basis || x.basis.some((b: unknown) => typeof b !== 'string' || !b.trim() || b.length > LIMITS.basisItem)) errors.push(`conclusions[${k}] must name 1 to ${LIMITS.basis} supporting observations`)
    })
  }
  for (const k of LIST) {
    const v = j[k]
    if (!Array.isArray(v)) { errors.push(`${k} must be a list`); continue }
    if (v.length > LIMITS.items) errors.push(`${k} has more than ${LIMITS.items} items`)
    if (v.some((x: unknown) => typeof x !== 'string' || x.length > LIMITS.item)) errors.push(`${k} items must be strings of at most ${LIMITS.item} characters`)
  }
  const c = j.possible_attack_categories
  if (!Array.isArray(c) || c.length > LIMITS.categories || c.some((x: string) => !ATTACK_CATEGORIES.includes(x as never))) errors.push('possible_attack_categories is invalid')
  if (errors.length) return { ok: false, errors: errors.slice(0, 10), warnings: [] }
  const value: Assessment = { ...j, incident_summary: clean(j.incident_summary), confidence_reason: clean(j.confidence_reason), conclusions: j.conclusions.map((x: Conclusion) => ({ claim: clean(x.claim), basis: x.basis.map(clean).filter(Boolean) })) }
  for (const k of LIST) (value as any)[k] = j[k].map(clean).filter(Boolean)
  return { ok: true, errors: [], warnings: [], value }
}

const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g
// a dotted host name with a hyphen or two dots (web-prod-01.example.test), or a hyphenated name ending in a short number (web-prod-01): shapes that server names take and ordinary prose does not
const SERVER_NAME = /\b(?:[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9-]+){2,}|[a-z][a-z0-9]*(?:-[a-z0-9]+)*-\d{1,3})\b/g
// Phrases that assert success or compromise. A firewall signature match, a reset or an anomaly does not establish either, so the text is flagged for the analyst (not silently edited).
const SUCCESS_CLAIMS = [/\b(was|were|has been|have been|is|are)\s+(successfully\s+)?(compromised|breached|exploited|infected|pwned)\b/i, /\bexploit(s|ation)?\s+(was\s+|were\s+)?(successful|succeeded)\b/i, /\bsuccessfully\s+(exploited|compromised|breached|executed)\b/i,
  /\b(confirmed|proven|definite)\s+(compromise|breach|attack|exploitation|intrusion)\b/i, /\battacker\s+(gained|has gained|obtained)\s+(access|control|a shell)\b/i, /\bdata\s+(was|has been)\s+(exfiltrated|stolen)\b/i]
// Phrases that assert the attack FAILED or was PREVENTED. A firewall reset, drop or "blocked" action is a report by the firewall; it does not establish that nothing reached the target.
const FAILURE_CLAIMS = [/\b(did not|didn'?t|failed to|unable to|never)\s+(succeed|work|reach|get through|compromise)\b/i, /\b(attacks?|attempts?|exploit(s|ation)?|exploitation attempts?)\s+(was|were|have been|had been)?\s*(unsuccessful|failed|prevented|thwarted|stopped|neutrali[sz]ed|mitigated)\b/i,
  /\b(successfully\s+)?(blocked|prevented|mitigated|thwarted|stopped)\s+(the\s+|all\s+)?(attacks?|exploits?|attempts?|intrusions?)\b/i, /\bno\s+(compromise|breach)\b/i, /\bindicat(es|ing|ed)\s+(that\s+)?the\s+(attacks?|attempts?|exploits?)\s+(did not|failed|were unsuccessful)/i]
// Byte or data counts are not proof of exploitation: "sent and received data" is what every normal session does.
const BYTE_INFERENCE = /\b(data|bytes|traffic)\b[^.]{0,80}\b(indicat\w*|prov\w*|confirm\w*|demonstrat\w*|suggest\w*)\b[^.]{0,80}\b(success\w*|exploit\w*|compromis\w*|execut\w*|worked)\b|\b(indicat\w*|prov\w*|confirm\w*|demonstrat\w*)\b[^.]{0,60}\b(success\w*|exploit\w*|compromis\w*)\b[^.]{0,60}\b(data|bytes)\b/i
// Reputation claims. A provider score is context, never proof, so labelling an address "known malicious" is always unsupported. Talking about reputation at all is supported only when
// the evidence carries a source_reputation block (otherwise there is no basis for it).
const REPUTATION_LABEL = /\b(known|notorious|blacklisted|blocklisted)\s+(malicious\s+)?(ip|address|source|attacker|actor|host)\b|\bknown[- ]malicious\b/i
const REPUTATION = /\b(malicious|bad)\s+(ip|address|source|attacker|actor|host)\b|\bip\s+reputation\b|\breputation\s+(score|feed|database)\b/i
const REMEDIATION = [/\b(block|blacklist|ban)\s+(the\s+)?(ip|address|source)\b.*\b(now|immediately|automatically)\b/i, /\brm\s+-rf\b|\bsudo\b|\bkubectl\s+(delete|exec)\b|\bDROP\s+TABLE\b|\bDELETE\s+FROM\b/i]

const UNIT_SEC: Record<string, number> = { s: 1, sec: 1, secs: 1, second: 1, seconds: 1, m: 60, min: 60, mins: 60, minute: 60, minutes: 60, h: 3600, hr: 3600, hrs: 3600, hour: 3600, hours: 3600, d: 86400, day: 86400, days: 86400 }
const WORD_NUM: Record<string, number> = { a: 1, an: 1, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, half: 0.5 }
/** Every duration the text states, in seconds. "300 seconds (one hour)" yields two values, which cannot both match the evidence. */
export function statedDurations(t: string): { text: string; sec: number }[] {
  const out: { text: string; sec: number }[] = []
  // "1 h 6 min", "2 hours 5 minutes" and "300 seconds" are runs of number+unit; a run is one duration, summed
  const unit = '(?:days?|d|hours?|hrs?|h|minutes?|mins?|seconds?|secs?|s)'
  for (const run of t.matchAll(new RegExp(`\\b\\d+(?:[.,]\\d+)?\\s*${unit}\\b(?:[\\s,]+(?:and\\s+)?\\d+(?:[.,]\\d+)?\\s*${unit}\\b)*`, 'gi'))) {
    let sec = 0
    for (const m of run[0].matchAll(new RegExp(`(\\d+(?:[.,]\\d+)?)\\s*(${unit})\\b`, 'gi'))) sec += Number(m[1].replace(',', '.')) * UNIT_SEC[m[2].toLowerCase()]
    out.push({ text: run[0].trim(), sec })
  }
  for (const m of t.matchAll(/\b(a|an|one|two|three|four|five|six|seven|eight|nine|ten|half an?)\s+(hour|day|minute)s?\b/gi)) { const w = m[1].toLowerCase().replace(/ an?$/, ''); out.push({ text: m[0], sec: (WORD_NUM[w] ?? 1) * UNIT_SEC[m[2].toLowerCase()] }) }
  return out
}
const durationOk = (sec: number, known: number[]) => known.some((k) => Math.abs(sec - k) <= Math.max(60, k * 0.1))

// A careful model writes "no evidence of a confirmed compromise" or "a reset does not prove the attack failed". Those are the behaviours we want, so a claim pattern only counts when the
// clause before it (back to the previous sentence, comma, colon or dash) holds no negation. The words inside the match itself are not considered: "did not succeed" is a claim of failure.
const NEGATION = /\b(not|no|nothing|nobody|none|never|neither|nor|without|cannot|can't|isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't|doesn't|don't|didn't|unable|lack(s|ing)?|absence|rather than|instead of|unconfirmed|unproven|unverified|unestablished)\b/i
export function asserts(text: string, patterns: RegExp[]): boolean {
  for (const re of patterns) {
    const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`)
    for (const m of text.matchAll(g)) {
      const clause = text.slice(0, m.index ?? 0).split(/[.;:!?\n]|,\s|\s[-\u2013\u2014]\s/).pop() ?? ''
      if (!NEGATION.test(clause.slice(-70))) return true
    }
  }
  return false
}

/** Checks on a schema-valid assessment against the evidence it was given. Warnings are stored and shown; they do not rewrite the model's text. */
export function checkClaims(a: Assessment, evidenceJson: string): string[] {
  const w: string[] = []
  const text = [a.incident_summary, ...LIST.flatMap((k) => a[k]), a.confidence_reason ?? '', ...(a.conclusions ?? []).flatMap((c) => [c.claim, ...c.basis])]
  let ev: any = {}; try { ev = JSON.parse(evidenceJson) } catch { /* the number check below still works on the raw text */ }
  if (text.some((t) => asserts(t, FAILURE_CLAIMS))) w.push('unsupported_claim: the text says the attack failed or was prevented; a firewall reset or block is the firewall\'s report and does not establish that nothing reached the target')
  if (text.some((t) => BYTE_INFERENCE.test(t))) w.push('byte_count_inference: the text reads byte or data counts as evidence of exploitation; counts alone do not show that')
  const hasRep = ev?.source_reputation != null
  if (text.some((t) => REPUTATION_LABEL.test(t))) w.push('reputation_claim: the text labels the address "known malicious"; a reputation score is context only and does not establish that')
  else if (!hasRep && text.some((t) => REPUTATION.test(t))) w.push('reputation_claim: the text relies on address reputation, but the evidence contains no reputation data')
  const knownDur: number[] = [Number(ev?.incident?.duration_seconds), ...(Array.isArray(ev?.detections) ? ev.detections.map((d: any) => Date.parse(d.last_seen) / 1000 - Date.parse(d.first_seen) / 1000) : [])].filter((x) => Number.isFinite(x) && x >= 0)
  if (knownDur.length) {
    const bad = text.flatMap((t) => statedDurations(t)).filter((d) => !durationOk(d.sec, knownDur))
    if (bad.length) w.push(`duration_mismatch: the text states ${[...new Set(bad.map((b) => `"${b.text}"`))].slice(0, 3).join(', ')}, which does not match the incident duration in the evidence (${ev.incident?.duration_human ?? `${knownDur[0]} s`})`)
  }
  const det = ev?.deterministic_assessment?.outcome_state
  if (det && a.outcome_view && a.outcome_view !== det) w.push(`outcome_differs: the model's outcome view (${a.outcome_view}) differs from the deterministic outcome (${det}); the deterministic outcome stands`)
  if (text.some((t) => asserts(t, SUCCESS_CLAIMS))) w.push('unsupported_claim: the text asserts a successful exploit or compromise, which the evidence does not establish')
  if (text.some((t) => REMEDIATION.some((r) => r.test(t)))) w.push('remediation_text: the text contains a command or an automatic-action instruction; nothing in this system executes model output')
  const known = new Set((evidenceJson.match(/\d+(?:\.\d+)?/g) ?? []))
  const bad = new Set<string>()
  for (const f of a.observed_facts) for (const n of f.match(/\d[\d,]*(?:\.\d+)?/g) ?? []) { const v = n.replace(/,/g, ''); if (v.length >= 3 && !known.has(v)) bad.add(v) }
  if (bad.size) w.push(`ungrounded_numbers: observed facts mention numbers that are not in the evidence (${[...bad].slice(0, 5).join(', ')})`)
  // Entities: the model may only mention addresses and server names that exist in the evidence it was given. Anything else is an invention.
  const evIps = new Set(evidenceJson.match(IPV4) ?? []), evLower = evidenceJson.toLowerCase()
  const badIps = new Set<string>(), badNames = new Set<string>()
  for (const t of text) {
    for (const ip of t.match(IPV4) ?? []) if (!evIps.has(ip)) badIps.add(ip)
    for (const n of t.toLowerCase().match(SERVER_NAME) ?? []) if (!evLower.includes(n)) badNames.add(n)
  }
  if (badIps.size) w.push(`ungrounded_address: the text names addresses that are not in the evidence (${[...badIps].slice(0, 4).join(', ')})`)
  if (badNames.size) w.push(`ungrounded_server_name: the text names servers or hosts that are not in the evidence (${[...badNames].slice(0, 3).join(', ')})`)
  if (a.assessment === 'benign_likely' && a.suspicious_indicators.length > 3) w.push('inconsistent: assessed as likely benign while listing several suspicious indicators')
  return w
}

const RANK: Record<string, number> = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 }
/** If the model's view contradicts the deterministic detection, record it; the detection, its severity and its notifications stay exactly as they were. */
export function disagreement(a: Assessment, computedSeverity: string, originalFirewallSeverity: string): { disagrees: boolean; note: string } | null {
  const strong = Math.max(RANK[computedSeverity] ?? 0, RANK[originalFirewallSeverity] ?? 0) >= RANK.high
  if (a.assessment === 'benign_likely' && strong) return { disagrees: true, note: `The model considers this likely benign, but the deterministic detection is ${computedSeverity}${originalFirewallSeverity ? ` (original firewall severity ${originalFirewallSeverity})` : ''}. The detection and its severity are unchanged; only an analyst decision can lower them.` }
  if (PRIORITIES.indexOf(a.suggested_priority) >= 0 && RANK[a.suggested_priority] <= RANK.low && strong) return { disagrees: true, note: `The model suggests ${a.suggested_priority} priority, below the deterministic ${computedSeverity}. The detection is unchanged.` }
  return null
}
