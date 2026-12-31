import test from 'node:test'
import assert from 'node:assert/strict'
import { assess, sigLabel, confidenceOf, explainSeverity, fmtDuration, mapMitre, outcomeOf, compromiseOf, missingTelemetry, type AssessInput } from './assess.ts'

const T0 = 1_791_000_000
const base = (over: Partial<AssessInput> = {}): AssessInput => ({
  incident: { id: 'inc1', key_type: 'src', key_value: '45.153.34.18', severity: 'high', original_severity: 'critical', risk_score: 84.4, first_seen: T0, last_seen: T0 + 3_960 },
  detections: [{ category: 'critical_exploit_attempt', severity: 'high', original_severity: 'critical', risk_score: 84, observations: 16, severity_reason: 'capped at high: nothing shows the attempt got through', signals: ['rule', 'firewall'] }],
  actions: [{ action: 'reset-server', interpretation: 'connection_reset', n: 28 }],
  signatures: [{ id: 95097, name: 'Apache Log4j Remote Code Execution Vulnerability(CVE-2021-44228)', family: 'rce', severity: 'critical', n: 20, actions: ['reset-server'] }, { id: 1, name: 'TOTOLINK Command Injection Vulnerability(95097)', family: 'command_injection', severity: 'critical', n: 8 }],
  targets: [{ asset: '10.40.102.104', ports: [80], applications: ['web-browsing'], n: 28 }],
  threat: { total: 28, first: T0, last: T0 + 3_960, sessions: 28, bytes_returned: 300 }, direction: 'inbound', ...over,
})

test('durations are computed from timestamps and never mislabelled', () => {
  assert.equal(fmtDuration(300), '5 min')
  assert.equal(fmtDuration(3_600), '1 h')
  assert.equal(fmtDuration(3_960), '1 h 6 min')
  assert.equal(fmtDuration(45), '45 s')
  assert.equal(fmtDuration(0), 'a single instant')
  assert.equal(fmtDuration(90_000), '1 d 1 h')
  assert.equal(fmtDuration(-5), 'a single instant')
  assert.equal(fmtDuration(NaN), 'a single instant')
  const a = assess(base())
  assert.equal(a.duration.seconds, 3_960); assert.equal(a.duration.human, '1 h 6 min')
  assert.doesNotMatch(a.headline, /300 seconds/)
})

test('reset-server is reported as a firewall action, not as proof the attack failed', () => {
  const a = assess(base())
  assert.equal(a.outcome.state, 'blocked_or_reset')
  assert.match(a.headline, /^High-priority/)
  assert.match(a.headline, /The firewall reports reset-server actions\. Successful exploitation has not been established by the available telemetry\./)
  assert.doesNotMatch(a.headline + a.outcome.statement, /did not succeed|was prevented|unsuccessful|attack failed/i)
  assert.match(a.outcome.statement, /does not by itself prove the attempt failed/)
  assert.equal(a.compromise.status, 'unverified')
})

test('severity, risk, vendor severity, outcome and compromise stay separate', () => {
  const a = assess(base())
  assert.equal(a.severity.final, 'high'); assert.equal(a.severity.original_firewall, 'critical'); assert.equal(a.severity.risk_score, 84); assert.equal(a.severity.differs, true)
  assert.match(a.severity.explanation, /rated the signature critical; the final severity is high/)
  assert.match(a.severity.explanation, /not a claim that the attack failed/)
  assert.match(a.severity.explanation, /original critical rating is kept/)
  // blocking does not downgrade when the vendor rating equals the final one
  const same = explainSeverity(base({ incident: { ...base().incident, severity: 'critical' } }), outcomeOf(base()))
  assert.equal(same.differs, false); assert.match(same.explanation, /matches the firewall's own critical rating/)
  const raised = explainSeverity(base({ incident: { ...base().incident, severity: 'critical', original_severity: 'medium' } }), outcomeOf(base()))
  assert.match(raised.explanation, /correlated evidence/)
  const behavioural = explainSeverity(base({ incident: { ...base().incident, original_severity: '' }, detections: [{ category: 'port_scan', severity: 'medium', risk_score: 55, observations: 3 }] }), outcomeOf(base()))
  assert.equal(behavioural.original_firewall, null); assert.match(behavioural.explanation, /behavioural detection/)
})

test('many matching signatures are never turned into a confirmed compromise', () => {
  const many = base({ actions: [{ action: 'alert', interpretation: 'detected_not_blocked', n: 500 }], threat: { total: 500, sessions: 500, bytes_returned: 0 }, signatures: Array.from({ length: 12 }, (_, k) => ({ name: `Sig ${k}`, family: 'rce', severity: 'critical', n: 40 })) })
  const a = assess(many)
  assert.equal(a.compromise.status, 'unverified'); assert.notEqual(a.outcome.state, 'possible_exploitation')
  assert.equal(a.outcome.state, 'attempt_observed'); assert.equal(a.outcome.not_blocked_events, 500)
  assert.match(a.outcome.statement, /without blocking/); assert.match(a.recommendations.immediate.join(' '), /logged without a reset/)
})

test('only a server response or an analyst decision changes the compromise status', () => {
  const resp = assess(base({ actions: [{ action: 'alert', interpretation: 'detected_not_blocked', n: 3 }], detections: [{ category: 'exploit_possible_response', severity: 'high', risk_score: 80, observations: 3, signals: ['rule'] }] }))
  assert.equal(resp.outcome.state, 'possible_exploitation'); assert.equal(resp.compromise.status, 'suspected'); assert.match(resp.outcome.statement, /does not prove the exploit worked/)
  const confirmed = compromiseOf(outcomeOf(base()), { confirmed_attack: true })
  assert.equal(confirmed.status, 'confirmed_by_analyst'); assert.match(confirmed.statement, /human conclusion/)
  assert.equal(compromiseOf(outcomeOf(base()), { suspicious: true }).status, 'suspected')
  assert.equal(compromiseOf(outcomeOf(base()), {}).status, 'unverified')
})

test('byte counts alone are not described as evidence of exploitation', () => {
  const a = assess(base({ threat: { total: 28, sessions: 28, bytes_returned: 9_999_999 } }))
  assert.equal(a.outcome.state, 'blocked_or_reset'); assert.equal(a.compromise.status, 'unverified')
  assert.doesNotMatch(JSON.stringify(a.outcome), /9,?999,?999/)
})

test('no threat events, or actions that cannot be interpreted, are stated rather than guessed', () => {
  const none = outcomeOf(base({ actions: [], threat: null }))
  assert.equal(none.state, 'attempt_observed'); assert.match(none.statement, /No firewall threat signature matched/)
  const unk = outcomeOf(base({ actions: [{ action: 'weird', interpretation: 'unknown', n: 4 }] }))
  assert.equal(unk.state, 'inconclusive'); assert.match(unk.statement, /cannot be judged/)
  const mixed = outcomeOf(base({ actions: [{ action: 'alert', interpretation: 'detected_not_blocked', n: 2 }, { action: 'reset-server', interpretation: 'connection_reset', n: 8 }] }))
  assert.equal(mixed.state, 'attempt_observed'); assert.equal(mixed.not_blocked_events, 2); assert.equal(mixed.reset_events, 8)
})

test('MITRE mapping comes only from the signature family or the detection rule, as attempts, with a confidence and a reason', () => {
  const m = mapMitre(base())
  assert.deepEqual(m.map((x) => x.technique_id), ['T1190'])
  assert.equal(m[0].confidence, 'high'); assert.equal(m[0].tactic_id, 'TA0001'); assert.equal(m[0].evidenced_as, 'attempt'); assert.ok(m[0].basis.length > 20)
  assert.equal(mapMitre(base({ direction: 'outbound' }))[0].confidence, 'medium')
  // execution (T1059) is never mapped from a signature: it needs host evidence
  assert.ok(!mapMitre(base()).some((x) => x.technique_id.startsWith('T1059')))
  const scan = mapMitre(base({ signatures: [], detections: [{ category: 'slow_horizontal_scan', severity: 'medium', risk_score: 50, observations: 9 }, { category: 'repeated_service_access_attempts', severity: 'medium', risk_score: 40, observations: 5 }] }))
  assert.deepEqual(scan.map((x) => x.technique_id).sort(), ['T1595', 'T1595.001'])
  assert.ok(!scan.some((x) => x.technique_id === 'T1110'))
  assert.deepEqual(mapMitre(base({ signatures: [], detections: [{ category: 'new_external_destinations', severity: 'low', risk_score: 20, observations: 1 }] })), [])
  assert.deepEqual(mapMitre(base({ signatures: [{ name: 'Unknown thing', family: 'other', severity: 'low', n: 1 }], detections: [] })), [])
})

test('recommendations are specific to the event and grouped into the five categories', () => {
  const r = assess(base()).recommendations
  assert.deepEqual(Object.keys(r), ['immediate', 'evidence_collection', 'containment', 'remediation', 'validation'])
  for (const k of Object.keys(r) as (keyof typeof r)[]) assert.ok(r[k].length > 0, k)
  const all = JSON.stringify(r)
  assert.match(all, /10\.40\.102\.104/); assert.match(all, /CVE-2021-44228/); assert.match(all, /port 80/); assert.match(all, /Log4j/)
  assert.match(r.containment.join(' '), /never changes the firewall/)
  assert.match(r.evidence_collection.join(' '), /web or application server access logs/)
  assert.match(all, /2026-/)
})

test('missing telemetry is listed as Not available and tailored to the event', () => {
  const m = missingTelemetry(base())
  const generated = missingTelemetry(base()); assert.ok(generated.filter((x) => !x.includes('Whether')).every((x) => /: Not available$/.test(x)), 'every generated item ends with "Not available"')
  assert.match(m.join(' '), /HTTP request path, method, headers and status code: Not available/)
  assert.match(m.join(' '), /Host or endpoint events/)
  assert.ok(!missingTelemetry(base({ signatures: [], detections: [{ category: 'port_scan', severity: 'low', risk_score: 20, observations: 1 }], targets: [] })).join(' ').includes('HTTP request path'))
  assert.match(missingTelemetry(base({ detections: [{ category: 'repeated_service_access_attempts', severity: 'low', risk_score: 20, observations: 1 }] })).join(' '), /Authentication events/)
  assert.ok(missingTelemetry(base(), ['Whether any exploit succeeded']).includes('Whether any exploit succeeded'))
})

test('detection confidence counts independent signals and says it is not about success', () => {
  assert.equal(confidenceOf(base()).level, 'medium')
  assert.equal(confidenceOf(base({ detections: [{ category: 'x', severity: 'high', risk_score: 80, observations: 1, signals: ['rule', 'firewall', 'ml'] }] })).level, 'high')
  assert.equal(confidenceOf(base({ detections: [{ category: 'x', severity: 'low', risk_score: 20, observations: 1, signals: ['statistical'] }], threat: null })).level, 'low')
  assert.match(confidenceOf(base()).reason, /not that it succeeded/)
})

test('timeline is chronological and honest about its limits', () => {
  const a = assess(base({ events: [{ t: T0 + 100, action: 'reset-server', interpretation: 'connection_reset', severity: 'critical', name: 'A' }, { t: T0, action: 'alert', interpretation: 'detected_not_blocked', severity: 'high', name: 'B' }, { t: T0 + 3_900, action: 'reset-server', interpretation: 'connection_reset', severity: 'critical', name: 'C' }], hourly: [{ t: T0, threats: 20 }, { t: T0 + 3_600, threats: 8 }], stages: [{ stage: 'reconnaissance', start: T0 - 500, end: T0, basis: '12 targets contacted' }] }))
  const ts = a.timeline.map((x) => x.t); assert.deepEqual(ts, [...ts].sort((x, y) => x - y))
  assert.match(a.timeline.map((x) => x.text).join('|'), /First firewall threat event.*B/); assert.match(a.timeline.map((x) => x.text).join('|'), /First event with action reset-server/); assert.match(a.timeline.map((x) => x.text).join('|'), /Busiest hour: 20 threat events/)
  const capped = assess(base({ events: Array.from({ length: 300 }, (_, k) => ({ t: T0 + k, action: 'alert', interpretation: 'detected_not_blocked', severity: 'high', name: 'N' })) }))
  assert.match(capped.timeline.map((x) => x.text).join('|'), /within the newest 300 events/)
})

test('behavioural incident with no threat events still produces a complete, honest assessment', () => {
  const a = assess(base({ incident: { ...base().incident, severity: 'medium', original_severity: '' }, detections: [{ category: 'port_scan', severity: 'medium', risk_score: 55, observations: 4, signals: ['rule', 'statistical'] }], actions: [], signatures: [], targets: [], threat: null }))
  assert.match(a.headline, /^Medium-priority port scanning detected from 45\.153\.34\.18/)
  assert.equal(a.outcome.state, 'attempt_observed'); assert.equal(a.counts.threat_events, 0); assert.equal(a.mitre[0].technique_id, 'T1595')
})

test('an incident with many detection categories gets a readable headline, not a list', () => {
  const cats = ['critical_exploit_attempt', 'allowed_then_blocked', 'slow_horizontal_scan', 'persistent_probing', 'repeated_rce_indicators']
  const a = assess(base({ detections: cats.map((c, k) => ({ category: c, severity: 'high', risk_score: 90 - k, observations: 3, signals: ['rule'] })) }))
  assert.match(a.headline, /^High-priority exploitation attempts \(plus 4 other detection types\) detected against 10\.40\.102\.104 from 45\.153\.34\.18/)
  assert.doesNotMatch(a.headline, /and \d+ more/)
  assert.match(assess(base({ detections: cats.slice(0, 2).map((c) => ({ category: c, severity: 'high', risk_score: 80, observations: 1, signals: ['rule'] })) })).headline, /\(plus 1 other detection type\) detected/)
})

test('a signature ID that is already part of the name is not printed twice', () => {
  assert.equal(sigLabel('Squid Overflow Vulnerability(35374)', 35374), 'Squid Overflow Vulnerability(35374)')
  assert.equal(sigLabel('Some Signature', 35374), 'Some Signature (ID 35374)')
  assert.equal(sigLabel('Some Signature', null), 'Some Signature')
  assert.equal(sigLabel('Name(1)', 12), 'Name(1) (ID 12)')
})

test('the severity note explains why the incident score can exceed the top detection score, and labels the engine note as the detection\'s', () => {
  const two = base({ incident: { ...base().incident, risk_score: 94.4 }, detections: [{ category: 'critical_exploit_attempt', severity: 'high', original_severity: 'critical', risk_score: 84, observations: 4, severity_reason: 'risk 84 falls in the high band', signals: ['rule'] }, { category: 'persistent_probing', severity: 'medium', risk_score: 60, observations: 2, signals: ['rule'] }] })
  const e = explainSeverity(two, outcomeOf(two)).explanation
  assert.match(e, /Highest-risk detection \(critical exploit attempt\): risk 84 falls in the high band/)
  assert.match(e, /incident score \(94\) is higher than that detection's own score \(84\) because each additional correlated category adds 5 points/)
  assert.match(e, /never changes what the firewall did/)
  // a single detection, or equal scores, adds no such sentence
  assert.doesNotMatch(explainSeverity(base(), outcomeOf(base())).explanation, /incident score/)
})
