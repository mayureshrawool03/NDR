import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildDetectionAlert, successAssessment } from './alertText.ts'
import { buildTiPayload, renderTiSlack, renderTiText } from './render.ts'

const d = (o: object = {}) => ({ id: 7, rule: 'ioc_ip_match', severity: 'critical', confidence: 'exact_indicator', host_ip: '10.1.1.10', host_name: null, host_env: 'production', peer_ip: '45.115.124.42', dst_port: 443, protocol: 'tcp', direction: 'outbound', action: 'allowed', indicator: '45.115.124.42', events: 4, first_seen: 1_790_000_000, last_seen: 1_790_000_300,
  evidence: { observed: { allowed_sessions: 4, denied_sessions: 0, bytes_sent: 1200, bytes_received: 3400, firewall_threat_events: { names: ['<!channel> evil sig'] } }, severity_basis: '4 allowed outbound session(s) to a listed address: the host reached it', limitations: ['Firewall logs show the session, not its content.'] }, ...o })
const mk = (x: any = {}) => buildDetectionAlert({ d: d(x.d), host: 'host' in x ? x.host : { name: 'pay-app-1', hostname: 'pay-app-1.example', env: 'production', criticality: 'critical', role: 'app', public_ips: [], private_ips: ['10.1.1.10'] }, others: x.others ?? [], reputation: x.reputation, indicator: { classification: 'cyberstrikeai-c2', review_status: 'pending', sources: ['CSIRT-FIN-261830103401-ADD1'] }, link: 'https://ndr.example/ti/matches' })

test('the alert follows the analyst template and states only what is known', () => {
  const a = mk(); assert.equal(a.severity, 'critical'); assert.match(a.category, /listed by a CSIRT-Fin advisory/)
  assert.ok(a.source.some((x) => x.startsWith('Destination IP: 45.115.124.42'))); assert.ok(a.source.some((x) => /CSIRT-Fin ADD\.1/.test(x))); assert.ok(a.source.some((x) => /nobody has reviewed/.test(x))); assert.ok(a.source.some((x) => /Ownership: not used/.test(x)))
  assert.ok(a.target.includes('Hostname: pay-app-1 (pay-app-1.example)')); assert.ok(a.target.some((x) => /Criticality: Critical/.test(x))); assert.ok(a.target.includes('Destination port: 443'))
  assert.ok(a.details.some((x) => /^Attack success assessment: Not established/.test(x))); assert.ok(a.details.some((x) => /inferred, not established/.test(x))); assert.ok(a.details.some((x) => /None observed in the last 24 hours/.test(x)))
  assert.ok(a.investigation.limits.some((x) => /Host or endpoint events/.test(x))); assert.ok(a.investigation.mitigate.join(' ').match(/firewall-team decision|Block Safety/))
})
test('an unknown host is shown as Unknown, never named', () => {
  const a = mk({ host: null }); assert.ok(a.target.some((x) => x.startsWith('Hostname: Unknown'))); assert.ok(a.target.some((x) => /Environment: Unknown/.test(x)))
})
test('other hosts that touched the same peer are listed', () => {
  assert.ok(mk({ others: [{ host_ip: '10.1.1.11', name: 'web-1' }, { host_ip: '10.1.1.12', name: null }] }).details.some((x) => /web-1 \(10\.1\.1\.11\), 10\.1\.1\.12/.test(x)))
})
test('success wording follows the firewall action and never claims compromise or safety', () => {
  assert.match(successAssessment({ action: 'denied', direction: 'inbound' }).text, /Whether anything was exchanged/); assert.equal(successAssessment({ action: 'allowed' }).value, 'not established'); assert.doesNotMatch(successAssessment({ action: 'allowed' }).text, /compromis|succeeded/i)
})
test('the Slack alert has the template sections, escapes everything and masks nothing it should not claim', () => {
  const p = buildTiPayload({ event: 'ioc_match', severity: 'critical', title: 't', summary: 's', facts: [], link: 'https://ndr.example/ti/matches', advisories: ['CSIRT-FIN-261830103401'], alert: mk() } as any, 1_790_000_400)
  const s = JSON.stringify(renderTiSlack(p))
  for (const h of ['NDR SECURITY ALERT', 'ATTACK SOURCE', 'TARGET SERVER', 'ATTACK DETAILS', 'Recommended investigation', 'Recommended mitigation', 'Limitations and missing telemetry', 'Timeline \\(IST\\)']) assert.match(s, new RegExp(h))
  assert.doesNotMatch(s, /<!channel>/); assert.match(s, /&lt;!channel&gt;/); assert.match(s, /Open in the NDR/); assert.match(s, /nothing is changed automatically/)
  assert.match(renderTiText(p), /ATTACK SOURCE/)
  const blocks = (renderTiSlack(p) as any).blocks; assert.ok(blocks.every((b: any) => !b.text?.text || b.text.text.length <= 3000))
})

import { buildHostAlert } from './alertText.ts'
test('a HIGH RISK host alert uses the template and does not claim a compromise; a verdict says who established it', () => {
  const f = [{ id: 1, rule: 'ioc_ip_match', severity: 'critical', indicator: '45.115.124.42', peer_ip: '45.115.124.42', direction: 'outbound', action: 'allowed', events: 4, first_seen: 1_790_000_000, last_seen: 1_790_000_300 }]
  const a = buildHostAlert({ ip: '10.1.1.10', host: null, classification: { level: 'HIGH_RISK', label: 'High risk', meaning: 'Multiple indicators suggest a possible compromise.', evidence: ['Why: 1 critical finding(s).'] }, findings: f, link: 'https://ndr/x' })
  assert.equal(a.category, 'Host classified HIGH RISK'); assert.ok(a.target.some((x) => /Hostname: Unknown/.test(x))); assert.ok(a.details.some((x) => /^Attack success assessment: Not established/.test(x))); assert.ok(a.source.some((x) => /45\.115\.124\.42/.test(x)))
  const v = buildHostAlert({ ip: '10.1.1.10', host: null, classification: { level: 'CONFIRMED_COMPROMISE', label: 'Confirmed compromise', meaning: 'x', evidence: ['v'], analyst: { by: 'rick', at: 1, basis: 'web shell found by the server team' } }, findings: f, link: 'https://ndr/x' })
  assert.equal(v.severity, 'critical'); assert.ok(v.details.some((x) => /Established by an analyst\. rick/.test(x)))
})

// ---- the AI INVESTIGATION header tells the truth about the AI analysis
import { aiHeader } from './alertText.ts'
const analysis = { summary: 'Heavy outbound transfer to one public resolver address.', hypotheses: [{ statement: 'A scheduled backup could explain the volume.', based_on: ['E2'], confidence: 'low' as const }, { statement: 'Ungrounded guess <!channel>', based_on: [], confidence: 'low' as const }], recommended_checks: ['Ask the host owner about jobs at 10:30 IST.'], suggested_hunts: [], gaps: ['The firewall does not show what was sent.'] }
test('without AI the header says the alert is deterministic and never claims AI is "not configured here"', () => {
  const h = mk().investigation.head
  assert.match(h, /^INVESTIGATION \(deterministic; AI analysis is not performed on threat-intelligence findings/); assert.doesNotMatch(h, /not configured here/)
})
test('each AI state has its own honest header', () => {
  const head = (ai: any) => buildDetectionAlert({ ...(mk() as any), d: d(), host: null, others: [], reputation: undefined, indicator: null, link: 'x', ai }).investigation.head
  assert.match(head({ status: 'pending' }), /AI analysis pending; .*complete without it/)
  assert.match(head({ status: 'unavailable' }), /AI analysis unavailable/); assert.match(head({ status: 'failed' }), /AI analysis unavailable/)
  assert.match(head({ status: 'not_configured' }), /AI analysis is not configured/); assert.match(head({ status: 'none' }), /not requested for this severity/)
  assert.match(head({ status: 'completed', model: 'llama3', analysis }), /AI INVESTIGATION \(advisory, from llama3: hypotheses and checks, not evidence/)
})
test('a completed AI analysis is attached, labelled as not evidence, and escaped in Slack and text', () => {
  const a = buildDetectionAlert({ d: d(), host: null, others: [], reputation: undefined, indicator: null, link: 'x', ai: { status: 'completed', model: 'llama3', analysis }, followup: true })
  assert.ok(a.investigation.ai); assert.equal(a.investigation.ai!.hypotheses.length, 2); assert.match(a.investigation.ai!.hypotheses[0], /confidence low; based on E2/); assert.match(a.investigation.ai!.hypotheses[1], /not tied to a specific evidence line/)
  assert.match(a.severity_note, /follow-up: AI analysis added/)
  const p = buildTiPayload({ event: 'ioc_match', severity: 'critical', title: 't', summary: 's', facts: [], link: 'https://ndr.example/x', advisories: [], alert: a } as any, 1_790_000_400)
  const slack = renderTiSlack(p) as any, s = JSON.stringify(slack)
  assert.match(s, /AI analysis/); assert.match(s, /Hypotheses, not evidence/); assert.match(s, /Suggested checks/); assert.doesNotMatch(s, /<!channel>/); assert.match(s, /&lt;!channel&gt;/)
  assert.ok(slack.blocks.every((b: any) => !b.text?.text || b.text.text.length <= 3000))
  const t = renderTiText(p); assert.match(t, /AI ANALYSIS \(advisory; hypotheses, not evidence\)/); assert.match(t, /suggested check: Ask the host owner/)
})
test('an alert without an AI analysis has no AI section', () => {
  const p = buildTiPayload({ event: 'ioc_match', severity: 'critical', title: 't', summary: 's', facts: [], link: 'https://ndr.example/x', advisories: [], alert: mk() } as any, 1_790_000_400)
  assert.doesNotMatch(JSON.stringify(renderTiSlack(p)), /AI analysis\*/); assert.doesNotMatch(renderTiText(p), /AI ANALYSIS/)
})
test('the aiHeader helper words a host alert honestly', () => {
  assert.match(aiHeader(undefined, 'deterministic classification', 'host classifications').head, /^INVESTIGATION \(deterministic; AI analysis is not performed on host classifications/)
})
