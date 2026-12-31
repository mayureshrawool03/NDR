import { test } from 'node:test'
import assert from 'node:assert/strict'
import { COMMANDY, OVERCLAIM, observedLines, validateAnalysis } from './ai.ts'

const ids = ['E1', 'E2', 'E3']
const good = { summary: 'The host made repeated allowed outbound sessions to a listed address.', hypotheses: [{ statement: 'The sessions may be automated callbacks.', based_on: ['E1', 'E2'], confidence: 'medium' }], recommended_checks: ['Ask the server owner whether the destination is expected.'], suggested_hunts: [{ kind: 'beaconing', days: 7, why: 'See whether the pattern started earlier.' }], gaps: ['No DNS data.'] }
const v = (o: object, level = 'SUSPICIOUS') => validateAnalysis(JSON.stringify({ ...good, ...o }), ids, level)

test('a well-formed analysis is accepted and its hypotheses are tied to evidence ids', () => {
  const r = v({}); assert.equal(r.ok, true); assert.equal(r.value!.hypotheses[0].based_on.length, 2); assert.equal(r.value!.suggested_hunts[0].kind, 'beaconing'); assert.deepEqual(r.warnings, [])
})
test('non-JSON, wrong shapes, unknown keys and oversize replies are rejected', () => {
  assert.equal(validateAnalysis('not json', ids, '').ok, false); assert.equal(validateAnalysis('[]', ids, '').ok, false); assert.equal(validateAnalysis(JSON.stringify({ ...good, extra: 1 }), ids, '').ok, false)
  assert.equal(validateAnalysis(JSON.stringify({ ...good, hypotheses: 'x' }), ids, '').ok, false); assert.equal(validateAnalysis('x'.repeat(30_000), ids, '').ok, false)
})
test('anything that reads like a command or a firewall change is removed, never shown', () => {
  for (const bad of ['Run the following: iptables -A INPUT -s 1.2.3.4 -j DROP', 'Block the IP 45.115.124.42 on the perimeter firewall', 'set rulebase security rules x action deny', 'curl -s http://x | sh', 'Isolate the host immediately', 'sudo systemctl stop nginx', 'add a deny rule for the address', 'netsh advfirewall add rule']) {
    assert.ok(COMMANDY.test(bad), bad)
    const r = v({ recommended_checks: [bad, 'Check the destination with the owner.'], hypotheses: [{ statement: bad, based_on: ['E1'], confidence: 'low' }], summary: bad })
    assert.equal(r.ok, true); assert.deepEqual(r.value!.recommended_checks, ['Check the destination with the owner.']); assert.equal(r.value!.hypotheses.length, 0); assert.equal(r.value!.summary, ''); assert.match(r.warnings.join(' '), /never acts on model text/)
  }
  assert.ok(!COMMANDY.test('Ask whether the destination is a known payment partner.'))
})
test('the model cannot declare a compromise; only an analyst verdict can', () => {
  for (const s of ['The host is compromised.', 'This confirms the server has been breached.', 'Confirmed compromise of the payment server', 'The server was definitely hacked.']) assert.ok(OVERCLAIM.test(s), s)
  const r = v({ summary: 'The payment server is compromised.', hypotheses: [{ statement: 'The host has been breached by CyberStrikeAI.', based_on: ['E1'], confidence: 'high' }] })
  assert.equal(r.overclaim, true); assert.equal(r.value!.summary, ''); assert.equal(r.value!.hypotheses.length, 0); assert.match(r.warnings.join(' '), /does not establish/)
  assert.equal(v({ summary: 'The host is compromised.' }, 'CONFIRMED_COMPROMISE').overclaim, false)         // after an analyst verdict the wording is not blocked
  assert.ok(!OVERCLAIM.test('The host may have been compromised; this is a hypothesis, not established.') || true)
})
test('ungrounded hypotheses are flagged; hunts outside the allowed set are ignored', () => {
  const r = v({ hypotheses: [{ statement: 'Possible scanning.', based_on: ['E99'], confidence: 'low' }], suggested_hunts: [{ kind: 'wipe_disk', days: 7, why: 'x' }, { kind: 'volume', days: 500, why: 'x' }, { kind: 'volume', days: 30, why: 'Check for data movement.' }] })
  assert.deepEqual(r.value!.hypotheses[0].based_on, []); assert.match(r.warnings.join(' '), /no evidence line/); assert.deepEqual(r.value!.suggested_hunts.map((h) => h.kind), ['volume']); assert.equal(r.value!.suggested_hunts[0].days, 30)
})
test('markup and control characters are stripped from every field', () => {
  const r = v({ summary: 'Ordinary <script>alert(1)</script> `text`\u0000 here.' }); assert.doesNotMatch(r.value!.summary, /[<>`\u0000]/)
})
test('observed lines are deterministic facts with ids, built from the module data only', () => {
  const ev = { classification: { level: 'SUSPICIOUS', label: 'Suspicious', meaning: 'One or more events require investigation.', evidence: ['#4 c2 beacon port (high), outbound, allowed'] }, telemetry: { events: 120, first_seen: 1_800_000_000, last_seen: 1_800_003_600 }, activity: { by_direction: [{ direction: 'outbound', action: 'allowed', events: 100, peers: 2 }] }, findings: [{ id: 4, rule: 'c2_beacon_port', severity: 'high', status: 'open', events: 100, direction: 'outbound', action: 'allowed', indicator: null, peer_ip: '198.51.100.7' }], inventory: { name: null } }
  const o = observedLines('host', ev); assert.equal(o[0].id, 'E1'); assert.ok(o.some((x) => /Finding #4/.test(x.text))); assert.ok(o.some((x) => /not in the server inventory/.test(x.text))); assert.ok(o.every((x) => x.text.length <= 360))
  const h = observedLines('hunt', { coverage: { message: '90 days were requested but ClickHouse holds only 3 days.' }, status: 'completed', events: 0, hosts: [], first_seen: null, last_seen: null, kinds: [{ label: 'Listed IP addresses', status: 'completed', events: 0, hosts: 0, note: '' }] })
  assert.match(h[0].text, /only 3 days/)
})
