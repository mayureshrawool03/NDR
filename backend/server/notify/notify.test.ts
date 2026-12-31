import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, describe, it } from 'node:test'
import { buildPayload, renderSlack, renderTeams, renderText, slackEsc, testSummary, type AlertSummary } from './payload.ts'
import { DEFAULT_SETTINGS, backoffSec, channelsFor, maskSecrets, plan, shouldEscalate, validateSettings, type Channel } from './policy.ts'

// All fixtures here are SYNTHETIC test data. Nothing is read from or written to ClickHouse or PostgreSQL.
const ch = (id: string, over: Partial<Channel> = {}): Channel => ({ id, kind: id as Channel['kind'], name: id, enabled: true, configured: true, min_severity: 'high', ...over })
const alert = (over: Record<string, unknown> = {}) => ({ id: 'abc123abc123', severity: 'high', status: 'new', suppressed: false, first_seen: 1_000_000, ...over })
const NOW = 1_000_060
const sum = (over: Partial<AlertSummary> = {}): AlertSummary => ({
  detection_id: 'abc123abc123', category: 'outbound_volume_anomaly', severity: 'high', risk_score: 71.4, direction: 'outbound', src_ip: '10.1.2.3', dst_ip: '', asset: '10.1.2.3', first_seen: 1_000_000, last_seen: 1_000_300, observations: 2,
  observed: { out_up: 9.2e8, label: 'x' }, baseline: { out_up: { median: 1.2e7, mad: 2e6, n: 60, level: 'entity_hour' } }, evidence: ['asset sent 877 MiB; typical is 11 MiB (z = 31)'], severity_reason: 'risk 71 falls in the high band',
  model: { name: 'asset_out', version: 'v1' }, algorithms: ['statistical', 'rule'], rule_id: 'outbound_exfil_volume', investigation_id: 'inv1', related_count: 2, ...over,
})

describe('routing policy', () => {
  it('routes high and critical immediately to enabled, configured channels that meet their minimum severity', () => {
    const chans = [ch('slack'), ch('teams', { enabled: false }), ch('webhook', { configured: false }), ch('email', { min_severity: 'critical' })]
    assert.deepEqual(plan(alert(), DEFAULT_SETTINGS, chans, NOW).map((p) => p.channel), ['slack'])
    assert.deepEqual(plan(alert({ severity: 'critical' }), DEFAULT_SETTINGS, chans, NOW).map((p) => p.channel).sort(), ['email', 'slack'])
  })
  it('does not notify immediately for medium, low or informational, nor for acknowledged or suppressed alerts', () => {
    const chans = [ch('slack', { min_severity: 'informational' })]
    for (const sev of ['medium', 'low', 'informational']) assert.equal(plan(alert({ severity: sev }), DEFAULT_SETTINGS, chans, NOW).length, 0)
    assert.equal(plan(alert({ status: 'acknowledged' }), DEFAULT_SETTINGS, chans, NOW).length, 0)
    assert.equal(plan(alert({ suppressed: true }), DEFAULT_SETTINGS, chans, NOW).length, 0)
  })
  it('never notifies about stale detections after downtime', () => {
    assert.equal(plan(alert({ first_seen: NOW - 181 * 60 }), DEFAULT_SETTINGS, [ch('slack')], NOW).length, 0)
  })
  it('dedupe key repeats for the same alert, channel and severity, and changes when severity rises', () => {
    const a = plan(alert(), DEFAULT_SETTINGS, [ch('slack')], NOW)[0].dedupe, b = plan(alert({ last_seen: 5 }), DEFAULT_SETTINGS, [ch('slack')], NOW)[0].dedupe
    assert.equal(a, b)
    assert.notEqual(a, plan(alert({ severity: 'critical' }), DEFAULT_SETTINGS, [ch('slack')], NOW)[0].dedupe)
  })
  it('honours an explicit channel list', () => {
    const s = structuredClone(DEFAULT_SETTINGS); s.routing.high.channels = ['teams']
    assert.deepEqual(channelsFor('high', s, [ch('slack'), ch('teams')]).map((c) => c.id), ['teams'])
  })
})

describe('retry, escalation and settings validation', () => {
  it('backs off exponentially, capped, with bounded jitter', () => {
    const d = DEFAULT_SETTINGS.delivery
    const v = [1, 2, 3, 4, 5, 6, 7, 20].map((n) => backoffSec(n, d, () => 0.5))
    assert.deepEqual(v.slice(0, 4), [30, 60, 120, 240])
    assert.equal(v[7], d.max_delay_sec)
    assert.ok(backoffSec(1, d, () => 0) >= 24 && backoffSec(1, d, () => 0.999) <= 36)
  })
  it('escalates only unacknowledged critical alerts after the configured time', () => {
    const a = { severity: 'critical', status: 'new', notified_at: 1000, escalated: false }
    assert.equal(shouldEscalate(a, DEFAULT_SETTINGS, 1000 + 14 * 60), false)
    assert.equal(shouldEscalate(a, DEFAULT_SETTINGS, 1000 + 15 * 60), true)
    assert.equal(shouldEscalate({ ...a, status: 'acknowledged' }, DEFAULT_SETTINGS, 1e9), false)
    assert.equal(shouldEscalate({ ...a, escalated: true }, DEFAULT_SETTINGS, 1e9), false)
    assert.equal(shouldEscalate({ ...a, severity: 'high' }, DEFAULT_SETTINGS, 1e9), false)           // no escalate_after_min configured for high
  })
  it('validates administrator settings and rejects bad values and unknown channels', () => {
    const ok = validateSettings({ ...DEFAULT_SETTINGS, throttle: { max_immediate_per_channel_per_hour: 10 } }, ['slack'])
    assert.equal(ok.throttle.max_immediate_per_channel_per_hour, 10)
    assert.throws(() => validateSettings({ ...DEFAULT_SETTINGS, throttle: { max_immediate_per_channel_per_hour: 0 } }, ['slack']), /throttle/)
    const s = structuredClone(DEFAULT_SETTINGS); s.routing.high.channels = ['nope']
    assert.throws(() => validateSettings(s, ['slack']), /unknown channel/)
    const m = structuredClone(DEFAULT_SETTINGS) as any; m.routing.high.mode = 'bogus'
    assert.throws(() => validateSettings(m, ['slack']), /mode/)
  })
})

describe('secret masking and payloads', () => {
  it('removes URLs, tokens, passwords and exact secret values from text', () => {
    const hook = 'https://example.invalid/slack-webhook'
    const t = maskSecrets(`POST ${hook} failed; Authorization: Bearer abcdef1234567890 password=hunter2 token=xyz123456 ${'s3cr3tvalue'}`, ['s3cr3tvalue'])
    for (const leak of ['abcdefghijklmnopqrstuvwx', 'abcdef1234567890', 'hunter2', 'xyz123456', 's3cr3tvalue', 'T01234567']) assert.ok(!t.includes(leak), leak)
    assert.match(t, /hooks\.slack\.com\/\*\*\*/)
  })
  it('builds the required fields, a correct link, and never includes unknown or non-numeric observed values', () => {
    const p = buildPayload(sum(), 'https://ndr.example.test/')
    assert.equal(p.link, 'https://ndr.example.test/ml/alerts/abc123abc123')
    assert.equal(p.severity, 'high'); assert.equal(p.risk_score, 71); assert.equal(p.direction, 'outbound'); assert.equal(p.related_alerts, 2); assert.equal(p.model, 'asset_out v1')
    assert.deepEqual(Object.keys(p.observed), ['out_up'])                         // 'label' was not numeric
    assert.equal(p.hostname, null); assert.equal(p.request_path, null)            // not available: stated as null, not invented
    assert.match(p.note, /not a probability/)
  })
  it('labels test events and never claims they are detections', () => {
    const p = buildPayload(testSummary(), 'https://x.test', true)
    assert.equal(p.test, true); assert.match(renderText(p), /\[TEST\]/); assert.match(JSON.stringify(renderSlack(p)), /TEST NOTIFICATION/)
  })
  it('strips secrets that appear inside evidence text', () => {
    const p = buildPayload(sum({ evidence: ['GET /x?token=abc12345 failed'] }), 'https://x.test')
    assert.ok(!p.explanation.includes('abc12345'))
  })
})

describe('threat incident notifications', () => {
  it('carries threat name, category, port, firewall action and the ORIGINAL severity, with the not-proof caveat', async () => {
    const { summaryOfIncident } = await import('./service.ts')
    const inv = { investigation_id: 'inc123inc123', key_type: 'src', key_value: '45.153.34.18', severity: 'high', original_severity: 'critical', risk_score: 88, first_seen: '2026-10-11 12:00:00.000', last_seen: '2026-10-11 12:20:00.000', detection_ids: ['a', 'b', 'c'], categories: ['critical_exploit_attempt', 'repeated_exploitation'] }
    const det = { category: 'critical_exploit_attempt', risk_score: 84, algorithm: 'rule', src_ip: '45.153.34.18', asset: '10.40.102.104', evidence: JSON.stringify(['16 CRITICAL signature matches']), baseline: '{}', model_name: '', model_version: '', rule_id: 'critical_signature',
      score_components: JSON.stringify({ algorithms: ['rule'], severity_reason: 'capped at high' }), observed: JSON.stringify({ direction: 'inbound', peak: { events: 28 }, fw: { severity: 'critical', interpretation: 'connection_reset' }, threat: { names: ['TOTOLINK Command Injection Vulnerability(95097)'], families: ['command_injection'], actions: ['reset-server'], dst_ports: [80] } }) }
    const s = summaryOfIncident(inv, [det])
    assert.equal(s.detection_id, 'inc123inc123'); assert.equal(s.severity, 'high'); assert.equal(s.original_severity, 'critical'); assert.equal(s.incident?.detections, 3)
    const p = buildPayload(s, 'https://ndr.example.test')
    assert.equal(p.destination_port, 80); assert.equal(p.threat_name, 'TOTOLINK Command Injection Vulnerability(95097)'); assert.equal(p.firewall_action, 'reset-server'); assert.equal(p.original_firewall_severity, 'critical')
    assert.equal(p.source_ip, '45.153.34.18'); assert.equal(p.link, 'https://ndr.example.test/ml/alerts/inc123inc123'); assert.equal(p.related_alerts, 2)
    assert.match(p.note, /does not show the target was compromised/)
    assert.match(renderText(p), /Severity: High \(firewall rated Critical\)/); assert.match(JSON.stringify(renderSlack(p)), /Firewall action/)
  })
})

describe('delivery adapters', () => {
  let srv: http.Server, port = 0, mode = 'ok'
  const hits: Array<{ path: string; headers: http.IncomingHttpHeaders; body: string }> = []
  before(async () => {
    process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'
    srv = http.createServer((req, res) => {
      let body = ''; req.on('data', (c) => (body += c)); req.on('end', () => {
        hits.push({ path: req.url!, headers: req.headers, body })
        if (mode === 'ok') { res.writeHead(200); res.end(req.url === '/slack' ? 'ok' : '{}') }
        else if (mode === 'slackbad') { res.writeHead(200); res.end('invalid_payload') }
        else if (mode === 'redirect') { res.writeHead(302, { Location: 'http://169.254.169.254/' }); res.end() }
        else if (mode === 'echo') { res.writeHead(500); res.end(`boom ${process.env.NOTIFY_WEBHOOK_URL}`) }
        else { res.writeHead(503); res.end('unavailable') }
      })
    })
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r)); port = (srv.address() as any).port
  })
  after(() => srv.close())
  const job = (kind: 'alert' | 'test' | 'digest' = 'alert', payload: any = buildPayload(sum(), 'https://x.test')) => ({ id: 77, kind, payload })

  it('reports success only on a provider confirmation, and sends an idempotency key and HMAC signature', async () => {
    const { deliver } = await import('./channels.ts')
    process.env.NOTIFY_WEBHOOK_URL = `http://127.0.0.1:${port}/hook`; process.env.NOTIFY_WEBHOOK_SECRET = 'signing-secret-value'; mode = 'ok'
    const r = await deliver('webhook', job(), 5)
    assert.equal(r.ok, true)
    const h = hits.at(-1)!
    assert.equal(h.headers['idempotency-key'], 'ndr-77'); assert.match(String(h.headers['x-ndr-signature']), /^sha256=[0-9a-f]{64}$/)
    assert.ok(!h.body.includes('signing-secret-value'))
  })
  it('treats slack as sent only when the body is "ok"', async () => {
    const { deliver } = await import('./channels.ts')
    process.env.NOTIFY_SLACK_WEBHOOK_URL = `http://127.0.0.1:${port}/slack`
    mode = 'ok'; assert.equal((await deliver('slack', job(), 5)).ok, true)
    mode = 'slackbad'; assert.equal((await deliver('slack', job(), 5)).ok, false)
  })
  it('fails on 5xx, does not follow redirects, and never fabricates success', async () => {
    const { deliver } = await import('./channels.ts')
    process.env.NOTIFY_WEBHOOK_URL = `http://127.0.0.1:${port}/hook`
    mode = 'down'; const a = await deliver('webhook', job(), 5); assert.equal(a.ok, false); assert.equal(a.status, 503)
    mode = 'redirect'; const b = await deliver('webhook', job(), 5); assert.equal(b.ok, false); assert.equal(b.status, 302)
  })
  it('masks the webhook URL and secret in error details', async () => {
    const { deliver } = await import('./channels.ts')
    process.env.NOTIFY_WEBHOOK_URL = `http://127.0.0.1:${port}/hook/tokenpart1234567890`; mode = 'echo'
    const r = await deliver('webhook', job(), 5)
    assert.equal(r.ok, false); assert.ok(!r.detail.includes('tokenpart1234567890'), r.detail)
  })
  it('reports a missing secret instead of pretending to send, and times out slow providers', async () => {
    const { deliver } = await import('./channels.ts')
    delete process.env.NOTIFY_TEAMS_WEBHOOK_URL
    assert.match((await deliver('teams', job(), 5)).detail, /not configured/)
    const slow = http.createServer(() => { /* never answers */ }); await new Promise<void>((r) => slow.listen(0, '127.0.0.1', r))
    process.env.NOTIFY_WEBHOOK_URL = `http://127.0.0.1:${(slow.address() as any).port}/x`
    const t0 = Date.now(); const r = await deliver('webhook', job(), 1); slow.closeAllConnections(); slow.close()
    assert.equal(r.ok, false); assert.ok(Date.now() - t0 < 4000)
  })
  it('refuses private targets and non-https URLs unless explicitly allowed', async () => {
    const { checkTarget, isPrivateAddress } = await import('./channels.ts')
    process.env.NOTIFY_ALLOW_HTTP = '0'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '0'
    await assert.rejects(checkTarget('http://example.com/x'), /https/)
    await assert.rejects(checkTarget('https://127.0.0.1/x'), /private/)
    await assert.rejects(checkTarget('https://user:pw@example.com/x'), /credentials/)
    for (const ip of ['10.1.1.1', '169.254.169.254', '192.168.0.4', '172.20.1.1', '::1', 'fd00::1', '::ffff:10.0.0.1']) assert.equal(isPrivateAddress(ip), true, ip)
    for (const ip of ['8.8.8.8', '172.32.0.1', '2606:4700::1111']) assert.equal(isPrivateAddress(ip), false, ip)
  })
})

describe('incident notification format', () => {
  const brief = { at: 1, headline: 'High-priority exploitation attempts detected against 10.40.102.104 from 45.153.34.18 (28 firewall events over 1 h 6 min). The firewall reports reset-server actions. Successful exploitation has not been established by the available telemetry.', outcome_state: 'blocked_or_reset', outcome_label: 'Blocked or reset (firewall report)',
    outcome_statement: 'The firewall reports reset-server actions.', compromise_status: 'unverified', compromise_label: 'Unverified', next_action: 'Identify what runs on 10.40.102.104 (port 80).', threat_events: 28, actions: [{ action: 'reset-server', n: 28 }],
    signatures: [{ id: 95097, name: 'Apache Log4j RCE (CVE-2021-44228)', n: 28 }], ports: [80], duration: '1 h 6 min', confidence: 'medium', mitre: [{ id: 'T1190', name: 'Exploit Public-Facing Application', confidence: 'high' }], severity_explanation: 'x', final_severity: 'high', original_severity: 'critical' }
  const summary = (over: any = {}) => ({ detection_id: 'inc123inc123', category: 'critical_exploit_attempt', severity: 'high', risk_score: 84.4, direction: 'inbound', src_ip: '45.153.34.18', dst_ip: '202.87.45.33', asset: '10.40.102.104', first_seen: 1_791_000_000, last_seen: 1_791_003_960, observations: 16,
    observed: {}, baseline: {}, evidence: ['16 CRITICAL signature matches'], severity_reason: 'capped at high', model: null, algorithms: ['rule'], rule_id: 'r', investigation_id: 'inc123inc123', related_count: 2, original_severity: 'critical', incident: { detections: 3, categories: ['critical_exploit_attempt'] }, brief, ...over }) as any
  const slack = (p: any) => renderSlack(p) as any
  it('contains severity, risk, incident id, source, destination, signature with id, firewall action, outcome, compromise status, summary, next action and a link', () => {
    const p = buildPayload(summary(), 'https://ndr.example.test'); const j = JSON.stringify(slack(p))
    assert.match(slack(p).blocks[0].text.text, /^HIGH \| Risk 84\/100 \| critical exploit attempt on 10\.40\.102\.104$/)
    for (const re of [/inc123inc123/, /45\.153\.34\.18/, /10\.40\.102\.104:80/, /Apache Log4j RCE \(CVE-2021-44228\) \(ID 95097\)/, /reset-server x28/, /High \(firewall rated Critical\)/, /Blocked or reset/, /Unverified/, /Successful exploitation has not been established/, /Next action:\* Identify what runs/, /28 firewall events over 1 h 6 min/, /2026-10-03 04:00:00 UTC/]) assert.match(j, re)
    const btn = slack(p).blocks.find((b: any) => b.type === 'actions').elements[0]; assert.equal(btn.url, 'https://ndr.example.test/ml/alerts/inc123inc123'); assert.equal(btn.style, 'danger')
    assert.ok(slack(p).blocks.find((b: any) => b.type === 'section' && b.fields).fields.length <= 10)
  })
  it('never says compromise is confirmed, or that the attack failed, on its own', () => {
    const j = JSON.stringify(slack(buildPayload(summary(), 'https://x.test'))) + renderText(buildPayload(summary(), 'https://x.test'))
    assert.doesNotMatch(j, /confirmed compromise|was compromised|did not succeed|attack failed|was prevented/i)
  })
  it('escapes log-derived text so a signature name cannot mention a channel or break a link', () => {
    const evil = 'x <!channel> <!here> <@U123> <https://evil.example|click> & more'
    const p = buildPayload(summary({ brief: { ...brief, signatures: [{ id: 1, name: evil, n: 1 }], next_action: `Check ${evil}` }, evidence: [evil] }), 'https://x.test'); const j = JSON.stringify(slack(p))
    assert.doesNotMatch(j, /<!channel>|<!here>|<@U123>|<https:\/\/evil/); assert.match(j, /&lt;!channel&gt;/); assert.match(j, /&amp; more/)
    assert.equal(slackEsc('a<b>&c'), 'a&lt;b&gt;&amp;c')
  })
  it('marks new activity on an open incident and keeps the repeat counts', () => {
    const p = buildPayload(summary(), 'https://x.test'); p.new_activity = { categories: ['persistent_probing'] }; const j = JSON.stringify(slack(p))
    assert.match(j, /New activity on an open incident:\* persistent probing/); assert.match(renderText(p), /^\[NEW ACTIVITY\]/); assert.match(j, /28 firewall events/); assert.match(JSON.stringify(renderTeams(p)), /NEW ACTIVITY/)
  })
  it('degrades to the plain detection facts when no brief exists (test notification, or threat data unreadable), without inventing an outcome', () => {
    const p = buildPayload(summary({ brief: null }), 'https://x.test'); const j = JSON.stringify(slack(p))
    assert.equal(p.outcome, null); assert.equal(p.compromise, null); assert.doesNotMatch(j, /Outcome|Compromise/); assert.match(j, /16 CRITICAL signature matches/)
    const t = buildPayload(testSummary(), 'https://x.test', true); assert.match(renderText(t), /^\[TEST\]/); assert.match(slack(t).blocks[0].text.text, /^\[TEST\]/)
  })
  it('shows the targets as the destination when the incident is keyed by source, and does not repeat a signature ID that is in the name', () => {
    const p = buildPayload(summary({ asset: '', dst_ip: '', brief: { ...brief, targets: ['10.0.2.4', '10.0.2.5', '10.0.2.2', '10.0.2.9'], signatures: [{ id: 35374, name: 'Squid HTTP Header Remote Buffer Overflow Vulnerability(35374)', n: 5 }, { id: 2, name: 'Other', n: 1 }] } }), 'https://x.test')
    const f = (slack(p).blocks.find((b: any) => b.fields).fields as any[]).map((x) => x.text.replace('\n', ' | '))
    assert.ok(f.includes('*Destination* | 10.0.2.4, 10.0.2.5 +2 more:80'), f.join(' // '))
    assert.ok(f.some((x) => x === '*Signature* | Squid HTTP Header Remote Buffer Overflow Vulnerability(35374) +1 more'), f.join(' // '))
    assert.match(renderText(p), /Destination: 10\.0\.2\.4, 10\.0\.2\.5 \+2 more:80/)
  })
  it('the plain-text form carries the same decision fields as Slack', () => {
    const t = renderText(buildPayload(summary(), 'https://x.test'))
    for (const re of [/Incident: inc123inc123/, /Signature: Apache Log4j RCE \(CVE-2021-44228\) \(ID 95097\)/, /Firewall action: reset-server x28/, /Outcome: Blocked or reset/, /Compromise: Unverified/, /Next action: Identify what runs/, /Investigate: https:\/\/x\.test\/ml\/alerts\/inc123inc123/]) assert.match(t, re)
  })
})
