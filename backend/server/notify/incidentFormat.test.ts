import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, describe, it } from 'node:test'
import { buildPayload, type AlertSummary } from './payload.ts'
import { renderSlackIncident } from './incidentFormat.ts'

// SYNTHETIC data only.
const base = (over: Partial<AlertSummary> = {}): AlertSummary => ({
  detection_id: 'inc123inc123', category: 'critical_exploit_attempt', severity: 'high', risk_score: 88, direction: 'inbound', src_ip: '203.0.113.7', dst_ip: '', asset: '10.0.0.5',
  first_seen: 1_000_000, last_seen: 1_003_960, observations: 3, observed: {}, baseline: {}, evidence: ['16 CRITICAL signature matches'], severity_reason: 'capped at high', model: null, algorithms: [],
  rule_id: 'r', investigation_id: 'inc123inc123', related_count: 0, original_severity: 'critical', incident: { detections: 3, categories: [] },
  brief: { at: 1, headline: 'Repeated exploit signatures from 203.0.113.7.', outcome_state: 'blocked_or_reset', outcome_label: 'Reset by firewall', outcome_statement: 'The firewall reports reset-server actions. Successful exploitation has not been established.',
    compromise_status: 'unverified', compromise_label: 'Unverified', next_action: 'Review the target host logs.', threat_events: 28, actions: [{ action: 'reset-server', n: 28 }], signatures: [{ id: 95097, name: 'Command Injection Vulnerability CVE-2023-1234 <!channel>', n: 28 }],
    targets: ['10.0.0.5'], ports: [80], duration: '1 h 6 min', confidence: 'medium', mitre: [], severity_explanation: 'Firewall rated critical; capped at high because every event was reset.', final_severity: 'high', original_severity: 'critical' },
  ...over,
})

import { assessRisk } from './risk.ts'
import { viewOf } from '../inventory/targets.ts'
import { buildIndex } from '../inventory/resolve.ts'

// a synthetic two-server inventory; addresses are documentation/benchmark ranges
const WEB = { name: 'web-prod-01', hostname: 'web-prod-01.example.test', environment: 'production' as const, role: 'web frontend', criticality: 'critical' as const, owner: 'platform', ips: [{ ip: '198.18.0.10', scope: 'public' as const, kind: 'host' as const }, { ip: '10.0.0.5', scope: 'private' as const, kind: 'host' as const }], services: [], k8s: null, notes: '' }
const IX = buildIndex([WEB])
const withTargets = (over: Partial<AlertSummary> = {}, ports = [80]) => {
  const t = viewOf(IX, { asset: '10.0.0.5', published_ip: '198.18.0.10', n: 28, ports })
  const s = base(over)
  s.targets_resolved = [t]; s.inventory_configured = true
  s.risk = assessRisk({ detection_severity: s.severity, events: 28, targets: [{ resolved: true, name: t.name, environment: t.environment, criticality: t.criticality }], outcome_state: s.brief?.outcome_state ?? null, ml: { present: false }, detection_confidence: 'medium' })
  return s
}

describe('Slack incident message (analyst template)', () => {
  const m: any = renderSlackIncident(buildPayload(withTargets(), 'https://ndr.example.test'))
  const all = JSON.stringify(m)
  const text = m.blocks.filter((b: any) => b.text).map((b: any) => b.text.text).join('\n').replace(/\*/g, '') // bold markers removed so labels read as plain text
  it('follows the template: alert, source, target server, attack details, AI investigation', () => {
    for (const s of ['NDR SECURITY ALERT', 'Severity:', 'Incident ID:', 'Attack category:', 'ATTACK SOURCE', 'Source IP', 'Threat intelligence', 'TARGET SERVER', 'Hostname', 'Environment', 'Public IP', 'Private IP', 'Destination port', 'Protocol',
      'ATTACK DETAILS', 'What was observed', 'What the attacker may be attempting', 'Number of attempts', 'Other targeted servers', 'Firewall action', 'Attack success assessment',
      'AI INVESTIGATION', 'Timeline', 'Evidence', 'Why the alert was generated', 'Recommended investigation', 'Recommended mitigation', 'Limitations'])
      assert.ok(text.includes(s), s)
  })
  it('shows the incident summary only when the AI produced one, and never labels the scorer number as risk', () => {
    assert.ok(!text.includes('Incident summary'), 'no AI summary: the deterministic text is not repeated')
    assert.ok(!/risk \d+ falls|Risk score \d/.test(text), 'one "risk" figure only: the calculated risk')
    assert.ok(!/keep recurring/.test(text))
  })
  it('names the resolved server with environment, role, criticality and both addresses', () => {
    assert.match(text, /Hostname: web-prod-01 \(web-prod-01\.example\.test\)/)
    assert.match(text, /Environment: Production · Role: web frontend · Criticality: Critical/)
    assert.match(text, /Public IP: 198\.18\.0\.10/); assert.match(text, /Private IP: 10\.0\.0\.5/); assert.match(text, /Destination port: 80/)
  })
  it('keeps detection severity, firewall rating, calculated risk and attack success separate', () => {
    assert.match(text, /firewall rated Critical/); assert.match(text, /calculated risk \d+\/100/); assert.match(text, /Attack success assessment: Attempted/)
    assert.ok(!/compromised|successfully exploited/i.test(text.replace(/not (a |established)[^.]*/gi, '')), 'a reset must not read as a compromise')
  })
  it('says Threat intelligence is not available rather than implying a reputation', () => assert.match(text, /Threat intelligence: Not available/))
  it('escapes log-derived text so it cannot mention a channel', () => {
    assert.ok(!all.includes('<!channel>')); assert.ok(all.includes('&lt;!channel&gt;')); assert.match(all, /CVE-2023-1234/)
  })
  it('stays within Slack limits and has a valid link', () => {
    assert.ok(m.blocks.length <= 50 && m.blocks.filter((b: any) => b.type === 'section').every((b: any) => b.text.text.length <= 3000)); assert.match(all, /ml\/alerts\/inc123inc123/)
  })
  it('renders without a brief, an inventory or AI, printing Unknown rather than guessing', () => {
    const x: any = renderSlackIncident(buildPayload(base({ brief: null, incident: null }), 'https://ndr.example.test'))
    const t = x.blocks.filter((b: any) => b.text).map((b: any) => b.text.text).join('\n').replace(/\*/g, '')
    assert.match(t, /Hostname: Unknown — no server inventory has been imported/); assert.match(t, /Number of attempts: 3 events/); assert.match(t, /AI analysis not configured/)
  })
})

describe('delivery with the incident format switch', () => {
  let srv: http.Server, port = 0, mode = 'ok'
  const bodies: any[] = []
  before(async () => {
    process.env.NOTIFY_ALLOW_HTTP = '1'; process.env.NOTIFY_ALLOW_PRIVATE_TARGETS = '1'
    srv = http.createServer((req, res) => {
      let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => {
        bodies.push(JSON.parse(b))
        if (mode === 'ratelimit') { res.writeHead(429, { 'Retry-After': '42' }); res.end('rate_limited') } else { res.writeHead(200); res.end('ok') }
      })
    })
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r)); port = (srv.address() as any).port
    process.env.NOTIFY_SLACK_WEBHOOK_URL = `http://127.0.0.1:${port}/slack`
  })
  after(() => { srv.close(); delete process.env.NOTIFY_SLACK_FORMAT })
  const job = (payload: any) => ({ id: 1, kind: 'alert' as const, payload })

  it('sends the incident layout by default and the compact layout only when NOTIFY_SLACK_FORMAT=standard', async () => {
    const { deliver } = await import('./channels.ts')
    const p = buildPayload(base(), 'https://ndr.example.test')
    for (const v of [undefined, '', 'incident', 'other']) {
      if (v === undefined) delete process.env.NOTIFY_SLACK_FORMAT; else process.env.NOTIFY_SLACK_FORMAT = v
      mode = 'ok'; assert.equal((await deliver('slack', job(p), 5)).ok, true); assert.ok(JSON.stringify(bodies.at(-1)).includes('NDR SECURITY ALERT'), String(v))
    }
    process.env.NOTIFY_SLACK_FORMAT = 'standard'
    assert.equal((await deliver('slack', job(p), 5)).ok, true); assert.ok(!JSON.stringify(bodies.at(-1)).includes('NDR SECURITY ALERT'))
  })
  it('does not strand an alert whose payload is malformed: falls back to the standard layout', async () => {
    const { deliver } = await import('./channels.ts')
    process.env.NOTIFY_SLACK_FORMAT = 'incident'
    const p: any = buildPayload(base(), 'https://ndr.example.test'); p.ai = { model: 'm', confidence: 'low', assessment: 5, summary: 's', facts: 'not-a-list', hypotheses: null, missing: undefined, actions: {}, warnings: [] }; p.signatures = null; p.mitre = undefined
    assert.equal((await deliver('slack', job(p), 5)).ok, true); assert.ok(bodies.at(-1).blocks.length > 0)
  })
  it('surfaces a provider rate limit with its Retry-After so the outbox backs off, and recovers when the provider does', async () => {
    const { deliver } = await import('./channels.ts')
    process.env.NOTIFY_SLACK_FORMAT = 'incident'; const p = buildPayload(base(), 'https://ndr.example.test')
    mode = 'ratelimit'; const r = await deliver('slack', job(p), 5); assert.equal(r.ok, false); assert.equal(r.status, 429); assert.equal(r.retryAfterSec, 42)
    mode = 'ok'; assert.equal((await deliver('slack', job(p), 5)).ok, true)
  })
  it('never puts the webhook URL in an error detail', async () => {
    const { deliver } = await import('./channels.ts')
    process.env.NOTIFY_SLACK_WEBHOOK_URL = 'http://127.0.0.1:1/services/T000/B000/SECRETTOKEN123'
    const r = await deliver('slack', job(buildPayload(base(), 'https://ndr.example.test')), 2)
    assert.equal(r.ok, false); assert.ok(!r.detail.includes('SECRETTOKEN123'), r.detail)
  })
  it('renders hostile and oversized log strings as inert text', () => {
    const evil = '<!everyone> <@U123> <https://evil.example|click> '.repeat(200) + '`*bold*`'
    const p = buildPayload(base({ brief: { ...base().brief!, headline: evil, signatures: [{ id: 1, name: evil, n: 1 }], targets: [evil] } }), 'https://ndr.example.test')
    const m: any = renderSlackIncident(p); const all = JSON.stringify(m)
    assert.ok(!/<!everyone>|<@U123>|<https:\/\/evil/.test(all)); assert.ok(m.blocks.filter((b: any) => b.type === 'section').every((b: any) => b.text.text.length <= 3000))
  })
})

describe('Slack message: AbuseIPDB reputation line (SYNTHETIC data)', () => {
  const rep = (over: Record<string, unknown> = {}) => ({ status: 'ok', score: 87, total_reports: 42, last_reported_at: '2026-10-12T10:00:00.000Z', country: 'Netherlands', isp: 'Example Hosting', usage_type: null, is_tor: false, looked_up_at: 1_800_000_000, fresh: true, ...over }) as any
  const line = (reputation: any) => {
    const m: any = renderSlackIncident(buildPayload(base({ reputation }), 'https://ndr.example.test'))
    return m.blocks.filter((b: any) => b.text).map((b: any) => b.text.text).join('\n').replace(/\*/g, '')
  }
  it('prints the score, reports, last report, country, ISP and check time, labelled as context and not as the NDR risk', () => {
    const t = line(rep())
    assert.match(t, /Threat intelligence: AbuseIPDB abuse confidence 87\/100/); assert.match(t, /42 reports/); assert.match(t, /last reported 2026-10-12 15:30 IST/); assert.match(t, /Netherlands/); assert.match(t, /Example Hosting/); assert.match(t, /current/)
    assert.match(t, /not the NDR risk score/); assert.match(t, /does not show that this traffic was malicious/); assert.match(t, /0 does not mean safe/)
  })
  it('marks a stale reputation as STALE', () => assert.match(line(rep({ status: 'stale', fresh: false })), /STALE/))
  it('a score of zero is printed as a score, with the "not safe" caveat, never as "clean"', () => { const t = line(rep({ score: 0, total_reports: 0, last_reported_at: null })); assert.match(t, /87|0\/100/); assert.doesNotMatch(t, /\bclean\b(?! result)/i) })
  it('says Not checked / Lookup failed / paused / Not applicable without implying a clean address', () => {
    assert.match(line(rep({ status: 'not_checked', score: null })), /Threat intelligence: Not checked/)
    assert.match(line(rep({ status: 'disabled', score: null })), /not enabled/)
    assert.match(line(rep({ status: 'lookup_failed', score: null })), /Lookup failed \(this is not a clean result\)/)
    assert.match(line(rep({ status: 'rate_limited', score: null })), /paused.*not a clean result/)
    assert.match(line(rep({ status: 'not_applicable', score: null })), /Not applicable \(private or non-routable/)
  })
  it('an alert still renders in full when no reputation exists at all (critical alerts never depend on it)', () => {
    const t = line(undefined)
    assert.match(t, /NDR SECURITY ALERT/); assert.match(t, /Threat intelligence: Not available/); assert.match(t, /Incident ID/)
  })
  it('provider text is bounded and cannot inject markup or mentions', () => {
    const t = line(rep({ isp: '<!channel> <b>x</b> `y`' + 'z'.repeat(500), country: '<@U123>' }))
    assert.doesNotMatch(t, /<!channel>|<@U123>|<b>/); assert.ok(t.length < 6000)
  })
  it('the payload carries only whitelisted reputation fields', () => {
    const p = buildPayload(base({ reputation: { ...rep(), api_key: 'SECRET', raw: { x: 1 } } }), 'https://ndr.example.test')
    assert.deepEqual(Object.keys(p.reputation!).sort(), ['country', 'fresh', 'is_tor', 'isp', 'last_reported_at', 'looked_up_at', 'score', 'status', 'total_reports', 'usage_type'])
    assert.ok(!JSON.stringify(p).includes('SECRET'))
  })
})
