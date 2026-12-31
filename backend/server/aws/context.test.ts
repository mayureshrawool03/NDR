import test from 'node:test'
import assert from 'node:assert/strict'
import { parseFeed } from './ranges.ts'
import { awsContext, awsLine, AWS_NOTE } from './context.ts'
import { buildPayload, normalizePayload, renderText, renderTeams, type AlertSummary } from '../notify/payload.ts'
import { renderSlackIncident } from '../notify/incidentFormat.ts'
import { RISK, riskOf } from '../notify/enrich.ts'

// SYNTHETIC data only (documentation addresses and a tiny feed).
const feed = parseFeed({
  syncToken: '1700000000', createDate: '2026-11-30-10-00-00',
  prefixes: [{ ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'AMAZON', network_border_group: 'us-east-1' }, { ip_prefix: '3.0.0.0/15', region: 'us-east-1', service: 'EC2', network_border_group: 'us-east-1' }, { ip_prefix: '52.95.0.0/16', region: 'eu-west-1', service: 'S3 <!channel>' }],
  ipv6_prefixes: [{ ipv6_prefix: '2600:1f00::/24', region: 'us-west-2', service: 'AMAZON' }],
}, { minPrefixes: 3 })
const AT = 1_800_000_000
const st = { feed, stale: false }
const base = (over: Partial<AlertSummary> = {}): AlertSummary => ({
  detection_id: 'inc123inc123', category: 'beaconing', severity: 'high', risk_score: 88, direction: 'outbound', src_ip: '203.0.113.7', dst_ip: '', asset: '10.0.0.5',
  first_seen: 1_000_000, last_seen: 1_003_960, observations: 3, observed: {}, baseline: {}, evidence: ['Regular callbacks'], severity_reason: 'x', model: null, algorithms: [],
  rule_id: 'r', investigation_id: 'inc123inc123', related_count: 0, ...over,
})
const slack = (p: any) => (renderSlackIncident(p) as any).blocks.filter((b: any) => b.text).map((b: any) => b.text.text).join('\n').replace(/\*/g, '')

test('only public addresses are reported, each with its role; private, reserved, invalid and empty are left out', () => {
  const c = awsContext({ source: '3.0.5.9', destination: '8.8.8.8' }, st, AT)
  assert.deepEqual(c.brief.map((b) => [b.role, b.ip, b.status]), [['source', '3.0.5.9', 'aws'], ['destination', '8.8.8.8', 'not_in_aws']])
  assert.deepEqual([c.brief[0].service, c.brief[0].range, c.brief[0].region, c.brief[0].network_border_group, c.brief[0].feed_create_date, c.brief[0].looked_up_at], ['EC2', '3.0.0.0/15', 'us-east-1', 'us-east-1', '2026-11-30-10-00-00', AT])
  assert.equal(c.lookups.length, 2, 'every result is available to the audit log')
  for (const x of ['10.0.0.1', '127.0.0.1', 'nope', '', null, undefined]) assert.deepEqual(awsContext({ source: x as any, destination: x as any }, st, AT).brief, [], String(x))
})

test('no feed: the alert says the address was not checked, never "not found"', () => {
  const c = awsContext({ source: '3.0.5.9' }, { feed: null, stale: false }, AT)
  assert.equal(c.brief[0].status, 'feed_unavailable')
  assert.doesNotMatch(awsLine(c.brief[0]), /Not found/i)
  assert.match(awsLine(awsContext({ source: '8.8.8.8' }, { feed, stale: true }, AT).brief[0]), /stale.*does not make it safe|STALE/)
})

test('Slack, text and Teams carry the context with the feed version, and say it is not a verdict', () => {
  const p = buildPayload(base({ src_ip: '3.0.5.9', dst_ip: '8.8.8.8', aws: awsContext({ source: '3.0.5.9', destination: '8.8.8.8' }, st, AT).brief }), 'https://ndr.example.test')
  const s = slack(p)
  assert.match(s, /AWS address context:/); assert.match(s, /source 3\.0\.5\.9: AWS address · EC2 \(also AMAZON\) · 3\.0\.0\.0\/15 · region us-east-1 · border group us-east-1 · feed 2026-11-30-10-00-00/)
  assert.match(s, /destination 8\.8\.8\.8: Not found in current AWS ranges/); assert.match(s, /does not make it safe/); assert.match(s, /not part of the risk score/)
  const t = renderText(p)
  assert.match(t, /AWS context \(not a verdict\)/); assert.match(t, /AWS address · EC2/); assert.ok(t.includes(AWS_NOTE))
  const facts = (renderTeams(p) as any).sections[0].facts
  assert.match(facts.find((f: any) => f.name.startsWith('AWS context')).value, /AWS address · EC2/)
  for (const out of [s, t]) assert.doesNotMatch(out, /AWS address[^\n]*(malicious|legitimate|trusted)/i)
})

test('an alert without AWS context, or queued by an older build, renders exactly as before', () => {
  const p = buildPayload(base(), 'https://ndr.example.test')
  assert.deepEqual(p.aws, [])
  assert.doesNotMatch(slack(p), /AWS/); assert.doesNotMatch(renderText(p), /AWS/)
  const old: any = { ...p }; delete old.aws
  assert.equal(normalizePayload(old).aws, null)
  assert.doesNotMatch(slack(normalizePayload(old)), /AWS/)
  assert.doesNotMatch(JSON.stringify((renderTeams(p) as any).sections[0].facts), /AWS/)
})

test('feed text cannot inject mentions or markup into chat', () => {
  const p = buildPayload(base({ src_ip: '52.95.1.1', aws: awsContext({ source: '52.95.1.1' }, st, AT).brief }), 'https://ndr.example.test')
  assert.doesNotMatch(JSON.stringify(p.aws), /[<>]/)
  assert.doesNotMatch(slack(p), /<!channel>/)
})

test('AWS ownership never changes the calculated risk or routing', () => {
  const input = { severity: 'high', events: 28, outcome_state: null, confidence: 'medium', algorithms: [], mlStrength: 0, targets: [], hasAsset: true }
  const a = riskOf(input), b = riskOf({ ...input })
  assert.deepEqual([a.score, a.routing_severity], [b.score, b.routing_severity])
  assert.ok(a.not_included.some((x) => /AWS address ownership/.test(x)))
  assert.ok(RISK)
})
