import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildTiPayload, renderTiSlack, renderTiTeams, renderTiText } from './render.ts'
import { DEFAULT_NOTIFY, shouldNotify } from './notify.ts'

const p = (o: object = {}) => buildTiPayload({ event: 'ioc_match', severity: 'high', title: 'ioc ip match on web-prod-1', summary: 'ok', facts: [['Host', '10.1.1.10']], link: 'https://ndr.example/ti/matches', advisories: ['CSIRT-FIN-261830103401'], ...o } as any, 1_800_000_000)

test('text from logs or indicator files cannot ping a channel, break a link or smuggle markup into Slack', () => {
  const x = p({ title: 'x <!channel> <@U123ABC> <https://evil.example|click> & more', facts: [['Firewall threat events', '<!here> ``` ET TROJAN <script>'], ['Peer', "198.51.100.7\u0000‮"]] })
  const s = JSON.stringify(renderTiSlack(x))
  assert.doesNotMatch(s, /<!channel>|<!here>|<@U123ABC>|<https:\/\/evil\.example\|click>|<script>/); assert.match(s, /&lt;!channel&gt;/); assert.doesNotMatch(s, /\\u0000|\\u202e/)
  assert.doesNotMatch(renderTiText(x), /\u0000|‮/)
})
test('secrets that reach a message are masked and every field is bounded', () => {
  const x = p({ summary: `${'a'.repeat(5000)} https://example.invalid/slack-webhook password=hunter2 token: abc123456`, facts: Array.from({ length: 30 }, (_, i) => [`k${i}`, 'v'.repeat(900)]) })
  assert.ok(x.summary.length <= 700); assert.ok(x.facts.length <= 12); assert.ok(x.facts.every(([, v]) => v.length <= 300))
  const big = buildTiPayload({ event: 'test', severity: 'high', title: 't', summary: 'see https://example.invalid/slack-webhook and password=hunter2', facts: [], link: 'https://x', advisories: [] })
  assert.doesNotMatch(JSON.stringify(big), /abcdefghijklmnopqrstuvwx|hunter2/)
})
test('every message says it is detection-only and links to the NDR; Teams and text renderers agree', () => {
  const x = p(); assert.match(x.note, /has not changed any firewall rule/); assert.match(JSON.stringify(renderTiSlack(x)), /Open in the NDR/); assert.match(renderTiText(x), /https:\/\/ndr\.example\/ti\/matches/); assert.equal(renderTiTeams(x)['@type'], 'MessageCard')
  assert.match(renderTiText(x), /Advisory: CSIRT-FIN-261830103401/)
})

const d = (o: object) => ({ rule: 'ioc_ip_match', category: 'ioc_match', severity: 'high', confidence: 'exact_indicator', status: 'open', direction: 'outbound', action: 'allowed', ...o })
test('who gets paged: only actionable, high-confidence findings; never informational, resolved, false-positive or weak ones', () => {
  const s = DEFAULT_NOTIFY
  assert.equal(shouldNotify(d({}), s), 'ioc_match'); assert.equal(shouldNotify(d({ severity: 'critical' }), s), 'ioc_match')
  assert.equal(shouldNotify(d({ severity: 'medium' }), s), null)                                                  // a refused attempt is visible in the console, it does not page
  assert.equal(shouldNotify(d({ confidence: 'weak', rule: 'ioc_filename_match', severity: 'low' }), s), null)
  assert.equal(shouldNotify(d({ severity: 'informational' }), s), null); assert.equal(shouldNotify(d({ status: 'false_positive' }), s), null); assert.equal(shouldNotify(d({ status: 'resolved' }), s), null)
  assert.equal(shouldNotify(d({ rule: 'c2_beacon_port', category: 'c2', confidence: 'behavioral', severity: 'high' }), s), 'beaconing'); assert.equal(shouldNotify(d({ rule: 'c2_beacon_port', category: 'c2', confidence: 'behavioral', severity: 'medium' }), s), null)
  assert.equal(shouldNotify(d({ rule: 'outbound_repeated', category: 'outbound', confidence: 'behavioral', severity: 'medium' }), s), 'suspicious_outbound'); assert.equal(shouldNotify(d({ rule: 'outbound_repeated', category: 'outbound', severity: 'low' }), s), null)
  assert.equal(shouldNotify(d({ rule: 'multi_indicator_host', category: 'correlation', severity: 'high' }), s), 'correlation')
  assert.equal(shouldNotify(d({}), { ...s, enabled: false }), null)
})
