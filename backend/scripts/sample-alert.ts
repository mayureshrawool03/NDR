// Renders the Slack alert for a SYNTHETIC incident using the real code (inventory mapping -> calculated risk -> payload -> Slack layout). Nothing is read from or written to
// ClickHouse or PostgreSQL, and nothing is sent unless you pass --post.
//
//   node scripts/sample-alert.ts                    print the Block Kit JSON (paste it into Slack's Block Kit Builder to see it)
//   node scripts/sample-alert.ts --scenario=unknown a destination the inventory cannot name
//   node scripts/sample-alert.ts --scenario=allowed alert-only traffic (no reset) instead of a reset
//   node scripts/sample-alert.ts --post             also POST it, labelled [TEST], to NOTIFY_SLACK_WEBHOOK_URL (read from the environment; never printed)
//
// Scenarios: reset (default), allowed, unknown, multi. The addresses are documentation/benchmark ranges and the servers are made up.
import { renderSlackIncident } from '../server/notify/incidentFormat.ts'
import { buildPayload, type AlertSummary } from '../server/notify/payload.ts'
import { mapTargets, riskOf } from '../server/notify/enrich.ts'
import { buildIndex } from '../server/inventory/resolve.ts'
import { briefOf } from '../server/notify/brief.ts'
import { assess, inputFromIncident } from '../server/v4/assess.ts'

const arg = (k: string) => process.argv.find((a) => a.startsWith(`--${k}`))?.split('=')[1] ?? (process.argv.includes(`--${k}`) ? '1' : undefined)
const scenario = arg('scenario') ?? 'reset'
const now = Math.floor(Date.now() / 1000), first = now - 3_300, last = now - 60
const inv = (name: string, env: 'production' | 'development', crit: 'critical' | 'low', pub: string | null, priv: string) => ({ name, hostname: `${name}.example.test`, environment: env, role: 'web frontend', criticality: crit, owner: 'platform-team',
  ips: [...(pub ? [{ ip: pub, scope: 'public' as const, kind: 'host' as const }] : []), { ip: priv, scope: 'private' as const, kind: 'host' as const }], services: [], k8s: null, notes: '' })
const ix = buildIndex([inv('web-prod-01', 'production', 'critical', '198.18.0.10', '10.40.102.104'), inv('web-prod-02', 'production', 'critical', '198.18.0.11', '10.40.102.105'), inv('web-dev-01', 'development', 'low', '198.18.0.20', '10.40.200.11')])
const targets = scenario === 'unknown' ? [{ asset: '10.99.99.9', published_ip: '198.18.0.99', n: 28, ports: [80] }]
  : scenario === 'multi' ? [{ asset: '10.40.102.104', published_ip: '198.18.0.10', n: 14, ports: [80] }, { asset: '10.40.102.105', published_ip: '198.18.0.11', n: 9, ports: [80] }, { asset: '10.40.200.11', published_ip: '198.18.0.20', n: 5, ports: [80] }]
  : [{ asset: '10.40.102.104', published_ip: '198.18.0.10', n: 28, ports: [80] }]
const actions = scenario === 'allowed' ? [{ action: 'alert', interpretation: 'detected_not_blocked', n: 28 }] : [{ action: 'reset-server', interpretation: 'connection_reset', n: 28 }]
const sigs = [{ id: 95097, name: 'Apache Log4j RCE (CVE-2021-44228)', family: 'rce', severity: 'critical', n: 28, actions: actions.map((a) => a.action) }]
const inc = { id: 'sampleincident01', key_type: 'src', key_value: '45.153.34.18', severity: 'high', original_severity: 'critical', risk_score: 84, first_seen: first, last_seen: last }
const det = { category: 'critical_exploit_attempt', severity: 'high', original_severity: 'critical', risk_score: 84, observations: 28, signals: ['rule', 'firewall'] }
const a = assess(inputFromIncident({ inc, detections: [det as any], threat: { available: true, actions, signatures: sigs.map((s) => ({ threat_id: s.id, name: s.name, family: s.family, severity: s.severity, n: s.n, actions: s.actions })), targets: targets.map((t) => ({ asset: t.asset, n: t.n })), applications: [{ application: 'web-browsing', dst_port: 80, n: 28 }], events: [] } as any, hourly: [], returned: null }))
const brief = briefOf(a, now)
brief.targets = targets.map((t) => t.asset); brief.target_detail = targets.map((t, i) => ({ asset: t.asset, published_ip: t.published_ip, n: t.n, ports: t.ports, first_ts: first + i * 600 })); brief.ports = [80]; brief.protocol = 'tcp'
brief.signatures = sigs.map((s) => ({ id: s.id, name: s.name, n: s.n })); brief.actions = actions.map((x) => ({ action: x.action, n: x.n }))
const views = mapTargets(ix, brief, [])
const s: AlertSummary = {
  detection_id: inc.id, category: det.category, severity: 'high', risk_score: 84, direction: 'inbound', src_ip: inc.key_value, dst_ip: targets[0].published_ip, asset: targets[0].asset, first_seen: first, last_seen: last, observations: 28,
  observed: {}, baseline: {}, evidence: ['28 CRITICAL firewall signature matches (synthetic)'], severity_reason: 'synthetic example', model: null, algorithms: ['rule'], rule_id: 'critical_signature', investigation_id: inc.id, related_count: 0,
  original_severity: 'critical', incident: { detections: 1, categories: [det.category] }, brief, targets_resolved: views, inventory_configured: true,
  risk: riskOf({ severity: 'high', events: 28, outcome_state: brief.outcome_state, confidence: brief.confidence, algorithms: ['rule'], mlStrength: 0, targets: views, hasAsset: true }),
}
const message = renderSlackIncident(buildPayload(s, process.env.PUBLIC_URL ?? 'https://ndr.example.test', true))
console.log(JSON.stringify(message, null, 2))
if (arg('post')) {
  const url = process.env.NOTIFY_SLACK_WEBHOOK_URL
  if (!url) { console.error('\nNOT SENT: NOTIFY_SLACK_WEBHOOK_URL is not set in this shell. Export it for this one command; it is never printed.'); process.exit(2) }
  const r = await fetch(url, { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(message), signal: AbortSignal.timeout(10_000) })
  const body = (await r.text()).slice(0, 100)
  console.error(`\nSlack answered HTTP ${r.status}: ${body}`)
  process.exit(r.status === 200 && body.trim() === 'ok' ? 0 : 1)
}
