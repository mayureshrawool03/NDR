// Attacker investigation for one source address: every destination it reached, mapped to servers through the inventory, in the order they were first targeted, with the ports,
// protocols and firewall actions seen, plus the correlated incidents and the stored AI analysis. All queries are bounded (one source, a window of at most 31 days, 200 destinations).
// A destination the inventory cannot name is listed as Unknown with the reason; nothing is guessed.
import { config } from '../config.ts'
import { ApiError } from '../ch.ts'
import { all } from '../auth/db.ts'
import { briefs as aiBriefs } from '../ai/store.ts'
import { loadIndex } from '../inventory/store.ts'
import { viewOf, type TargetView } from '../inventory/targets.ts'
import { normalizeIp } from '../inventory/model.ts'
import { Trace, num } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { DENIED, TABLE, compile, type Scope } from './model.ts'

const ML = (t: string) => `\`${config.database}\`.\`ndr_ml_${t}\``
const safe = (v: unknown, d: unknown) => { try { return typeof v === 'string' ? JSON.parse(v) : (v ?? d) } catch { return d } }
const NO_NAT = ['', '0.0.0.0', '::']

export const attackerProfile: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const ip = typeof b.ip === 'string' ? normalizeIp(b.ip) : null
  if (!ip) throw new ApiError('bad_request', 'A valid source IP address is required', 400)
  const sc = scopeOf(b), s: Scope = { from: sc.from, to: sc.to }
  const c = compile('traffic', s, ['src_ip = {__ip:String}'])
  const params = { ...c.params, __ip: ip }
  const [dest, totals] = await Promise.all([
    tr.q('attacker: destinations', `
      SELECT toString(dst_ip) AS published_ip, if(nat_dst_ip IN ('', '0.0.0.0', '::'), '', toString(nat_dst_ip)) AS internal_ip, count() AS sessions, countIf(action = 'allow') AS allowed, countIf(${DENIED}) AS denied,
        groupUniqArray(12)(dst_port) AS ports, groupUniqArray(3)(protocol) AS protocols, groupUniqArray(5)(action) AS actions, groupUniqArray(3)(application) AS applications,
        toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${TABLE.traffic} ${c.where} GROUP BY published_ip, internal_ip ORDER BY first_seen ASC LIMIT 200`, params, { heavy: true }),
    tr.q('attacker: totals', `SELECT count() AS sessions, countIf(action = 'allow') AS allowed, countIf(${DENIED}) AS denied, uniqExact(dst_port) AS ports, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE.traffic} ${c.where}`, params),
  ])
  // firewall threat events for the same source (normalised table; optional)
  const threatByAsset = new Map<string, { events: number; signatures: string[]; actions: string[]; max_severity: string; first: number; last: number }>();
  let threatAvailable = true
  try {
    const t = await tr.q('attacker: threat events by target', `
      SELECT asset, count() AS events, max(multiIf(severity = 'critical', 4, severity = 'high', 3, severity = 'medium', 2, severity = 'low', 1, 0)) AS sev, groupUniqArray(4)(action) AS actions,
        toUnixTimestamp(min(event_time)) AS first_ts, toUnixTimestamp(max(event_time)) AS last_ts, topK(3)(threat_name) AS names
      FROM ${ML('threat_events')} FINAL WHERE day >= toDate(fromUnixTimestamp({__a:UInt32})) AND src_ip = {__ip:String} AND event_time >= fromUnixTimestamp({__a:UInt32}) AND event_time < fromUnixTimestamp({__b:UInt32})
      GROUP BY asset LIMIT 200`, { __ip: ip, __a: Math.floor(s.from), __b: Math.ceil(s.to) })
    for (const r of t.rows as any[]) threatByAsset.set(String(r.asset), { events: num(r.events), signatures: (r.names ?? []).map(String), actions: (r.actions ?? []).map(String), max_severity: ['informational', 'low', 'medium', 'high', 'critical'][num(r.sev)] ?? 'informational', first: num(r.first_ts), last: num(r.last_ts) })
  } catch (e) { if (/UNKNOWN_TABLE|Unknown table|doesn't exist|Code: 60/.test((e as Error).message)) threatAvailable = false; else throw e }

  const ix = await loadIndex()
  const targets = (dest.rows as any[]).map((r) => {
    const internal = String(r.internal_ip || r.published_ip), pub = r.internal_ip ? String(r.published_ip) : ''
    const ports = (r.ports as unknown[]).map(num).filter((n) => n > 0)
    const view: TargetView = viewOf(ix, { asset: internal, published_ip: pub, n: num(r.sessions), ports, protocol: (r.protocols as string[])[0] ?? null })
    const th = threatByAsset.get(internal)
    return { ...view, sessions: num(r.sessions), allowed: num(r.allowed), denied: num(r.denied), protocols: r.protocols, actions: r.actions, applications: r.applications, first_seen: num(r.first_seen), last_seen: num(r.last_seen), threat: th ?? null }
  })
  const resolved = targets.filter((t) => t.status === 'resolved')
  const servers = new Map<string, typeof targets>()
  for (const t of resolved) servers.set(t.name!, [...(servers.get(t.name!) ?? []), t])
  const incidents = await tr.q('attacker: correlated incidents', `SELECT investigation_id AS id, severity, original_severity, risk_score, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, length(detection_ids) AS detections, categories
    FROM ${ML('investigations')} FINAL WHERE key_type = 'src' AND key_value = {__ip:String} AND day >= today() - 90 ORDER BY last_seen DESC LIMIT 10`, { __ip: ip }).then((r) => r.rows).catch(() => [] as any[])
  const ai = await aiBriefs((incidents as any[]).slice(0, 3).map((i) => String(i.id))).catch(() => new Map())
  const alerts = (incidents as any[]).length ? await all<any>('SELECT id, status, assignee, summary->\'risk\' AS risk FROM ml_alerts WHERE id = ANY(?)', `{${(incidents as any[]).map((i) => String(i.id)).join(',')}}`).catch(() => []) : []
  const t0 = targets[0]
  return tr.reply({
    ip, window: s, totals: totals.rows[0] ?? {}, inventory_configured: ix.size > 0, threat_events_available: threatAvailable,
    targets, summary: {
      destinations: targets.length, servers_named: servers.size, unresolved_destinations: targets.length - resolved.length,
      first_target: t0 ? { name: t0.name ?? null, published_ip: t0.published_ip, internal_ip: t0.internal_ip, first_seen: t0.first_seen } : null,
      production_servers: [...servers.values()].filter((l) => l[0].environment === 'production').length,
      multi_server: servers.size > 1,
    },
    incidents: (incidents as any[]).map((i) => ({ ...i, categories: i.categories, alert: alerts.find((a: any) => a.id === i.id) ?? null })),
    ai: [...ai].map(([id, r]: [string, any]) => ({ incident_id: id, model: r.model, finished_at: r.finished_at, assessment: r.result, warnings: safe(r.validation, {}).warnings ?? [], disagreement: r.disagreement })),
    note: 'Destinations are listed in the order the source first reached them. A server is named only when the inventory identifies it unambiguously; otherwise the destination is Unknown with the reason. Allowed or denied is the firewall outcome and does not show that an attack succeeded.',
  })
}
