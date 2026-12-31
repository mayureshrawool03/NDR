// Asset-centric view. An "asset" here is an internal address that firewall logs show as the DESTINATION of inbound sessions (or the source of outbound ones).
// Everything is measured from traffic_logs / threat_logs and the alert tables; nothing is inferred. Hostname, owner, role, criticality and service names are NOT
// guessed: they are reported as "not available" unless the data carries them (there is no inventory, DNS or host telemetry in this deployment).
import { all } from '../auth/db.ts'
import { ApiError } from '../ch.ts'
import { getSettings } from '../notify/store.ts'
import { loadIndex } from '../inventory/store.ts'
import { viewOf } from '../inventory/targets.ts'
import { inCidr } from '../notify/policy.ts'
import { SEVERITIES, Trace, SEV_COLS, bucketFor, num } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { DENIED, DIRECTION_SQL, T_ENFORCED, TABLE, compile, type Scope } from './model.ts'

const IP_RE = /^[0-9a-fA-F:.]{2,45}$/
const NOT_AVAILABLE = ['hostname, owner and criticality for addresses that are not in the server inventory', 'service names beyond firewall application identification', 'authentication events (no SSH/RDP/auth logs)', 'HTTP, DNS and TLS detail']
const OPEN = "('new','acknowledged','investigating')"

/** Internal addresses ranked by what is happening to them: repeated denied access from many sources first. */
export const assetList: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s: Scope = { from: scopeOf(b).from, to: scopeOf(b).to }
  const q = b.q == null || b.q === '' ? null : String(b.q).trim()
  if (q && !IP_RE.test(q)) throw new ApiError('bad_request', 'Search by an IP address (or its start)', 400)
  const limit = Math.min(200, Math.max(1, Math.floor(Number(b.limit)) || 50))
  const c = compile('traffic', s, [`(${DIRECTION_SQL}) = 'inbound'`, ...(q ? ['startsWith(toString(dst_ip), {__q:String})'] : [])])
  const params = { ...c.params, ...(q ? { __q: q } : {}) }
  const r = await tr.q('assets: inbound by destination', `
    SELECT toString(dst_ip) AS asset, count() AS sessions, uniqCombined(src_ip) AS unique_sources, countIf(${DENIED}) AS denied,
      uniqCombined(dst_port) AS ports, groupUniqArray(8)(dst_port) AS sample_ports, sum(bytes) AS bytes,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, argMax(dst_zone, event_time) AS zone
    FROM ${TABLE.traffic} ${c.where} GROUP BY asset ORDER BY denied DESC, sessions DESC LIMIT ${limit}`, params, { heavy: true })
  const assets: string[] = r.rows.map((x: any) => String(x.asset))
  const alerts = assets.length ? await all<any>(`SELECT asset, count(*) AS open_alerts, max(risk) AS max_risk, min(array_position(ARRAY['critical','high','medium','low','informational'], severity)) AS worst
      FROM ml_alerts WHERE asset = ANY(?) AND status IN ${OPEN} AND NOT suppressed GROUP BY asset`, `{${assets.map((a) => `"${a.replace(/[^0-9a-fA-F:.]/g, '')}"`).join(',')}}`) : []
  const am = new Map<string, any>(alerts.map((a: any) => [String(a.asset), a]))
  const ix = await loadIndex()
  const rows = r.rows.map((x: any) => {
    const a = am.get(String(x.asset))
    const srv = viewOf(ix, { asset: String(x.asset) })
    return { ...x, server: srv.status === 'resolved' ? { name: srv.name, hostname: srv.hostname, environment: srv.environment, criticality: srv.criticality, role: srv.role } : null, server_unknown_reason: srv.status === 'unknown' ? srv.reason : null, sessions: num(x.sessions), unique_sources: num(x.unique_sources), denied: num(x.denied), ports: num(x.ports), bytes: num(x.bytes), open_alerts: a ? num(a.open_alerts) : 0, max_risk: a ? num(a.max_risk) : null, worst_severity: a ? SEVERITIES[num(a.worst) - 1] ?? null : null,
      repeated_denied_access: num(x.denied) >= 100 && num(x.unique_sources) >= 2 }
  })
  return tr.reply({ rows, window: s, note: 'Ranked by denied inbound sessions. A denial is a firewall policy outcome, not a successful intrusion. "Repeated denied access" is a lead: at least 100 denied sessions from at least 2 sources in the window.', not_available: NOT_AVAILABLE })
}

export const assetDetail: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const ip = String(b.asset ?? '').trim()
  if (!IP_RE.test(ip)) throw new ApiError('bad_request', 'A valid IP address is required', 400)
  const s: Scope = { from: scopeOf(b).from, to: scopeOf(b).to }
  const iv = bucketFor(s.to - s.from, 72)
  const mk = (kind: 'traffic' | 'threat', col: 'src_ip' | 'dst_ip') => { const c = compile(kind, s, [`${col} = {__ip:String}`]); return { c, params: { ...c.params, __ip: ip } } }
  const tIn = mk('traffic', 'dst_ip'), tOut = mk('traffic', 'src_ip'), hIn = mk('threat', 'dst_ip')
  const sm = (x: ReturnType<typeof mk>, peer: string, zone: string) => tr.q(`traffic summary (${zone})`, `
    SELECT count() AS sessions, uniqCombined(${peer}) AS peers, countIf(${DENIED}) AS denied, countIf(action = 'allow') AS allowed, sum(bytes) AS bytes, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, argMax(${zone}, event_time) AS zone
    FROM ${TABLE.traffic} ${x.c.where}`, x.params)
  const [inSum, outSum, threatSum] = await Promise.all([sm(tIn, 'src_ip', 'dst_zone'), sm(tOut, 'dst_ip', 'src_zone'),
    tr.q('threat summary (as target)', `SELECT count() AS events, ${SEV_COLS}, uniqCombined(src_ip) AS sources, uniqCombined(threat_id) AS signatures, countIf(${T_ENFORCED}) AS enforced,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE.threat} ${hIn.c.where}`, hIn.params)])
  const [services, sources, threatSigs, outPorts, timeline, hist] = await Promise.all([
    tr.q('inbound services (port, protocol, application)', `SELECT dst_port AS port, protocol, application, count() AS sessions, countIf(${DENIED}) AS denied, uniqCombined(src_ip) AS sources FROM ${TABLE.traffic} ${tIn.c.where} AND (${DIRECTION_SQL}) = 'inbound' GROUP BY port, protocol, application ORDER BY sessions DESC LIMIT 25`, tIn.params),
    tr.q('top sources', `SELECT toString(src_ip) AS src, count() AS sessions, countIf(${DENIED}) AS denied, uniqCombined(dst_port) AS ports, any(src_location) AS location, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE.traffic} ${tIn.c.where} AND (${DIRECTION_SQL}) = 'inbound' GROUP BY src ORDER BY denied DESC, sessions DESC LIMIT 15`, tIn.params),
    tr.q('threat signatures against this asset', `SELECT threat_name AS name, any(severity) AS severity, any(action) AS action, count() AS events, uniqCombined(src_ip) AS sources FROM ${TABLE.threat} ${hIn.c.where} AND threat_name != '' GROUP BY name ORDER BY events DESC LIMIT 15`, hIn.params),
    tr.q('outbound ports', `SELECT dst_port AS port, application, count() AS sessions, countIf(${DENIED}) AS denied FROM ${TABLE.traffic} ${tOut.c.where} GROUP BY port, application ORDER BY sessions DESC LIMIT 10`, tOut.params),
    tr.q('inbound timeline', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${iv} SECOND)) AS t, count() AS sessions, countIf(${DENIED}) AS denied, uniqCombined(src_ip) AS sources FROM ${TABLE.traffic} ${tIn.c.where} GROUP BY t ORDER BY t`, tIn.params),
    tr.q('first and last seen (retained history)', `SELECT toUnixTimestamp(min(event_time)) AS first_ever, toUnixTimestamp(max(event_time)) AS last_ever FROM ${TABLE.traffic} WHERE (dst_ip = {__ip:String} OR src_ip = {__ip:String}) AND event_time >= now() - INTERVAL 90 DAY`, { __ip: ip }),
  ])
  const alerts = await all<any>(`SELECT id, investigation_id, category, severity, risk, status, suppressed, assignee, first_seen, last_seen, observations FROM ml_alerts WHERE asset = ? OR dst_ip = ? ORDER BY last_seen DESC LIMIT 50`, ip, ip)
  const risk = await all<any>(`SELECT ((last_seen + 19800) / 86400) * 86400 - 19800 AS day, max(risk) AS max_risk, count(*) AS alerts FROM ml_alerts WHERE (asset = ? OR dst_ip = ?) AND last_seen > ? GROUP BY day ORDER BY day`, ip, ip, Math.floor(Date.now() / 1000) - 30 * 86400)
  const settings = await getSettings()
  const environments = Object.entries(settings.environments ?? {}).filter(([, cidrs]) => cidrs.some((c) => inCidr(ip, c))).map(([n]) => n)
  const row = (r: any) => r.rows[0] ?? {}
  const srv = viewOf(await loadIndex(), { asset: ip })
  return tr.reply({
    asset: ip, server: srv, window: s, environments, zone_inbound: row(inSum).zone ?? null, zone_outbound: row(outSum).zone ?? null,
    inbound: row(inSum), outbound: row(outSum), threats: row(threatSum),
    services: services.rows, top_sources: sources.rows, threat_signatures: threatSigs.rows, outbound_ports: outPorts.rows,
    timeline: { interval_sec: iv, rows: timeline.rows }, history: row(hist),
    alerts: { rows: alerts, open: alerts.filter((a: any) => ['new', 'acknowledged', 'investigating'].includes(a.status) && !a.suppressed).length }, risk_30d: risk,
    telemetry: { available: ['firewall traffic logs', 'firewall threat logs'], not_available: NOT_AVAILABLE },
    note: 'Observed services are firewall-identified applications and ports seen in logs. The server name, environment, role and criticality come only from the server inventory; environment names in the CIDR lists under Notifications are a separate, older mechanism.',
  })
}
