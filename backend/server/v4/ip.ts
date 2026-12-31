// IP Intelligence: everything the logs say about one address, plus the global search suggestions.
import { ApiError } from '../ch.ts'
import { Trace, SEV_COLS, bucketFor, num } from './common.ts'
import { ensureLocationIndex } from './geoApi.ts'
import { classifyLocation, decorateLoc, ipScope } from './geo.ts'
import { scopeOf, type H } from './explore.ts'
import { cachedView } from '../intel/service.ts'
import { DENIED, T_ENFORCED, TABLE, clamp, compile, sel, type Scope } from './model.ts'

const IP_RE = /^[0-9a-fA-F:.]{2,45}$/

export const ipProfile: H = async (b, ctx) => {
  await ensureLocationIndex()
  const tr = new Trace(ctx)
  const ip = String(b.ip ?? '').trim()
  if (!IP_RE.test(ip)) throw new ApiError('bad_request', 'A valid IPv4 or IPv6 address is required', 400)
  const scope = scopeOf(b)
  const { scope: addrScope, family } = ipScope(ip)
  if (family === 0) throw new ApiError('bad_request', `"${ip}" is not a valid IP address`, 400)
  const s: Scope = { from: scope.from, to: scope.to } // the page's own filters do not apply: the profile is about the address
  const iv = bucketFor(s.to - s.from, 72)

  const role = (kind: 'traffic' | 'threat', col: 'src_ip' | 'dst_ip') => {
    const c = compile(kind, s, [`${col} = {__ip:String}`])
    return { c, params: { ...c.params, __ip: ip }, peer: col === 'src_ip' ? 'dst_ip' : 'src_ip', col, kind }
  }
  const rs = { ts: role('traffic', 'src_ip'), td: role('traffic', 'dst_ip'), hs: role('threat', 'src_ip'), hd: role('threat', 'dst_ip') }

  const trafficAgg = (r: typeof rs.ts) => tr.q(`traffic as ${r.col}`, `
    SELECT count() AS events, uniqCombined(${r.peer}) AS peers, sum(bytes) AS bytes, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received, sum(packets) AS packets,
      countIf(action = 'allow') AS allowed, countIf(${DENIED}) AS denied,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen,
      argMax(${r.col === 'src_ip' ? 'src_location' : 'dst_location'}, event_time) AS location, argMax(${r.col === 'src_ip' ? 'src_zone' : 'dst_zone'}, event_time) AS zone
    FROM ${TABLE.traffic} ${r.c.where}`, r.params)
  const threatAgg = (r: typeof rs.hs) => tr.q(`threat as ${r.col}`, `
    SELECT count() AS events, ${SEV_COLS}, uniqCombined(${r.peer}) AS peers, uniqCombined(threat_id) AS signatures, countIf(${T_ENFORCED}) AS enforced,
      toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen,
      argMax(${r.col === 'src_ip' ? 'src_location' : 'dst_location'}, event_time) AS location
    FROM ${TABLE.threat} ${r.c.where}`, r.params)

  // ports / apps / protocols / rules / peers, per role
  const topBy = (r: typeof rs.ts, expr: string, label: string, extra = '') => tr.q(`${r.kind} ${r.col}: ${label}`,
    `SELECT ${expr} AS key, count() AS events${r.kind === 'traffic' ? ', sum(bytes) AS bytes' : ''}${extra} FROM ${TABLE[r.kind]} ${r.c.where} AND ${expr} != '' GROUP BY key ORDER BY events DESC LIMIT 10`, r.params)
  const portExpr = (r: typeof rs.ts) => `toString(dst_port)`
  const [tsA, tdA, hsA, hdA] = await Promise.all([trafficAgg(rs.ts), trafficAgg(rs.td), threatAgg(rs.hs), threatAgg(rs.hd)])

  const [portsOut, portsIn, appsOut, appsIn, protos, rules, peersOut, peersIn, tpeers, sigs, nat] = await Promise.all([
    topBy(rs.ts, portExpr(rs.ts), 'dst ports contacted'),
    topBy(rs.td, portExpr(rs.td), 'dst ports reached'),
    topBy(rs.ts, 'application', 'apps as source'),
    topBy(rs.td, 'application', 'apps as destination'),
    topBy(rs.ts, 'protocol', 'protocols'),
    topBy(rs.ts, 'rule_name', 'rules'),
    topBy(rs.ts, 'dst_ip', 'peers as source', ', countIf(' + DENIED + ') AS denied, any(dst_location) AS location'),
    topBy(rs.td, 'src_ip', 'peers as destination', ', countIf(' + DENIED + ') AS denied, any(src_location) AS location'),
    topBy(rs.hs, 'dst_ip', 'threat targets'),
    topBy(rs.hs, 'threat_name', 'signatures as source', ', any(severity) AS severity'),
    topBy(rs.td, 'nat_dst_ip', 'destination NAT'),
  ])
  const hsig = await topBy(rs.hd, 'threat_name', 'signatures as target', ', any(severity) AS severity')

  // timeline across both roles (traffic and threat)
  const both = (kind: 'traffic' | 'threat') => {
    const c = compile(kind, s, [`(src_ip = {__ip:String} OR dst_ip = {__ip:String})`])
    return { c, params: { ...c.params, __ip: ip, __iv: iv } }
  }
  const tb = both('traffic'), hb = both('threat')
  const bucket = `toUnixTimestamp(toStartOfInterval(event_time, INTERVAL {__iv:UInt32} SECOND))`
  const [tl, hl, recentT, recentH] = await Promise.all([
    tr.q('ip traffic timeline', `SELECT ${bucket} AS t, count() AS events, countIf(${DENIED}) AS denied, sum(bytes) AS bytes FROM ${TABLE.traffic} ${tb.c.where} GROUP BY t ORDER BY t`, tb.params),
    tr.q('ip threat timeline', `SELECT ${bucket} AS t, count() AS events FROM ${TABLE.threat} ${hb.c.where} GROUP BY t ORDER BY t`, hb.params),
    tr.q('recent traffic', `SELECT ${['event_time', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'application', 'action', 'rule', 'bytes', 'session_id', 'sequence_number', 'serial_number', 'src_country', 'dst_country'].map((x) => sel(x, 'traffic')).join(', ')} FROM ${TABLE.traffic} ${tb.c.where} ORDER BY event_time DESC LIMIT 15`, tb.params),
    tr.q('recent threats', `SELECT ${['event_time', 'severity', 'threat_name', 'threat_id', 'src_ip', 'dst_ip', 'dst_port', 'action', 'session_id', 'sequence_number', 'serial_number'].map((x) => sel(x, 'threat')).join(', ')} FROM ${TABLE.threat} ${hb.c.where} ORDER BY event_time DESC LIMIT 15`, hb.params),
  ])

  const place = (x: any) => ({ ...x, country: classifyLocation(x.location).name, country_kind: classifyLocation(x.location).kind })
  const asSrc = tsA.rows[0], asDst = tdA.rows[0]
  const tsAgg = num(asSrc?.events) ? place(asSrc) : null, tdAgg = num(asDst?.events) ? place(asDst) : null
  const loc = (tsAgg ?? tdAgg)?.location ?? hsA.rows[0]?.location ?? hdA.rows[0]?.location
  const seenAny = num(asSrc?.events) + num(asDst?.events) + num(hsA.rows[0]?.events) + num(hdA.rows[0]?.events) > 0
  const first = Math.min(...[asSrc, asDst, hsA.rows[0], hdA.rows[0]].filter((x) => num(x?.events)).map((x) => num(x.first_seen)))
  const last = Math.max(0, ...[asSrc, asDst, hsA.rows[0], hdA.rows[0]].filter((x) => num(x?.events)).map((x) => num(x.last_seen)))
  const zones = [...new Set([asSrc?.zone, asDst?.zone].filter(Boolean))]
  const natObserved = nat.rows.filter((r: any) => r.key && r.key !== ip)

  return tr.reply({
    ip, family: `IPv${family}`, address_scope: addrScope, seen: seenAny,
    classification: {
      basis: 'IP address range (RFC 1918 / loopback / link-local / CGNAT / multicast / reserved) and firewall zones observed for this address',
      internal: addrScope === 'private' || addrScope === 'loopback' || addrScope === 'link-local' || addrScope === 'cgnat',
      zones_observed: zones,
      destination_nat: natObserved.length ? `Observed as a destination with NAT translation to ${natObserved.slice(0, 3).map((r: any) => r.key).join(', ')}` : null,
    },
    location: { raw: loc ?? null, ...(loc != null ? { country: classifyLocation(loc).name, kind: classifyLocation(loc).kind } : {}), region: null, city: null, asn: null, organization: null },
    // cache only: this heavy query never waits on, or triggers, an external call. The page asks /api/v4/intel/ip for a live lookup.
    reputation: await cachedView(ip).catch(() => null),
    first_seen: Number.isFinite(first) ? first : null, last_seen: last || null, window: { from: s.from, to: s.to },
    traffic_as_source: tsAgg, traffic_as_destination: tdAgg,
    threats_as_source: num(hsA.rows[0]?.events) ? place(hsA.rows[0]) : null, threats_as_target: num(hdA.rows[0]?.events) ? place(hdA.rows[0]) : null,
    top: {
      ports_contacted: portsOut.rows, ports_reached: portsIn.rows, apps_as_source: appsOut.rows, apps_as_destination: appsIn.rows, protocols: protos.rows, rules: rules.rows,
      peers_as_source: peersOut.rows.map(place), peers_as_destination: peersIn.rows.map(place), threat_targets: tpeers.rows, signatures_as_source: sigs.rows, signatures_as_target: hsig.rows,
    },
    timeline: { interval: iv, traffic: tl.rows, threats: hl.rows },
    recent: { traffic: decorateLoc(recentT.rows), threats: decorateLoc(recentH.rows) },
  })
}
