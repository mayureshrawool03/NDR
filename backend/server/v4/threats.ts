// Threat Center: summary and single-threat investigation (with traffic correlation).
import { ApiError } from '../ch.ts'
import { Params } from '../sql.ts'
import { Trace, SEV_COLS, num } from './common.ts'
import { classifyLocation, decorateLoc } from './geo.ts'
import { identityWhere, scopeOf, type H } from './explore.ts'
import { DENIED, FIELD, T_ENFORCED, TABLE, clamp, compile, sel, type Filters, type Scope } from './model.ts'

const SEV_RANK_SQL = `multiIf(severity='critical',5,severity='high',4,severity='medium',3,severity='low',2,1)`
const SEV_NAME_SQL = `arrayElement(['informational','informational','low','medium','high','critical'], max(${SEV_RANK_SQL}) + 1)`

export const threatSummary: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const c = compile('threat', s)
  if (c.impossible) return tr.reply({ applicable: false })
  const T = TABLE.threat
  const run = (label: string, sql: string) => tr.q(label, sql, c.params)
  const [kpi, cat, sigs, act, ports, repeat, assets, pairs, apps, subtype] = await Promise.all([
    run('threat totals', `SELECT count() AS events, ${SEV_COLS}, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets, uniqCombined(threat_id) AS signatures, countIf(${T_ENFORCED}) AS enforced, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${c.where}`),
    run('threat categories', `SELECT threat_category AS key, count() AS events, ${SEV_COLS}, uniqCombined(src_ip) AS sources FROM ${T} ${c.where} GROUP BY key ORDER BY events DESC LIMIT 30`),
    run('top signatures', `SELECT threat_id, any(threat_name) AS threat_name, any(threat_category) AS category, ${SEV_NAME_SQL} AS severity, any(log_subtype) AS subtype,
        count() AS events, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets, topK(2)(action) AS actions,
        toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
        FROM ${T} ${c.where} GROUP BY threat_id, threat_name ORDER BY events DESC LIMIT 25`),
    run('threat actions', `SELECT action AS key, count() AS events FROM ${T} ${c.where} GROUP BY key ORDER BY events DESC`),
    run('targeted ports', `SELECT dst_port AS port, any(protocol) AS protocol, topK(2)(application) AS apps, count() AS events, uniqCombined(src_ip) AS sources FROM ${T} ${c.where} GROUP BY dst_port ORDER BY events DESC LIMIT 15`),
    run('repeat sources', `SELECT src_ip AS key, any(src_location) AS location, count() AS events, uniqCombined(threat_id) AS signatures, uniqCombined(dst_ip) AS targets, ${SEV_NAME_SQL} AS max_severity,
        toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
        FROM ${T} ${c.where} GROUP BY src_ip HAVING events >= 2 ORDER BY events DESC LIMIT 15`),
    run('targeted assets', `SELECT dst_ip AS key, any(nat_dst_ip) AS nat_dst_ip, any(dst_zone) AS zone, count() AS events, uniqCombined(src_ip) AS sources, uniqCombined(threat_id) AS signatures, ${SEV_NAME_SQL} AS max_severity
        FROM ${T} ${c.where} GROUP BY dst_ip ORDER BY events DESC LIMIT 15`),
    run('country pairs', `SELECT src_location AS src, dst_location AS dst, count() AS events FROM ${T} ${c.where} GROUP BY src, dst ORDER BY events DESC LIMIT 100`),
    run('apps and protocols', `SELECT application AS key, protocol, count() AS events FROM ${T} ${c.where} GROUP BY key, protocol ORDER BY events DESC LIMIT 15`),
    run('subtypes', `SELECT log_subtype AS key, count() AS events FROM ${T} ${c.where} GROUP BY key ORDER BY events DESC`),
  ])
  const srcC = new Map<string, any>()
  for (const r of pairs.rows) {
    const l = classifyLocation(r.src)
    const cur = srcC.get(l.key) ?? { key: l.key, name: l.name, kind: l.kind, events: 0 }
    cur.events += num(r.events); srcC.set(l.key, cur)
  }
  const withLoc = (rows: any[]) => rows.map((r) => ({ ...r, country: r.location != null ? classifyLocation(r.location).name : undefined }))
  return tr.reply({
    applicable: true, totals: kpi.rows[0], categories: cat.rows, signatures: sigs.rows, actions: act.rows, ports: ports.rows,
    repeat_sources: withLoc(repeat.rows), targeted_assets: assets.rows, source_countries: [...srcC.values()].sort((a, z) => z.events - a.events).slice(0, 15),
    applications: apps.rows, subtypes: subtype.rows,
  })
}

/** Rows shown as evidence next to a threat: bounded and ordered by time. */
const TRAFFIC_COLS = ['event_time', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'application', 'action', 'rule', 'bytes', 'packets', 'session_id', 'log_subtype', 'session_end_reason', 'sequence_number', 'serial_number', 'start_time', 'src_country', 'dst_country']
const THREAT_COLS = ['event_time', 'severity', 'threat_name', 'threat_id', 'threat_category', 'src_ip', 'dst_ip', 'dst_port', 'action', 'rule', 'application', 'session_id', 'sequence_number', 'serial_number']

export const threatDetail: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const p0 = new Params()
  const where = identityWhere('threat', b, p0)
  const base = await tr.q('threat event', `SELECT * REPLACE (toString(sequence_number) AS sequence_number) FROM (SELECT * FROM ${TABLE.threat} WHERE ${where.join(' AND ')} LIMIT 1)`, p0.vals)
  const ev = base.rows[0]
  if (!ev) throw new ApiError('bad_request', 'Threat event not found. It may have aged out of retention.', 404)
  const t = clamp(b.event_time, 1, 4_102_444_800, 0)
  const win = (lo: number, hi: number): Scope => ({ from: t - lo, to: t + hi })
  const srcIp = String(ev.src_ip), dstIp = String(ev.dst_ip), dstPort = num(ev.dst_port)
  const tcols = TRAFFIC_COLS.map((x) => sel(x, 'traffic')).join(', ')
  const hcols = THREAT_COLS.map((x) => sel(x, 'threat')).join(', ')

  // 1) The traffic session the firewall attached this threat to. Rule: same serial_number + session_id + src_ip + dst_ip + dst_port, from 1 h before the
  //    threat to 1 day after (a traffic log is written when the session ENDS, so it normally lands after the threat).
  const sc = compile('traffic', win(3600, 86400), [`serial_number = ${'{__s:String}'}`, `session_id = ${'{__i:UInt64}'}`, `src_ip = {__a:String}`, `dst_ip = {__d:String}`, `dst_port = {__p:UInt64}`])
  const sameSession = tr.q('correlated traffic session', `SELECT ${tcols} FROM ${TABLE.traffic} ${sc.where} ORDER BY event_time LIMIT 20`,
    { ...sc.params, __s: String(ev.serial_number), __i: num(ev.session_id), __a: srcIp, __d: dstIp, __p: dstPort })

  // 2) Activity between the same two hosts, 30 min either side (either direction), bucketed by minute and listed.
  const pc = compile('traffic', win(1800, 1800), [`((src_ip = {__a:String} AND dst_ip = {__d:String}) OR (src_ip = {__d:String} AND dst_ip = {__a:String}))`])
  const pairParams = { ...pc.params, __a: srcIp, __d: dstIp }
  const pairBuckets = tr.q('host-pair activity by minute', `SELECT toUnixTimestamp(toStartOfMinute(event_time)) AS t, count() AS events, countIf(${DENIED}) AS denied, sum(bytes) AS bytes FROM ${TABLE.traffic} ${pc.where} GROUP BY t ORDER BY t`, pairParams)
  const pairRows = tr.q('host-pair activity rows', `SELECT ${tcols} FROM ${TABLE.traffic} ${pc.where} ORDER BY event_time LIMIT 100`, pairParams)

  // 3) Everything else the source did in the hour around the event, by destination port (scanning / spreading context).
  const sw = compile('traffic', win(3600, 3600), [`src_ip = {__a:String}`])
  const srcAround = tr.q('source activity around event', `SELECT dst_port AS port, any(protocol) AS protocol, topK(2)(application) AS apps, count() AS events, countIf(${DENIED}) AS denied, uniqCombined(dst_ip) AS targets FROM ${TABLE.traffic} ${sw.where} GROUP BY dst_port ORDER BY events DESC LIMIT 12`, { ...sw.params, __a: srcIp })

  // 4) Same signature (threat_id) and other threats touching the same IPs, 7 days either side.
  const wide = win(7 * 86400, 7 * 86400)
  const sig = compile('threat', wide, [`threat_id = {__t:UInt64}`])
  const sameSig = tr.q('same signature', `SELECT count() AS events, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE.threat} ${sig.where}`, { ...sig.params, __t: num(ev.threat_id) })
  const sigRows = tr.q('same signature rows', `SELECT ${hcols} FROM ${TABLE.threat} ${sig.where} ORDER BY event_time DESC LIMIT 15`, { ...sig.params, __t: num(ev.threat_id) })
  const oc = compile('threat', wide, [`(src_ip IN ({__a:String},{__d:String}) OR dst_ip IN ({__a:String},{__d:String}))`, `threat_id != {__t:UInt64}`])
  const others = tr.q('other threats on same IPs', `SELECT ${hcols} FROM ${TABLE.threat} ${oc.where} ORDER BY event_time DESC LIMIT 20`, { ...oc.params, __a: srcIp, __d: dstIp, __t: num(ev.threat_id) })

  const [ss, pb, pr, sa, sg, sgr, ot] = await Promise.all([sameSession, pairBuckets, pairRows, srcAround, sameSig, sigRows, others])

  const known = new Map<string, string>()
  for (const f of Object.values(FIELD)) if (f.threat) known.set(f.threat, f.id)
  const fields = Object.entries(ev).filter(([c]) => known.has(c)).map(([c, v]) => ({ id: known.get(c)!, label: FIELD[known.get(c)!].label, group: FIELD[known.get(c)!].group, value: v }))
  const other = Object.fromEntries(Object.entries(ev).filter(([c]) => !known.has(c)))
  const srcLoc = classifyLocation(String(ev.src_location)), dstLoc = classifyLocation(String(ev.dst_location))

  const eq = (field: string, value: string | number) => ({ eq: { [field]: value } as Filters['eq'] })
  const suggested = [
    { title: 'All traffic from the source IP (±1 h)', kind: 'traffic', around: t, span: 3600, filters: { src_ip: srcIp } },
    { title: 'All traffic to the destination IP (±1 h)', kind: 'traffic', around: t, span: 3600, filters: { dst_ip: dstIp } },
    { title: 'Denied traffic from the source IP (±24 h)', kind: 'traffic', around: t, span: 86400, filters: { src_ip: srcIp, outcome: 'denied' } },
    { title: 'Other threats from the source IP (±7 d)', kind: 'threat', around: t, span: 7 * 86400, filters: { src_ip: srcIp } },
    { title: `Every event for signature ${ev.threat_id} (±7 d)`, kind: 'threat', around: t, span: 7 * 86400, filters: { threat_id: num(ev.threat_id) } },
    { title: `Traffic to port ${dstPort} on ${dstIp} (±1 h)`, kind: 'traffic', around: t, span: 3600, filters: { dst_ip: dstIp, dst_port: dstPort } },
  ]
  void eq
  return tr.reply({
    event: { fields, other, raw: ev.raw_message },
    evidence: {
      correlated_session: decorateLoc(ss.rows),
      correlation_rule: 'traffic log with the same firewall serial number, session ID, source IP, destination IP and destination port, from 1 h before to 1 day after the threat',
      host_pair_buckets: pb.rows, host_pair_rows: decorateLoc(pr.rows), source_ports_around: sa.rows,
      same_signature: sg.rows[0], same_signature_rows: sgr.rows, other_threats: ot.rows,
    },
    context: { src: { ip: srcIp, country: srcLoc.name, kind: srcLoc.kind, zone: ev.src_zone, port: ev.src_port }, dst: { ip: dstIp, country: dstLoc.name, kind: dstLoc.kind, zone: ev.dst_zone, port: dstPort, nat_ip: ev.nat_dst_ip, nat_port: ev.nat_dst_port }, rule: ev.rule_name, application: ev.application, protocol: ev.protocol, action: ev.action },
    suggested,
  })
}
