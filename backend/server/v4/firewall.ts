// Firewall Analysis, one section per request so a page only pays for the panels it shows.
import { ApiError } from '../ch.ts'
import { Trace, bucketFor, num } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { ALLOWED, DENIED, TABLE, T_ENFORCED, clamp, compile } from './model.ts'

export const firewall: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const section = String(b.section ?? '')
  const T = TABLE.traffic, H = TABLE.threat
  const span = s.to - s.from
  const limit = clamp(b.limit, 5, 100, 15)
  const c = compile('traffic', s)
  const hc = compile('threat', s)
  const out = (data: Record<string, unknown>) => tr.reply({ section, window: { from: s.from, to: s.to }, ...data })

  switch (section) {
    case 'devices': {
      const [t, h] = await Promise.all([
        tr.q('traffic by device', `SELECT firewall_host, serial_number, device_name, vsys, count() AS events, sum(bytes) AS bytes, sum(packets) AS packets, countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied, uniqCombined(rule_name) AS rules, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${c.where} GROUP BY firewall_host, serial_number, device_name, vsys ORDER BY events DESC`, c.params),
        hc.impossible ? Promise.resolve({ rows: [] as any[] }) : tr.q('threats by device', `SELECT firewall_host, serial_number, count() AS threats, countIf(severity IN ('critical','high')) AS critical_high, countIf(${T_ENFORCED}) AS enforced FROM ${TABLE.threat} ${hc.where} GROUP BY firewall_host, serial_number`, hc.params),
      ])
      const th = new Map(h.rows.map((x: any) => [`${x.firewall_host}|${x.serial_number}`, x]))
      return out({ rows: t.rows.map((x: any) => ({ ...x, threats: num(th.get(`${x.firewall_host}|${x.serial_number}`)?.threats), critical_high: num(th.get(`${x.firewall_host}|${x.serial_number}`)?.critical_high) })) })
    }
    case 'trend': {
      const iv = bucketFor(span, 96)
      const r = await tr.q('allow/deny trend by firewall', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${c.p.add('UInt32', iv)} SECOND)) AS t, firewall_host, count() AS events, countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied, sum(bytes) AS bytes FROM ${T} ${c.where} GROUP BY t, firewall_host ORDER BY t`, c.params)
      const th = hc.impossible ? { rows: [] as any[] } : await tr.q('threat trend by firewall', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${hc.p.add('UInt32', iv)} SECOND)) AS t, firewall_host, count() AS threats FROM ${H} ${hc.where} GROUP BY t, firewall_host ORDER BY t`, hc.params)
      return out({ interval: iv, traffic: r.rows, threats: th.rows })
    }
    case 'rules': {
      const [vol, deny] = await Promise.all([
        tr.q('top rules by volume', `SELECT rule_name AS key, toString(any(rule_uuid)) AS uuid, count() AS events, sum(bytes) AS bytes, countIf(${ALLOWED}) AS allowed, countIf(${DENIED}) AS denied, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${c.where} AND rule_name != '' GROUP BY rule_name ORDER BY sum(bytes) DESC LIMIT ${limit}`, c.params),
        tr.q('top rules by deny', `SELECT rule_name AS key, toString(any(rule_uuid)) AS uuid, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets, topK(1)(dst_port)[1] AS top_port, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${c.where} AND ${DENIED} AND rule_name != '' GROUP BY rule_name ORDER BY denied DESC LIMIT ${limit}`, c.params),
      ])
      // usage trend for the busiest rules
      const iv = bucketFor(span, 72)
      const keys = vol.rows.slice(0, 5).map((x: any) => String(x.key))
      let trend: any[] = []
      if (keys.length) {
        const k2 = compile('traffic', s, [], 'r')
        const ph = keys.map((k) => k2.p.str(k)).join(',')
        const tt = await tr.q('rule usage trend', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${k2.p.add('UInt32', iv)} SECOND)) AS t, rule_name AS key, count() AS events FROM ${T} ${k2.where} AND rule_name IN (${ph}) GROUP BY t, key ORDER BY t`, k2.params)
        trend = tt.rows
      }
      return out({ by_volume: vol.rows, by_deny: deny.rows, trend, trend_interval: iv, trend_keys: keys })
    }
    case 'apps_ports': {
      const [allowed, denied, ports] = await Promise.all([
        tr.q('apps allowed', `SELECT application AS key, count() AS events, sum(bytes) AS bytes FROM ${T} ${c.where} AND ${ALLOWED} GROUP BY key ORDER BY events DESC LIMIT ${limit}`, c.params),
        tr.q('apps denied', `SELECT application AS key, count() AS events FROM ${T} ${c.where} AND ${DENIED} GROUP BY key ORDER BY events DESC LIMIT ${limit}`, c.params),
        tr.q('denied destination ports', `SELECT dst_port AS port, any(protocol) AS protocol, count() AS events, uniqCombined(src_ip) AS sources, topK(1)(application)[1] AS application FROM ${T} ${c.where} AND ${DENIED} GROUP BY dst_port ORDER BY events DESC LIMIT ${limit}`, c.params),
      ])
      return out({ apps_allowed: allowed.rows, apps_denied: denied.rows, denied_ports: ports.rows })
    }
    case 'zones': {
      const [zones, ifs, addr] = await Promise.all([
        tr.q('zone matrix', `SELECT src_zone, dst_zone, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied FROM ${T} ${c.where} GROUP BY src_zone, dst_zone ORDER BY events DESC LIMIT 40`, c.params),
        tr.q('interface matrix', `SELECT in_interface, out_interface, count() AS events, sum(bytes) AS bytes FROM ${T} ${c.where} GROUP BY in_interface, out_interface ORDER BY events DESC LIMIT 40`, c.params),
        tr.q('address analysis', `SELECT uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS destinations, uniqCombined(src_ip, dst_ip) AS pairs FROM ${T} ${c.where}`, c.params),
      ])
      return out({ zones: zones.rows, interfaces: ifs.rows, addresses: addr.rows[0] })
    }
    case 'nat': {
      const [tot, src, dst] = await Promise.all([
        tr.q('nat totals', `SELECT count() AS events, countIf(nat_src_ip NOT IN ('', '0.0.0.0') AND nat_src_ip != src_ip) AS src_nat, countIf(nat_dst_ip NOT IN ('', '0.0.0.0') AND nat_dst_ip != dst_ip) AS dst_nat, countIf(nat_src_port != 0 AND nat_src_port != src_port) AS src_port_translated FROM ${T} ${c.where}`, c.params),
        tr.q('source nat pairs', `SELECT src_ip, nat_src_ip, count() AS events, sum(bytes) AS bytes FROM ${T} ${c.where} AND nat_src_ip NOT IN ('', '0.0.0.0') AND nat_src_ip != src_ip GROUP BY src_ip, nat_src_ip ORDER BY events DESC LIMIT ${limit}`, c.params),
        tr.q('destination nat pairs', `SELECT dst_ip, nat_dst_ip, any(nat_dst_port) AS nat_dst_port, count() AS events, sum(bytes) AS bytes FROM ${T} ${c.where} AND nat_dst_ip NOT IN ('', '0.0.0.0') AND nat_dst_ip != dst_ip GROUP BY dst_ip, nat_dst_ip ORDER BY events DESC LIMIT ${limit}`, c.params),
      ])
      return out({ totals: tot.rows[0], source_nat: src.rows, destination_nat: dst.rows })
    }
    case 'freshness': {
      // Missing or delayed logs: per firewall, newest event and ingest times, and minutes with no events between the first and last event of the last 6 h.
      const lookback = Math.min(span, 6 * 3600)
      const fc = compile('traffic', { from: s.to - lookback, to: s.to })
      const [fresh, mins] = await Promise.all([
        tr.q('freshness by firewall', `SELECT firewall_host, serial_number, toUnixTimestamp(max(event_time)) AS latest_event, toUnixTimestamp(max(ingest_time)) AS latest_ingest, toUnixTimestamp(now()) AS server_now FROM ${T} WHERE event_time >= now() - INTERVAL 2 DAY GROUP BY firewall_host, serial_number`),
        tr.q('events per minute', `SELECT firewall_host, toUnixTimestamp(toStartOfMinute(event_time)) AS m, count() AS n FROM ${T} ${fc.where} GROUP BY firewall_host, m ORDER BY firewall_host, m`, fc.params),
      ])
      const byFw = new Map<string, number[]>()
      for (const r of mins.rows) { const a = byFw.get(r.firewall_host) ?? []; a.push(num(r.m)); byFw.set(r.firewall_host, a) }
      const minGap = clamp(b.minGapMinutes, 2, 120, 3)
      const gaps: { firewall_host: string; from: number; to: number; minutes: number }[] = []
      for (const [fw, ms] of byFw) for (let i = 1; i < ms.length; i++) { const d = (ms[i] - ms[i - 1]) / 60; if (d > minGap) gaps.push({ firewall_host: fw, from: ms[i - 1] + 60, to: ms[i], minutes: d - 1 }) }
      return out({ devices: fresh.rows, gaps: gaps.sort((a, z) => z.to - a.to).slice(0, 30), gap_threshold_minutes: minGap, lookback_seconds: lookback, note: 'A gap means no events were received for that long. On a quiet network that is not necessarily a fault; compare with Data Health.' })
    }
    case 'audit': {
      // Configuration / system / administrator logs are not part of the traffic or threat tables. Report what exists, do not infer.
      const [a, bq] = await Promise.all([
        tr.q('traffic log types', `SELECT log_type AS key, count() AS events FROM ${T} WHERE event_time >= now() - INTERVAL 1 DAY GROUP BY key`),
        tr.q('threat log types', `SELECT log_type AS key, log_subtype AS subtype, count() AS events FROM ${H} WHERE event_time >= now() - INTERVAL 30 DAY GROUP BY key, subtype`),
      ])
      return out({ traffic_log_types: a.rows, threat_log_types: bq.rows, config_logs_available: false, reason: 'Only TRAFFIC and THREAT logs are ingested. Configuration-change and administrator (CONFIG / SYSTEM) logs are not collected, so no configuration audit view is possible. Changes are not inferred from traffic.' })
    }
    default:
      throw new ApiError('bad_request', `Unknown firewall section "${section}"`, 400)
  }
}
