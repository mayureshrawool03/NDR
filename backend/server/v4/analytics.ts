// Network Analytics. Every finding carries a `classification`:
//   observed     - a fact read directly from the logs (counts, sums, first/last seen)
//   rule         - a fixed, visible threshold applied to observed facts
//   statistical  - a deviation from a baseline computed from the same data (method stated)
//   intel        - a match against external threat intelligence (none is integrated, so this never appears)
// No machine-learning model is used or implied.
import { ApiError } from '../ch.ts'
import { Trace, bucketFor, num, SEV_COLS } from './common.ts'
import { classifyLocation } from './geo.ts'
import { ensureLocationIndex } from './geoApi.ts'
import { scopeOf, type H } from './explore.ts'
import { DENIED, DIRECTION_SQL, EXTERNAL_ZONES, TABLE, clamp, compile, type Scope } from './model.ts'

type Classification = 'observed' | 'rule' | 'statistical' | 'intel'
const median = (a: number[]) => { if (!a.length) return 0; const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2 }

const EXT = EXTERNAL_ZONES.map((z) => `'${z}'`).join(',')
const OUTBOUND = `(src_zone NOT IN (${EXT}) AND dst_zone IN (${EXT}) AND src_zone != '')`

export const analytics: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const section = String(b.section ?? '')
  const P = (b.params ?? {}) as Record<string, unknown>
  const span = s.to - s.from
  const base: Scope = { ...s, from: s.from - span, to: s.from }
  const T = TABLE.traffic
  const limit = clamp(b.limit, 5, 100, 25)

  const out = (classification: Classification, title: string, method: string, thresholds: Record<string, unknown>, rows: unknown[], extra: Record<string, unknown> = {}) =>
    tr.reply({ section, classification, title, method, thresholds, rows, window: { from: s.from, to: s.to }, ...extra })

  switch (section) {
    case 'top_talkers': {
      const c = compile('traffic', s)
      const by = (col: 'src_ip' | 'dst_ip') => tr.q(`top talkers ${col}`, `SELECT ${col} AS key, count() AS events, sum(bytes) AS bytes, sum(packets) AS packets, uniqCombined(${col === 'src_ip' ? 'dst_ip' : 'src_ip'}) AS peers, countIf(${DENIED}) AS denied FROM ${T} ${c.where} GROUP BY key ORDER BY sum(bytes) DESC LIMIT ${limit}`, c.params)
      const [src, dst] = await Promise.all([by('src_ip'), by('dst_ip')])
      return out('observed', 'Top talkers', 'Sums over the selected window, ordered by bytes.', {}, [], { sources: src.rows, destinations: dst.rows })
    }
    case 'pairs': {
      const c = compile('traffic', s)
      const r = await tr.q('frequent pairs', `SELECT src_ip, dst_ip, dst_port, any(protocol) AS protocol, topK(1)(application)[1] AS application, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${c.where} GROUP BY src_ip, dst_ip, dst_port ORDER BY events DESC LIMIT ${limit}`, c.params)
      return out('observed', 'Frequent source → destination pairs', 'Event counts per (source, destination, destination port).', {}, r.rows)
    }
    case 'denied_spikes': {
      const iv = bucketFor(span, 120)
      const c = compile('traffic', s)
      const r = await tr.q('denied per bucket', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${c.p.add('UInt32', iv)} SECOND)) AS t, count() AS events, countIf(${DENIED}) AS denied FROM ${T} ${c.where} GROUP BY t ORDER BY t`, c.params)
      const xs = r.rows.map((x) => num(x.denied))
      const med = median(xs), mad = median(xs.map((x) => Math.abs(x - med)))
      const zMin = Number(P.z ?? 3.5), minDenied = clamp(P.min_denied, 1, 1e9, 100)
      // modified z-score (Iglewicz & Hoaglin): 0.6745 * (x - median) / MAD
      const flagged = r.rows.map((x) => ({ ...x, z: mad > 0 ? (0.6745 * (num(x.denied) - med)) / mad : null })).filter((x) => x.z != null && x.z >= zMin && num((x as any).denied) >= minDenied)
      return out('statistical', 'Denied-traffic spikes', 'Modified z-score of denied events per time bucket against the median and MAD of all buckets in the selected window.', { z_min: zMin, min_denied: minDenied, bucket_seconds: iv }, flagged,
        { series: r.rows, baseline: { median: med, mad }, note: mad === 0 ? 'The window is too uniform (MAD = 0) for a z-score; nothing is flagged.' : undefined })
    }
    case 'repeated_denied': {
      const min = clamp(P.min_events, 2, 1e9, 500)
      const c = compile('traffic', s, [DENIED])
      const r = await tr.q('repeated denied by source', `SELECT src_ip AS key, any(src_location) AS location, count() AS denied, uniqCombined(dst_ip) AS targets, uniqCombined(dst_port) AS ports, topK(1)(rule_name)[1] AS rule, topK(1)(dst_port)[1] AS top_port, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${c.where} GROUP BY src_ip HAVING denied >= ${c.p.add('UInt64', min)} ORDER BY denied DESC LIMIT ${limit}`, c.params)
      await ensureLocationIndex()
      return out('rule', 'Repeated denied connections', 'Sources with at least N denied events in the window.', { min_events: min }, r.rows.map((x) => ({ ...x, country: classifyLocation(x.location).name })))
    }
    case 'high_volume': {
      const min = clamp(P.min_bytes, 1, Number.MAX_SAFE_INTEGER, 500 * 1024 * 1024)
      const outboundOnly = P.outbound_only === true || P.outbound_only === 'true'
      const c = compile('traffic', s, [`bytes >= {__min:UInt64}`, ...(outboundOnly ? [OUTBOUND] : [])])
      const r = await tr.q('high-volume sessions', `SELECT toUnixTimestamp(event_time) AS event_time, src_ip, src_port, dst_ip, dst_port, protocol, application, action, bytes, bytes_sent, bytes_received, elapsed_sec, src_zone, dst_zone, dst_location, rule_name AS rule, session_id, toString(sequence_number) AS sequence_number, serial_number FROM ${T} ${c.where} ORDER BY bytes DESC LIMIT ${limit}`, { ...c.params, __min: min })
      return out('rule', 'High-volume transfers', 'Individual sessions whose total bytes meet the threshold.', { min_bytes: min, outbound_only: outboundOnly }, r.rows.map((x) => ({ ...x, country: classifyLocation(x.dst_location).name })))
    }
    case 'external_repeat': {
      const minMin = clamp(P.min_active_minutes, 2, 1440, 30)
      const c = compile('traffic', s, [OUTBOUND])
      const r = await tr.q('repeated external communication', `SELECT src_ip, dst_ip, dst_port, topK(1)(application)[1] AS application, any(dst_location) AS location, count() AS events, uniqCombined(toStartOfMinute(event_time)) AS active_minutes, sum(bytes) AS bytes, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${c.where} GROUP BY src_ip, dst_ip, dst_port HAVING active_minutes >= ${c.p.add('UInt64', minMin)} ORDER BY active_minutes DESC, events DESC LIMIT ${limit}`, c.params)
      await ensureLocationIndex()
      return out('rule', 'Repeated communication with external hosts', `Outbound (from a non-${EXTERNAL_ZONES.join('/')} zone to ${EXTERNAL_ZONES.join('/')}) flows active in at least N distinct minutes. Repetition is not evidence of malicious intent.`, { min_active_minutes: minMin }, r.rows.map((x) => ({ ...x, country: classifyLocation(x.location).name })))
    }
    case 'unusual_ports':
    case 'new_destinations':
    case 'country_shift': {
      // novelty vs the immediately preceding window of equal length; if retention has no earlier data the baseline is empty and we say so
      const cur = compile('traffic', s, [], 'c'), prv = compile('traffic', base, [], 'b')
      const cov = await tr.q('baseline coverage', `SELECT count() AS n, toUnixTimestamp(min(event_time)) AS first FROM ${T} ${prv.where}`, prv.params)
      const baselineRows = num(cov.rows[0]?.n)
      const baseInfo = { from: base.from, to: base.to, rows: baselineRows }
      if (!baselineRows) return out('statistical', 'No baseline available', 'The preceding window of equal length has no data (outside retention), so novelty cannot be judged.', {}, [], { baseline: baseInfo })
      if (section === 'unusual_ports') {
        const minEv = clamp(P.min_events, 1, 1e9, 10)
        const r = await tr.q('new destination ports', `SELECT dst_port AS port, any(protocol) AS protocol, topK(2)(application) AS apps, count() AS events, uniqCombined(src_ip) AS sources, countIf(${DENIED}) AS denied FROM ${T} ${cur.where} AND dst_port NOT IN (SELECT dst_port FROM ${T} ${prv.where} GROUP BY dst_port) GROUP BY dst_port HAVING events >= ${cur.p.add('UInt64', minEv)} ORDER BY events DESC LIMIT ${limit}`, { ...cur.params, ...prv.params })
        return out('statistical', 'Destination ports not seen in the baseline', 'Ports with traffic in the selected window and none in the preceding window of the same length.', { min_events: minEv }, r.rows, { baseline: baseInfo })
      }
      if (section === 'new_destinations') {
        const minEv = clamp(P.min_events, 1, 1e9, 5)
        const r = await tr.q('new external destinations', `SELECT dst_ip AS key, any(dst_location) AS location, topK(1)(dst_port)[1] AS top_port, topK(1)(application)[1] AS application, count() AS events, uniqCombined(src_ip) AS sources, sum(bytes) AS bytes, toUnixTimestamp(min(event_time)) AS first_seen FROM ${T} ${cur.where} AND ${OUTBOUND} AND dst_ip NOT IN (SELECT dst_ip FROM ${T} ${prv.where} AND ${OUTBOUND} GROUP BY dst_ip) GROUP BY dst_ip HAVING events >= ${cur.p.add('UInt64', minEv)} ORDER BY events DESC LIMIT ${limit}`, { ...cur.params, ...prv.params })
        await ensureLocationIndex()
        return out('statistical', 'New or rarely observed external destinations', 'Outbound destinations contacted in the selected window and absent from the preceding window of equal length. New is not the same as suspicious.', { min_events: minEv }, r.rows.map((x) => ({ ...x, country: classifyLocation(x.location).name })), { baseline: baseInfo })
      }
      const minEv = clamp(P.min_events, 1, 1e9, 100), ratio = Number(P.min_ratio ?? 3)
      await ensureLocationIndex()
      const both = (c: ReturnType<typeof compile>) => tr.q('country events', `SELECT loc, sum(n) AS events FROM (SELECT src_location AS loc, count() AS n FROM ${T} ${c.where} GROUP BY loc UNION ALL SELECT dst_location, count() FROM ${T} ${c.where} GROUP BY dst_location) GROUP BY loc`, c.params)
      const [a, z] = await Promise.all([both(cur), both(prv)])
      const merge = (rows: any[]) => { const m = new Map<string, number>(); for (const x of rows) { const l = classifyLocation(x.loc); if (l.kind !== 'country') continue; m.set(l.key, (m.get(l.key) ?? 0) + num(x.events)) } return m }
      const mc = merge(a.rows), mp = merge(z.rows)
      const rows = [...mc.entries()].map(([key, now]) => { const before = mp.get(key) ?? 0; return { key, events: now, baseline_events: before, ratio: before ? now / before : null, new_country: before === 0 } })
        .filter((x) => x.events >= minEv && (x.new_country || (x.ratio ?? 0) >= ratio || (x.ratio ?? 1) <= 1 / ratio)).sort((p, q) => q.events - p.events).slice(0, limit)
      return out('statistical', 'Changes in country communication patterns', 'Events per country (source or destination) vs the preceding window of equal length; flagged when the ratio is at least R times higher or lower, or the country is new.', { min_events: minEv, min_ratio: ratio }, rows, { baseline: baseInfo })
    }
    case 'repeated_signatures': {
      const min = clamp(P.min_events, 2, 1e9, 3)
      const c = compile('threat', s)
      if (c.impossible) return out('rule', 'Repeated threat signatures', '', {}, [])
      const r = await tr.q('repeated signatures', `SELECT threat_id, any(threat_name) AS threat_name, any(threat_category) AS category, any(severity) AS severity, count() AS events, uniqCombined(src_ip) AS sources, uniqCombined(dst_ip) AS targets, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE.threat} ${c.where} GROUP BY threat_id HAVING events >= ${c.p.add('UInt64', min)} ORDER BY events DESC LIMIT ${limit}`, c.params)
      return out('rule', 'Repeated threat signatures', 'Signatures that fired at least N times in the window.', { min_events: min }, r.rows)
    }
    case 'period_compare': {
      const iv = bucketFor(span, 48)
      const run = async (sc: Scope, prefix: string) => {
        const t = compile('traffic', sc, [], prefix), h = compile('threat', sc, [], prefix + 'h')
        const [x, y] = await Promise.all([
          tr.q('period traffic', `SELECT intDiv(toUnixTimestamp(event_time) - ${Math.floor(sc.from)}, ${iv}) AS i, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied FROM ${T} ${t.where} GROUP BY i ORDER BY i`, t.params),
          h.impossible ? Promise.resolve({ rows: [] as any[] }) : tr.q('period threats', `SELECT intDiv(toUnixTimestamp(event_time) - ${Math.floor(sc.from)}, ${iv}) AS i, count() AS events FROM ${TABLE.threat} ${h.where} GROUP BY i ORDER BY i`, h.params),
        ])
        return { traffic: x.rows, threat: y.rows }
      }
      const [cur, prv] = await Promise.all([run(s, 'c'), run(base, 'b')])
      return out('observed', 'Selected period vs the period before it', 'Buckets are aligned by offset from the start of each window.', { bucket_seconds: iv }, [], { current: cur, previous: prv, previous_window: { from: base.from, to: base.to }, interval: iv })
    }
    case 'severity_by_hour': {
      const c = compile('threat', s)
      if (c.impossible) return out('observed', 'Threat severity over time', '', {}, [])
      const iv = bucketFor(span, 48)
      const r = await tr.q('threat severity series', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${c.p.add('UInt32', iv)} SECOND)) AS t, ${SEV_COLS} FROM ${TABLE.threat} ${c.where} GROUP BY t ORDER BY t`, c.params)
      return out('observed', 'Threat severity over time', 'Counts per severity per bucket.', { bucket_seconds: iv }, r.rows)
    }
    case 'direction_mix': {
      const c = compile('traffic', s)
      const r = await tr.q('direction mix', `SELECT d AS key, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied FROM (SELECT bytes, action, ${DIRECTION_SQL} AS d FROM ${T} ${c.where}) GROUP BY d ORDER BY events DESC`, c.params)
      return out('observed', 'Traffic direction', `Derived from firewall zones: ${EXTERNAL_ZONES.join(', ')} = outside; an empty zone gives "unknown".`, { external_zones: EXTERNAL_ZONES }, r.rows)
    }
    default:
      throw new ApiError('bad_request', `Unknown analytics section "${section}"`, 400)
  }
}
