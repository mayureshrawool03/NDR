// Data Health. Separates three things the old consoles blurred together:
//   1. what the data says   (newest event, rates, counts)
//   2. what the pipeline says (Kafka consumer polls / commits / exceptions, ingest lag)
//   3. what we cannot know   (reported as "unknown", never as healthy)
// A lack of new events is NOT reported as a failure by itself: it is a failure only if the consumers also look unhealthy.
import { pool } from '../auth/db.ts'
import { query } from '../ch.ts'
import { config } from '../config.ts'
import { kafkaStats, type KafkaStat } from '../ndr.ts'
import { Trace, num, requestStats, startedAt } from './common.ts'
import type { H } from './explore.ts'
import { classifyLocation } from './geo.ts'
import { TABLE, type Kind } from './model.ts'

type Verdict = 'flowing' | 'quiet' | 'suspect' | 'unknown'
const nowSec = () => Math.floor(Date.now() / 1000)

function verdict(kind: Kind, ageSec: number | null, k: KafkaStat | undefined, kafkaErr?: string): { verdict: Verdict; reasons: string[] } {
  const reasons: string[] = []
  // threat events are sparse by nature: a few hours without one is normal; traffic usually flows every second
  const flowingWithin = kind === 'traffic' ? 120 : 6 * 3600
  if (ageSec == null) return { verdict: 'unknown', reasons: ['No events are stored for this log type.'] }
  if (ageSec <= flowingWithin) return { verdict: 'flowing', reasons: [`Newest event is ${fmtAge(ageSec)} old (limit for "flowing": ${fmtAge(flowingWithin)}).`] }
  reasons.push(`Newest event is ${fmtAge(ageSec)} old.`)
  if (kafkaErr || !k) { reasons.push(kafkaErr ? `Kafka consumer state could not be read (${kafkaErr}).` : 'No Kafka consumer is registered for this table.'); reasons.push('A quiet source and a stalled pipeline cannot be told apart from here.'); return { verdict: 'unknown', reasons } }
  const pollAge = k.lastPoll ? nowSec() - k.lastPoll : null
  const excAge = k.lastException ? nowSec() - k.lastException.at : null
  if (pollAge == null || pollAge > 300) { reasons.push(pollAge == null ? 'The consumer has never polled.' : `The consumer last polled ${fmtAge(pollAge)} ago.`); return { verdict: 'suspect', reasons } }
  if (excAge != null && excAge < 3600) { reasons.push(`The consumer reported an error ${fmtAge(excAge)} ago: ${k.lastException!.text}`); return { verdict: 'suspect', reasons } }
  reasons.push(`The Kafka consumer is polling (last poll ${fmtAge(pollAge ?? 0)} ago) with no recent errors, so the source is probably just not sending new ${kind} logs. This is not proof.`)
  return { verdict: 'quiet', reasons }
}
const fmtAge = (s: number) => (s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 129600 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} d`)

export const health: H = async (_b, ctx) => {
  const tr = new Trace(ctx)
  // ClickHouse round trip: three pings, report the median
  const pings: number[] = []
  let chVersion: string | null = null, chError: string | null = null
  for (let i = 0; i < 3; i++) {
    const t0 = Date.now()
    try { const r = await query<{ v: string }>('SELECT version() AS v'); chVersion = r.rows[0]?.v ?? null; pings.push(Date.now() - t0) } catch (e) { chError = (e as Error).message; break }
  }
  pings.sort((a, b) => a - b)
  const clickhouse = { ok: !chError, version: chVersion, ping_ms: pings.length ? pings[Math.floor(pings.length / 2)] : null, error: chError }
  if (chError) return tr.reply({ server_time: nowSec(), clickhouse, tables: {}, api: requestStats(), uptime_sec: Math.floor((Date.now() - startedAt) / 1000), summary: { level: 'down', headline: 'ClickHouse is unreachable', detail: chError } })

  const kafka = await kafkaStats()
  const tableOf = (kind: Kind) => (kind === 'traffic' ? config.table : (process.env.CH_THREAT_TABLE ?? 'threat_logs'))
  const out: Record<string, unknown> = {}
  for (const kind of ['traffic', 'threat'] as Kind[]) {
    const T = TABLE[kind]
    const [now, perMin, sizes, lag] = await Promise.all([
      tr.q(`${kind} freshness`, `SELECT toUnixTimestamp(max(event_time)) AS latest_event, toUnixTimestamp64Milli(max(ingest_time)) / 1000 AS latest_ingest,
          countIf(event_time >= now() - INTERVAL 1 MINUTE) AS m1, countIf(event_time >= now() - INTERVAL 5 MINUTE) AS m5, countIf(event_time >= now() - INTERVAL 15 MINUTE) AS m15,
          countIf(event_time >= now() - INTERVAL 60 MINUTE) AS m60, count() AS h24, toUnixTimestamp(now()) AS server_now
        FROM ${T} WHERE event_time >= now() - INTERVAL 24 HOUR`),
      tr.q(`${kind} per minute (60 min)`, `SELECT toUnixTimestamp(toStartOfMinute(event_time)) AS t, count() AS n FROM ${T} WHERE event_time >= now() - INTERVAL 60 MINUTE GROUP BY t ORDER BY t`),
      tr.q(`${kind} retention`, `SELECT sum(rows) AS rows, min(min_time) AS oldest, max(max_time) AS newest, sum(bytes_on_disk) AS bytes FROM system.parts WHERE database = {d:String} AND table = {t:String} AND active`, { d: config.database, t: tableOf(kind) }),
      tr.q(`${kind} ingest lag`, `SELECT quantile(0.5)(toUnixTimestamp64Milli(ingest_time) / 1000 - toUnixTimestamp(event_time)) AS p50, quantile(0.95)(toUnixTimestamp64Milli(ingest_time) / 1000 - toUnixTimestamp(event_time)) AS p95 FROM ${T} WHERE event_time >= now() - INTERVAL 5 MINUTE`),
    ])
    let latest = num(now.rows[0]?.latest_event) || null
    if (!latest) { const o = await tr.q(`${kind} newest event (all time)`, `SELECT toUnixTimestamp(max(event_time)) AS latest FROM ${T}`); latest = num(o.rows[0]?.latest) || null }
    const serverNow = num(now.rows[0]?.server_now) || nowSec()
    const age = latest ? serverNow - latest : null
    const k = kafka.stats.find((x) => x.table === `${kind}_kafka`)
    const v = verdict(kind, age, k, kafka.error)
    out[kind] = {
      table: tableOf(kind), latest_event: latest, age_sec: age, latest_ingest: num(now.rows[0]?.latest_ingest) || null,
      counts: { last_1m: num(now.rows[0]?.m1), last_5m: num(now.rows[0]?.m5), last_15m: num(now.rows[0]?.m15), last_60m: num(now.rows[0]?.m60), last_24h: num(now.rows[0]?.h24) },
      per_minute: perMin.rows,
      ingest_lag_sec: { p50: lag.rows[0]?.p50 == null || Number.isNaN(Number(lag.rows[0].p50)) ? null : Number(lag.rows[0].p50), p95: lag.rows[0]?.p95 == null || Number.isNaN(Number(lag.rows[0].p95)) ? null : Number(lag.rows[0].p95) },
      retention: { rows: num(sizes.rows[0]?.rows), oldest: sizes.rows[0]?.oldest ?? null, newest: sizes.rows[0]?.newest ?? null, bytes: num(sizes.rows[0]?.bytes) },
      kafka: k ? { consumers: k.consumers, topics: k.topics, messages_read: k.messagesRead, last_poll: k.lastPoll, last_commit: k.lastCommit, last_exception: k.lastException } : null,
      kafka_error: kafka.error ?? null,
      ...v,
    }
  }

  // GeoIP coverage and field completeness: measured on the last hour of traffic, and on all stored threats
  const [geoT, geoH, fieldsT, fieldsH, badLoc] = await Promise.all([
    tr.q('geo coverage (traffic, 1 h)', `SELECT loc, sum(n) AS n FROM (SELECT src_location AS loc, count() AS n FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 1 HOUR GROUP BY loc UNION ALL SELECT dst_location, count() FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 1 HOUR GROUP BY dst_location) GROUP BY loc`),
    tr.q('geo coverage (threat)', `SELECT loc, sum(n) AS n FROM (SELECT src_location AS loc, count() AS n FROM ${TABLE.threat} GROUP BY loc UNION ALL SELECT dst_location, count() FROM ${TABLE.threat} GROUP BY dst_location) GROUP BY loc`),
    tr.q('field completeness (traffic, 1 h)', `SELECT count() AS n, countIf(application = '') AS no_app, countIf(rule_name = '') AS no_rule, countIf(src_zone = '' OR dst_zone = '') AS no_zone, countIf(src_user = '') AS no_user, countIf(toUnixTimestamp(start_time) = 0) AS no_start, countIf(bytes = 0) AS zero_bytes, countIf(src_location = '' OR dst_location = '') AS no_location, countIf(protocol = '') AS no_protocol, countIf(session_id = 0) AS no_session FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 1 HOUR`),
    tr.q('field completeness (threat)', `SELECT count() AS n, countIf(threat_name = '') AS no_name, countIf(threat_id = 0) AS no_id, countIf(severity = '') AS no_severity, countIf(threat_category = '') AS no_category, countIf(application = '') AS no_app, countIf(toUnixTimestamp(event_time) = 0) AS bad_time, countIf(session_id = 0) AS no_session FROM ${TABLE.threat}`),
    tr.q('unrecognised location values', `SELECT loc, sum(n) AS n FROM (SELECT src_location AS loc, count() AS n FROM ${TABLE.threat} GROUP BY loc UNION ALL SELECT dst_location, count() FROM ${TABLE.threat} GROUP BY dst_location UNION ALL SELECT src_location, count() FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 1 HOUR GROUP BY src_location UNION ALL SELECT dst_location, count() FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 1 HOUR GROUP BY dst_location) GROUP BY loc`),
  ])
  const cover = (rows: any[]) => { const c: Record<string, number> = { country: 0, internal: 0, placeholder: 0, territory: 0, unknown: 0 }; let total = 0; for (const r of rows) { const k = classifyLocation(r.loc).kind; c[k] += num(r.n); total += num(r.n) } return { ...c, total, resolved_pct: total ? (c.country / total) * 100 : null } }
  const unrecognised = badLoc.rows.filter((r: any) => classifyLocation(r.loc).key.startsWith('Unrecognised')).sort((a: any, z: any) => num(z.n) - num(a.n)).slice(0, 8).map((r: any) => ({ value: String(r.loc).slice(0, 80), events: num(r.n) }))
  const pct = (a: unknown, n: unknown) => (num(n) ? (num(a) / num(n)) * 100 : null)
  const ft = fieldsT.rows[0] ?? {}, fh = fieldsH.rows[0] ?? {}

  let pgMs: number | null = null
  try { const t0 = Date.now(); await pool.query('SELECT 1'); pgMs = Date.now() - t0 } catch { pgMs = null }

  const t = out.traffic as any, h = out.threat as any
  const worst: Verdict = [t.verdict, h.verdict].includes('suspect') ? 'suspect' : [t.verdict, h.verdict].includes('unknown') ? 'unknown' : t.verdict === 'quiet' ? 'quiet' : 'flowing'
  const summary = {
    level: worst === 'suspect' ? 'warning' : worst === 'unknown' ? 'unknown' : 'ok',
    headline: worst === 'flowing' ? 'Logs are arriving' : worst === 'quiet' ? 'No new events, but the consumers look healthy' : worst === 'suspect' ? 'Ingestion may be stalled' : 'Cannot tell whether ingestion is healthy',
    detail: [`Traffic: ${t.verdict}. ${t.reasons[0] ?? ''}`, `Threat: ${h.verdict}. ${h.reasons[0] ?? ''}`].join(' '),
  }
  return tr.reply({
    server_time: nowSec(), uptime_sec: Math.floor((Date.now() - startedAt) / 1000), clickhouse, summary, tables: out,
    geo: { traffic_1h: cover(geoT.rows), threat: cover(geoH.rows), source: 'Firewall-recorded src/dst location strings' },
    fields: {
      traffic_1h: { events: num(ft.n), missing: { application: pct(ft.no_app, ft.n), rule: pct(ft.no_rule, ft.n), zone: pct(ft.no_zone, ft.n), user: pct(ft.no_user, ft.n), session_start: pct(ft.no_start, ft.n), location: pct(ft.no_location, ft.n), protocol: pct(ft.no_protocol, ft.n), session_id: pct(ft.no_session, ft.n) }, zero_bytes_pct: pct(ft.zero_bytes, ft.n) },
      threat_all: { events: num(fh.n), missing: { threat_name: pct(fh.no_name, fh.n), threat_id: pct(fh.no_id, fh.n), severity: pct(fh.no_severity, fh.n), category: pct(fh.no_category, fh.n), application: pct(fh.no_app, fh.n), session_id: pct(fh.no_session, fh.n) }, bad_time_pct: pct(fh.bad_time, fh.n) },
      unrecognised_locations: unrecognised,
      parsing_note: unrecognised.length ? 'Some location values are not country names or address ranges (for example a threat name or sequence number). That points to a column-position mismatch in the ClickHouse parsing view for that log subtype. Those events are shown with an "Unrecognised" location.' : null,
    },
    api: { ...requestStats(), postgres_ping_ms: pgMs, memory_mb: Math.round(process.memoryUsage().rss / 1048576) },
  })
}
