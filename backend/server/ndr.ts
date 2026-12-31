// Platform health, data-source status and the firewall's own threat events (threat_logs).
// Everything here is read from ClickHouse (including its system tables) or from this process. Nothing is simulated: a component
// that cannot be measured is reported as "unknown" or "not_configured" with the reason, never as healthy.
import { pool } from './auth/db.ts'
import { ApiError, query } from './ch.ts'
import { config, T } from './config.ts'
import type { Handler } from './routes.ts'

export type Status = 'healthy' | 'degraded' | 'down' | 'unknown' | 'not_configured'
const STARTED = Date.now()
const qid = (s: string) => `\`${s.replace(/`/g, '')}\``
const DB = config.database
const THREAT_TABLE = process.env.CH_THREAT_TABLE ?? 'threat_logs'
export const TH = `${qid(DB)}.${qid(THREAT_TABLE)}`

/** Seconds since the newest event decides freshness. Thresholds are deliberately generous: a quiet lab is not an outage. */
export const freshness = (ageSec: number | null): Status => (ageSec === null ? 'unknown' : ageSec <= 300 ? 'healthy' : ageSec <= 3600 ? 'degraded' : 'down')
const short = (s: unknown, n = 240) => String(s ?? '').split('\n')[0].replace(/\s+/g, ' ').slice(0, n)

// ---- detection-engine bookkeeping (updated by soc.ts after each run) ----
export const engine = { lastRunAt: 0, lastDurationMs: 0, lastError: '' as string, runs: 0, errors: 0, lastAlerts: 0 }
export function recordEngineRun(ms: number, alerts: number, error?: string) {
  engine.runs++; engine.lastRunAt = Math.floor(Date.now() / 1000); engine.lastDurationMs = ms; engine.lastAlerts = alerts
  if (error) { engine.errors++; engine.lastError = short(error) } else engine.lastError = ''
}

interface TableStat { latestEvent: number | null; latestIngest: number | null; last5m: number; today: number; total: number | null; error?: string }

async function tableStat(table: string): Promise<TableStat> {
  const fq = `${qid(DB)}.${qid(table)}`
  try {
    // bounded by event_time so ClickHouse prunes partitions; the two-day window covers "today" in UTC plus the previous day
    const r = await query(
      `SELECT toUnixTimestamp(max(event_time)) AS latest_event, toUnixTimestamp(max(ingest_time)) AS latest_ingest,
         countIf(event_time >= now() - INTERVAL 5 MINUTE) AS last5m, countIf(event_time >= toStartOfDay(now())) AS today
       FROM ${fq} WHERE event_time >= now() - INTERVAL 2 DAY`,
    )
    let latest = Number(r.rows[0]?.latest_event) || null
    let ingest = Number(r.rows[0]?.latest_ingest) || null
    if (!latest) {
      // nothing in two days: the newest event is older, find it (still a single-column scan)
      const o = await query(`SELECT toUnixTimestamp(max(event_time)) AS latest_event, toUnixTimestamp(max(ingest_time)) AS latest_ingest FROM ${fq}`)
      latest = Number(o.rows[0]?.latest_event) || null
      ingest = Number(o.rows[0]?.latest_ingest) || null
    }
    const tot = await query(`SELECT total_rows FROM system.tables WHERE database = {d:String} AND name = {t:String}`, { d: DB, t: table })
    return { latestEvent: latest, latestIngest: ingest, last5m: Number(r.rows[0]?.last5m) || 0, today: Number(r.rows[0]?.today) || 0, total: tot.rows[0]?.total_rows == null ? null : Number(tot.rows[0].total_rows) }
  } catch (e) {
    return { latestEvent: null, latestIngest: null, last5m: 0, today: 0, total: null, error: short((e as Error).message) }
  }
}

export interface KafkaStat { table: string; topics: string[]; consumers: number; messagesRead: number; lastPoll: number | null; lastCommit: number | null; lastException: { at: number; text: string } | null }

export async function kafkaStats(): Promise<{ stats: KafkaStat[]; error?: string }> {
  try {
    const r = await query(
      `SELECT table, arrayStringConcat(arrayDistinct(flatten(groupArray(\`assignments.topic\`))), ',') AS topics, count() AS consumers, sum(num_messages_read) AS messages_read,
         toUnixTimestamp(max(last_poll_time)) AS last_poll, toUnixTimestamp(max(last_commit_time)) AS last_commit,
         toUnixTimestamp(max(arrayMax(\`exceptions.time\`))) AS exc_at,
         argMax(arrayElement(\`exceptions.text\`, -1), arrayMax(\`exceptions.time\`)) AS exc_text
       FROM system.kafka_consumers WHERE database = {d:String} GROUP BY table`,
      { d: DB },
    )
    return {
      stats: r.rows.map((x) => ({
        table: String(x.table), topics: String(x.topics ?? '').split(',').filter(Boolean), consumers: Number(x.consumers), messagesRead: Number(x.messages_read),
        lastPoll: Number(x.last_poll) > 86400 ? Number(x.last_poll) : null, lastCommit: Number(x.last_commit) > 86400 ? Number(x.last_commit) : null,
        lastException: Number(x.exc_at) > 86400 ? { at: Number(x.exc_at), text: short(x.exc_text) } : null,
      })),
    }
  } catch (e) {
    return { stats: [], error: short((e as Error).message) }
  }
}

const now = () => Math.floor(Date.now() / 1000)

export interface Component { key: string; name: string; status: Status; summary: string; metrics: Record<string, number | string | null>; error?: string }

export const health: Handler = async () => {
  const t0 = Date.now()
  let ch: Component
  let version: string | null = null
  try {
    const r = await query(`SELECT version() AS version, uptime() AS uptime`)
    version = String(r.rows[0]?.version)
    ch = { key: 'clickhouse', name: 'ClickHouse', status: 'healthy', summary: `Version ${version}`, metrics: { latency_ms: Date.now() - t0, uptime_sec: Number(r.rows[0]?.uptime) } }
  } catch (e) {
    ch = { key: 'clickhouse', name: 'ClickHouse', status: 'down', summary: 'Query failed', metrics: { latency_ms: null }, error: short((e as Error).message) }
  }

  const [traffic, kafka] = ch.status === 'down' ? [null, { stats: [] as KafkaStat[], error: 'ClickHouse unavailable' }] : await Promise.all([tableStat(config.table), kafkaStats()])

  const t = now()
  const age = traffic?.latestEvent ? t - traffic.latestEvent : null
  const ingestion: Component = traffic
    ? {
        key: 'ingestion', name: 'Ingestion pipeline', status: traffic.error ? 'unknown' : freshness(age),
        summary: traffic.error ? 'Could not measure' : age === null ? 'No events' : age <= 300 ? 'Events are arriving' : `No new events for ${Math.round(age / 60)} min`,
        metrics: { last_event: traffic.latestEvent, last_event_age_sec: age, events_per_sec_5m: Math.round((traffic.last5m / 300) * 100) / 100, events_today: traffic.today, ingest_lag_sec: traffic.latestEvent && traffic.latestIngest ? Math.max(0, traffic.latestIngest - traffic.latestEvent) : null, total_rows: traffic.total },
        error: traffic.error,
      }
    : { key: 'ingestion', name: 'Ingestion pipeline', status: 'unknown', summary: 'ClickHouse unavailable', metrics: {} }

  const exc = kafka.stats.flatMap((k) => (k.lastException ? [{ table: k.table, ...k.lastException }] : [])).sort((a, b) => b.at - a.at)[0] ?? null
  const kafkaComp: Component = kafka.error
    ? { key: 'kafka', name: 'Kafka (ClickHouse consumers)', status: 'unknown', summary: 'Consumer state not readable', metrics: {}, error: kafka.error }
    : !kafka.stats.length
      ? { key: 'kafka', name: 'Kafka (ClickHouse consumers)', status: 'not_configured', summary: 'No Kafka-engine tables in this database', metrics: {} }
      : {
          key: 'kafka', name: 'Kafka (ClickHouse consumers)', status: exc && t - exc.at < 3600 ? 'degraded' : 'healthy',
          summary: exc ? `Last consumer exception ${Math.round((t - exc.at) / 60)} min ago on ${exc.table}` : 'No consumer exceptions',
          metrics: { consumers: kafka.stats.reduce((a, k) => a + k.consumers, 0), messages_read: kafka.stats.reduce((a, k) => a + k.messagesRead, 0), last_poll: Math.max(...kafka.stats.map((k) => k.lastPoll ?? 0)) || null, last_commit: Math.max(...kafka.stats.map((k) => k.lastCommit ?? 0)) || null, consumer_lag: null },
          error: exc ? `Last consumer exception: ${exc.text}` : undefined,
        }

  let pgOk = true
  let pgMs: number | null = null
  try { const p0 = Date.now(); await pool.query('SELECT 1'); pgMs = Date.now() - p0 } catch { pgOk = false }
  const backend: Component = {
    key: 'backend', name: 'NDR backend', status: pgOk ? 'healthy' : 'degraded', summary: pgOk ? 'API and auth store reachable' : 'Auth/workflow database unreachable',
    metrics: { uptime_sec: Math.floor((Date.now() - STARTED) / 1000), postgres_latency_ms: pgMs, memory_mb: Math.round(process.memoryUsage().rss / 1048576) },
  }

  const det: Component = engine.runs === 0
    ? { key: 'detection', name: 'Detection engine', status: 'unknown', summary: 'No detection run since the backend started', metrics: { runs: 0 } }
    : { key: 'detection', name: 'Detection engine', status: engine.lastError ? 'degraded' : 'healthy', summary: engine.lastError ? 'Last run failed' : `Last run produced ${engine.lastAlerts} alerts`, metrics: { last_run: engine.lastRunAt, last_run_ms: engine.lastDurationMs, runs: engine.runs, errors: engine.errors }, error: engine.lastError || undefined }

  const components = [ch, kafkaComp, backend, det, ingestion]
  const rank: Record<Status, number> = { healthy: 0, not_configured: 0, unknown: 1, degraded: 2, down: 3 }
  const overall = components.reduce<Status>((w, c) => (rank[c.status] > rank[w] ? c.status : w), 'healthy')
  return { data: { overall, components, clickhouse_version: version, table: `${DB}.${config.table}` }, meta: [] }
}

/** Sources the UI lists. A source is "configured" only when its table exists; nothing else is ever shown as connected. */
const SOURCES: { key: string; name: string; tables: RegExp; kind: string; sparse?: boolean }[] = [
  { key: 'paloalto_traffic', name: 'Palo Alto Firewall — traffic', tables: new RegExp(`^${config.table}$`), kind: 'firewall' },
  { key: 'paloalto_threat', name: 'Palo Alto Firewall — threat', tables: new RegExp(`^${THREAT_TABLE}$`), kind: 'firewall', sparse: true },
  { key: 'zeek', name: 'Zeek', tables: /zeek/i, kind: 'sensor' },
  { key: 'suricata', name: 'Suricata', tables: /suricata/i, kind: 'sensor' },
  { key: 'netflow', name: 'NetFlow / IPFIX', tables: /netflow|ipfix/i, kind: 'flow' },
  { key: 'dns', name: 'DNS', tables: /^dns|_dns/i, kind: 'dns' },
  { key: 'pcap', name: 'PCAP', tables: /pcap/i, kind: 'capture' },
]

export const dataSources: Handler = async () => {
  const tables = await query(`SELECT name, engine FROM system.tables WHERE database = {d:String}`, { d: DB })
  const names = tables.rows.map((r) => String(r.name))
  const kafka = await kafkaStats()
  const out = []
  for (const s of SOURCES) {
    const table = names.find((n) => s.tables.test(n) && !/_kafka$|_mv$/.test(n))
    if (!table) { out.push({ key: s.key, name: s.name, kind: s.kind, status: 'not_configured' as Status, table: null, last_event: null, events_per_sec: null, events_today: null, errors: null, detail: 'No table for this source exists in the database.' }); continue }
    const st = await tableStat(table)
    const age = st.latestEvent ? now() - st.latestEvent : null
    const k = kafka.stats.find((x) => x.table === `${table.replace(/_logs$/, '')}_kafka`)
    // Connection health comes from the consumer when there is one (a sparse stream such as threat events is quiet by nature, so event age alone
    // would misreport it); a source with no consumer can only be judged by how recent its newest event is.
    let status: Status = st.error ? 'unknown' : freshness(age)
    let detail = st.error ?? (age !== null && age > 300 ? `Newest event is ${Math.round(age / 60)} min old.` : undefined)
    if (!st.error && k) {
      const pollAge = k.lastPoll ? now() - k.lastPoll : null
      const recentError = k.lastException && now() - k.lastException.at < 3600
      status = pollAge === null ? 'unknown' : pollAge > 300 || recentError ? 'degraded' : s.sparse ? 'healthy' : freshness(age) === 'down' ? 'degraded' : 'healthy'
      detail = pollAge === null ? 'Consumer has not polled.' : pollAge > 300 ? `Consumer last polled ${Math.round(pollAge / 60)} min ago.` : detail
    }
    out.push({
      key: s.key, name: s.name, kind: s.kind, table, status, last_event: st.latestEvent, last_event_age_sec: age,
      events_per_sec: Math.round((st.last5m / 300) * 100) / 100, events_today: st.today, total_rows: st.total,
      errors: k?.lastException ? 1 : 0, last_error: k?.lastException ? { at: k.lastException.at, text: k.lastException.text } : null, detail,
    })
  }
  return { data: out, meta: [] }
}

// ---- threat events (the firewall's own detections) ----
const SEVS = ['critical', 'high', 'medium', 'low', 'informational']
const IP = /^[0-9a-fA-F:.]{2,45}$/

/** Time range plus a small whitelist of equality filters; every value is a bound parameter. */
function threatWhere(b: Record<string, any>) {
  const from = Math.floor(Number(b.scope?.from)), to = Math.ceil(Number(b.scope?.to))
  if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) throw new ApiError('bad_request', 'scope.from/scope.to are required epoch seconds', 400)
  const p: Record<string, string | number> = { from, to }
  const w = ['event_time >= toDateTime({from:UInt32}, \'UTC\')', 'event_time < toDateTime({to:UInt32}, \'UTC\')']
  for (const f of (b.scope?.filters ?? []) as { field: string; op: string; value: any }[]) {
    if (!['src_ip', 'dst_ip'].includes(f.field) || f.op !== '=' || typeof f.value !== 'string' || !IP.test(f.value)) continue
    w.push(`${f.field} = {${f.field}:String}`); p[f.field] = f.value
  }
  return { where: `WHERE ${w.join(' AND ')}`, p }
}

export const threatEvents: Handler = async (b) => {
  const { where, p } = threatWhere(b)
  const limit = Math.min(500, Math.max(1, Math.floor(Number(b.limit)) || 100))
  const [rows, bySev] = await Promise.all([
    query(`SELECT toUnixTimestamp(event_time) AS time, src_ip, dst_ip, dst_port, application, action, threat_name, threat_id, threat_category, severity, direction, url_or_filename, rule_name, session_id
           FROM ${TH} ${where} ORDER BY event_time DESC LIMIT ${limit}`, p),
    query(`SELECT severity, count() AS events, uniq(src_ip) AS sources FROM ${TH} ${where} GROUP BY severity`, p),
  ])
  return { data: { rows: rows.rows, bySeverity: bySev.rows }, meta: [rows.meta, bySev.meta] }
}

export { SEVS }
