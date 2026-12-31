// Firewall system logs (`system_logs`) and configuration logs (`config_logs`), each filled from its own Kafka topic by its own materialized view.
// One section per request. Every value reaches ClickHouse as a bound parameter; column names come from the fixed lists below.
import { ApiError } from '../ch.ts'
import { config } from '../config.ts'
import { Trace, bucketFor } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { clamp } from './model.ts'

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'informational'])
// seq is sent as text: 64-bit sequence numbers lose precision as JSON numbers in the browser
const COMMON = 'toUnixTimestamp(event_time) AS t, event_type, device, toString(seqno) AS seq, action_flags, event_time_source, event_time_offset, parse_warnings, source, host, toUnixTimestamp(ingested_at) AS ingested'
const SYS_COLS = `${COMMON}, serial_number, subtype, event_id, module, severity, description, object, vsys`
const CFG_COLS = `${COMMON}, config_path, config_object, record_name`
const SEV_COUNTS = ['critical', 'high', 'medium', 'low', 'informational'].map((x) => `countIf(severity = '${x}') AS ${x}`).join(', ')

const str = (v: unknown, max = 200) => String(v ?? '').slice(0, max)

const SYS_TBL = `\`${config.database}\`.\`${config.systemTable}\``
const CFG_TBL = `\`${config.database}\`.\`${config.configTable}\``
const median = (a: number[]) => { if (!a.length) return null; const x = [...a].sort((p, q) => p - q); return x[Math.floor(x.length / 2)] }

function make(kind: 'system' | 'config'): H {
  const TBL = `\`${config.database}\`.\`${kind === 'system' ? config.systemTable : config.configTable}\``
  const SEARCH = kind === 'system' ? ['description', 'event_id', 'subtype', 'module'] : ['config_path', 'config_object']
  return async (b, ctx) => {
    const tr = new Trace(ctx)
    const section = String(b.section ?? '')
    const s = section === 'event' || section === 'analysis' ? { from: 0, to: 0 } : scopeOf(b) // the detail lookups are keyed by time + device + sequence, not by the page scope
    const params: Record<string, string | number> = { from: Math.floor(s.from), to: Math.floor(s.to) }
    const where: string[] = ['event_time >= fromUnixTimestamp({from:UInt32})', 'event_time < fromUnixTimestamp({to:UInt32})']
    if (kind === 'system') {
      const sevs = (Array.isArray(b.severity) ? b.severity : []).map((x) => str(x, 20)).filter((x) => SEVERITIES.has(x))
      if (sevs.length) { where.push('severity IN {sevs:Array(String)}'); params.sevs = `[${sevs.map((x) => `'${x}'`).join(',')}]` }
    }
    const device = str(b.device)
    if (device) { where.push('device = {device:String}'); params.device = device }
    const text = str(b.q)
    if (text) { where.push(`(${SEARCH.map((c) => `positionCaseInsensitive(${c}, {q:String}) > 0`).join(' OR ')})`); params.q = text }
    const W = `WHERE ${where.join(' AND ')}`
    const out = (data: Record<string, unknown>) => tr.reply({ section, available: true, window: { from: s.from, to: s.to }, ...data })

    try {
      switch (section) {
        case 'summary': {
          const iv = bucketFor(s.to - s.from, 96)
          const devs = tr.q('devices', `SELECT device AS key, count() AS events, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TBL} ${W} GROUP BY device ORDER BY events DESC LIMIT 20`, params)
          if (kind === 'system') {
            const [tot, trend, ids, d] = await Promise.all([
              tr.q('totals', `SELECT count() AS events, uniqExact(device) AS devices, countIf(severity IN ('critical','high')) AS critical_high, countIf(length(parse_warnings) > 0) AS with_warnings, uniqExact(event_id) AS event_ids, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TBL} ${W}`, params),
              tr.q('trend', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${iv} SECOND)) AS t, ${SEV_COUNTS} FROM ${TBL} ${W} GROUP BY t ORDER BY t`, params),
              tr.q('top events', `SELECT event_id AS key, any(subtype) AS subtype, any(severity) AS severity, count() AS events, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TBL} ${W} GROUP BY event_id ORDER BY events DESC LIMIT 15`, params),
              devs,
            ])
            return out({ totals: tot.rows[0], interval: iv, trend: trend.rows, top_events: ids.rows, devices: d.rows })
          }
          const [tot, trend, objs, d] = await Promise.all([
            tr.q('totals', `SELECT count() AS events, uniqExact(device) AS devices, uniqExact(config_object) AS objects, uniqExact(config_path) AS paths, countIf(length(parse_warnings) > 0) AS with_warnings, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TBL} ${W}`, params),
            tr.q('trend', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${iv} SECOND)) AS t, count() AS events FROM ${TBL} ${W} GROUP BY t ORDER BY t`, params),
            tr.q('top objects', `SELECT config_object AS key, count() AS events, uniqExact(device) AS devices, any(config_path) AS sample_path, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TBL} ${W} AND config_object != '' GROUP BY config_object ORDER BY events DESC LIMIT 15`, params),
            devs,
          ])
          return out({ totals: tot.rows[0], interval: iv, trend: trend.rows, top_objects: objs.rows, devices: d.rows })
        }
        case 'events': {
          const size = clamp(b.pageSize, 10, 200, 50)
          const offset = clamp(b.page, 0, 200, 0) * size
          if (offset > 10_000) throw new ApiError('bad_request', 'Offset too large; narrow the time range or add filters.', 400)
          const r = await tr.q('events', `SELECT ${kind === 'system' ? SYS_COLS : CFG_COLS} FROM ${TBL} ${W} ORDER BY event_time DESC, seqno DESC LIMIT ${size + 1} OFFSET ${offset}`, params)
          return out({ rows: r.rows.slice(0, size), has_more: r.rows.length > size, page_size: size })
        }
        case 'event': {
          const t = Math.floor(Number(b.t)); const seq = str(b.seq, 20)
          if (!Number.isFinite(t) || t <= 0 || !/^\d{0,20}$/.test(seq)) throw new ApiError('bad_request', 'A valid event reference (t, device, seq) is required.', 400)
          const r = await tr.q('event', `SELECT ${kind === 'system' ? SYS_COLS : CFG_COLS}, kafka_topic FROM ${TBL} WHERE device = {device:String} AND event_time >= fromUnixTimestamp({t:UInt32}) AND event_time < fromUnixTimestamp({t:UInt32}) + 1 AND seqno = {seq:UInt64} ORDER BY event_time LIMIT 5`, { device, t, seq: seq || '0' })
          return out({ row: r.rows[0] ?? null, matches: r.rows.length })
        }
        case 'analysis': {
          // The record itself plus live context from the tables: how often it happens, whether it recurs, and what else happened around it.
          const t = Math.floor(Number(b.t)); const seq = str(b.seq, 20)
          if (!Number.isFinite(t) || t <= 0 || !/^\d{0,20}$/.test(seq)) throw new ApiError('bad_request', 'A valid event reference (t, device, seq) is required.', 400)
          const one = await tr.q('event', `SELECT ${kind === 'system' ? SYS_COLS : CFG_COLS} FROM ${TBL} WHERE device = {device:String} AND event_time >= fromUnixTimestamp({t:UInt32}) AND event_time < fromUnixTimestamp({t:UInt32}) + 1 AND seqno = {seq:UInt64} ORDER BY event_time LIMIT 5`, { device, t, seq: seq || '0' })
          const row = one.rows[0]
          if (!row) return out({ row: null, matches: 0 })
          const at = 'fromUnixTimestamp({t:UInt32})'
          const base = { t, device }
          const soft = async <T,>(label: string, f: () => Promise<T>, fallback: T): Promise<T> => { try { return await f() } catch (e) { console.warn(`[sysconfig] ${label}: ${(e as Error).message}`); return fallback } } // the other table may not exist yet
          let stats: Record<string, unknown> = {}
          if (kind === 'system') {
            const key = row.event_id ? 'event_id' : 'subtype'; const val = row.event_id || row.subtype || ''
            const [st, all] = await Promise.all([
              tr.q('same event on this device', `SELECT count() AS n, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, groupArray(500)(toUnixTimestamp(event_time)) AS times, uniqExact(object) AS objects FROM ${TBL} WHERE device = {device:String} AND ${key} = {val:String} AND event_time >= ${at} - INTERVAL 1 DAY AND event_time < ${at} + INTERVAL 1 DAY`, { ...base, val }),
              tr.q('same event on all devices', `SELECT uniqExact(device) AS devices, count() AS n FROM ${TBL} WHERE ${key} = {val:String} AND event_time >= ${at} - INTERVAL 1 DAY AND event_time < ${at} + INTERVAL 1 DAY`, { ...base, val }),
            ])
            const times = ((st.rows[0]?.times as number[]) ?? []).sort((a, z) => a - z)
            stats = { window_hours: 48, count: Number(st.rows[0]?.n ?? 0), first_seen: st.rows[0]?.first_seen, last_seen: st.rows[0]?.last_seen, objects: Number(st.rows[0]?.objects ?? 0), median_gap_seconds: median(times.slice(1).map((x, i) => x - times[i])), devices_with_event: Number(all.rows[0]?.devices ?? 0), basis: key }
          } else {
            const key = row.config_object ? 'config_object' : 'config_path'; const val = row.config_object || row.config_path || ''
            const [st] = await Promise.all([
              tr.q('same object', `SELECT count() AS n, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, uniqExact(device) AS devices FROM ${TBL} WHERE ${key} = {val:String} AND event_time >= ${at} - INTERVAL 7 DAY AND event_time < ${at} + INTERVAL 7 DAY`, { ...base, val }),
            ])
            stats = { window_hours: 336, count: Number(st.rows[0]?.n ?? 0), first_seen: st.rows[0]?.first_seen, last_seen: st.rows[0]?.last_seen, devices_with_event: Number(st.rows[0]?.devices ?? 0), basis: key }
          }
          const win = `device = {device:String} AND event_time >= ${at} - INTERVAL 5 MINUTE AND event_time <= ${at} + INTERVAL 5 MINUTE`
          const nearSys = await soft('nearby system', async () => (await tr.q('system events around this time', `SELECT toUnixTimestamp(event_time) AS t, severity, subtype, event_id, description FROM ${SYS_TBL} WHERE ${win} ${kind === 'system' && row.event_id ? 'AND event_id != {self:String}' : ''} ORDER BY event_time LIMIT 15`, { ...base, self: row.event_id ?? '' })).rows, [] as any[])
          const nearCfg = await soft('nearby config', async () => (await tr.q('configuration records around this time', `SELECT toUnixTimestamp(event_time) AS t, config_object, config_path FROM ${CFG_TBL} WHERE ${win} ${kind === 'config' ? 'AND NOT (config_path = {self:String})' : ''} ORDER BY event_time LIMIT 15`, { ...base, self: row.config_path ?? '' })).rows, [] as any[])
          return out({ row, matches: one.rows.length, stats, near_system: nearSys, near_config: nearCfg })
        }
        default:
          throw new ApiError('bad_request', `Unknown section "${section}"`, 400)
      }
    } catch (e) {
      if (e instanceof ApiError && /UNKNOWN_TABLE|Code: 60|doesn't exist/i.test(e.message)) {
        return tr.reply({ section, available: false, reason: `Table ${config.database}.${kind === 'system' ? config.systemTable : config.configTable} does not exist yet. Run clickhouse_system_config_events.sql and start the firewall shipper with --${kind}-file.` })
      }
      throw e
    }
  }
}

export const systemLogs = make('system')
export const configLogs = make('config')
