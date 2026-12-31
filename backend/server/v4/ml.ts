// Direction-aware traffic analytics, ML detections, baselines, model health and the IP behaviour view.
// Everything is read from ClickHouse (traffic_logs and the ndr_ml_* tables) or PostgreSQL (alert lifecycle). When an ML table or telemetry does not exist,
// the reply says so (`available: false` with the reason); nothing is substituted. This module only reads.
import { loadIndex } from '../inventory/store.ts'
import { viewOf } from '../inventory/targets.ts'
import { mapTargets, riskOf } from '../notify/enrich.ts'
import { all } from '../auth/db.ts'
import { briefs as aiBriefs } from '../ai/store.ts'
import { ApiError, query } from '../ch.ts'
import { config } from '../config.ts'
import { Trace, bucketFor, num, type Reply } from './common.ts'
import { DIRECTIONS, SERVER_ASSET, basisSql, directionSql, type Direction } from './direction.ts'
import { scopeOf, type H } from './explore.ts'
import { assess, inputFromIncident, missingTelemetry } from './assess.ts'
import { DENIED, SESSION_KEY, TABLE, clamp, compile, type Scope } from './model.ts'

const DB = `\`${config.database}\``
const ML = (t: string) => `${DB}.\`ndr_ml_${t}\``
const DIR = directionSql()
const iso2 = (t: number) => new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ')
const arrLit = (xs: string[]) => `[${xs.map((x) => `'${String(x).replace(/[^0-9A-Za-z_.:-]/g, '')}'`).join(',')}]`
const bad = (m: string) => new ApiError('bad_request', m, 400)
const isDir = (d: unknown): d is Direction => (DIRECTIONS as readonly string[]).includes(d as string)

// ------------------------------------------------------------- availability
let tableCache: { at: number; names: Set<string> } | null = null
async function mlTables(): Promise<Set<string>> {
  if (tableCache && Date.now() - tableCache.at < 30_000) return tableCache.names
  const r = await query<{ name: string }>(`SELECT name FROM system.tables WHERE database = {d:String} AND name LIKE 'ndr\\_ml\\_%'`, { d: config.database })
  tableCache = { at: Date.now(), names: new Set(r.rows.map((x) => x.name)) }
  return tableCache.names
}
const MISSING = 'The ML tables are not installed yet (db/migrations has not been applied) or this account cannot read them.'
async function need(...names: string[]) {
  const have = await mlTables()
  const miss = names.filter((n) => !have.has(`ndr_ml_${n}`))
  return miss.length ? `${MISSING} Missing: ${miss.map((n) => `ndr_ml_${n}`).join(', ')}.` : null
}
const unavailable = (tr: Trace, reason: string): Reply => tr.reply({ available: false, reason })

// -------------------------------------------------------- traffic by direction
const sides: Record<Direction, { asset: string; peer: string; peerLoc: string }> = {
  inbound: { asset: SERVER_ASSET, peer: 'src_ip', peerLoc: 'src_location' },
  outbound: { asset: 'src_ip', peer: 'dst_ip', peerLoc: 'dst_location' },
  east_west: { asset: 'src_ip', peer: 'dst_ip', peerLoc: 'dst_location' },
  unknown: { asset: 'src_ip', peer: 'dst_ip', peerLoc: 'dst_location' },
}
const REL_DIR: Record<string, string> = { inbound: 'in', outbound: 'out', east_west: 'ewc' }

export const trafficDirection: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const dir = String(b.direction ?? 'inbound')
  if (!isDir(dir)) throw bad('direction must be inbound, outbound, east_west or unknown')
  const span = s.to - s.from
  const iv = bucketFor(span, 96)
  const sd = sides[dir]
  const c = compile('traffic', s)
  const where = (extra = '') => `${c.where} AND ${DIR} = '${dir}'${extra}`
  const T = TABLE.traffic
  const limit = clamp(b.limit, 5, 50, 15)

  const [mix, kpi, series, peers, assets, ports, apps, proto, zones, basis] = await Promise.all([
    tr.q('direction mix', `SELECT ${DIR} AS direction, count() AS events, uniqCombined(${SESSION_KEY}) AS sessions, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down, countIf(${DENIED}) AS denied FROM ${T} ${c.where} GROUP BY direction`, c.params),
    tr.q('direction kpis', `SELECT count() AS events, uniqCombined(${SESSION_KEY}) AS sessions, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down, sum(packets) AS packets,
        uniqExact(${sd.peer}) AS peers, uniqExact(${sd.asset}) AS assets, countIf(${DENIED}) AS denied, countIf(action = 'allow') AS allowed,
        countIf(nat_src_ip NOT IN ('','0.0.0.0','::') OR nat_dst_ip NOT IN ('','0.0.0.0','::')) AS nat_translated, uniqExact(dst_port) AS dst_ports, uniqExact(application) AS applications,
        toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${where()}`, c.params),
    tr.q('direction series', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL ${iv} SECOND)) AS t, count() AS events, uniqCombined(${SESSION_KEY}) AS sessions, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down, countIf(${DENIED}) AS denied, uniqExact(${sd.peer}) AS peers
        FROM ${T} ${where()} GROUP BY t ORDER BY t`, c.params),
    tr.q('direction top peers', `SELECT ${sd.peer} AS key, any(${sd.peerLoc}) AS location, count() AS events, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down, uniqExact(${sd.asset}) AS assets, uniqExact(dst_port) AS ports, countIf(${DENIED}) AS denied,
        toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${T} ${where()} GROUP BY key ORDER BY ${dir === 'outbound' ? 'bytes_up' : 'events'} DESC LIMIT ${limit}`, c.params),
    tr.q('direction top assets', `SELECT ${sd.asset} AS key, count() AS events, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down, uniqExact(${sd.peer}) AS peers, uniqExact(dst_port) AS ports, countIf(${DENIED}) AS denied
        FROM ${T} ${where()} GROUP BY key ORDER BY ${dir === 'outbound' ? 'bytes_up' : 'events'} DESC LIMIT ${limit}`, c.params),
    tr.q('direction ports', `SELECT dst_port AS port, any(protocol) AS protocol, topK(1)(application)[1] AS application, count() AS events, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down, countIf(${DENIED}) AS denied FROM ${T} ${where()} GROUP BY dst_port ORDER BY events DESC LIMIT ${limit}`, c.params),
    tr.q('direction apps', `SELECT application AS key, count() AS events, sum(bytes_sent + bytes_received) AS bytes FROM ${T} ${where()} GROUP BY key ORDER BY events DESC LIMIT ${limit}`, c.params),
    tr.q('direction protocols', `SELECT protocol AS key, count() AS events FROM ${T} ${where()} GROUP BY key ORDER BY events DESC LIMIT 10`, c.params),
    tr.q('direction zones', `SELECT src_zone, dst_zone, count() AS events FROM ${T} ${where()} GROUP BY src_zone, dst_zone ORDER BY events DESC LIMIT 10`, c.params),
    tr.q('direction basis', `SELECT ${basisSql()} AS basis, count() AS events FROM ${T} ${where()} GROUP BY basis`, c.params),
  ])

  // first-seen relationships (new destinations / sources) come from the relationships table; without it this is stated, not estimated
  let relationships: unknown = { available: false, reason: await need('relationships') }
  if (REL_DIR[dir] && !(await need('relationships'))) {
    const r = await tr.q('new relationships', `SELECT peer AS key, count() AS assets, toUnixTimestamp(min(fs)) AS first_seen FROM (SELECT asset, peer, min(first_seen) AS fs FROM ${ML('relationships')} WHERE direction = {rd:String} GROUP BY asset, peer
        HAVING fs >= {from:DateTime('UTC')} AND fs < {to:DateTime('UTC')}) GROUP BY peer ORDER BY assets DESC, first_seen LIMIT ${limit}`, { rd: REL_DIR[dir], from: new Date(s.from * 1000).toISOString().slice(0, 19).replace('T', ' '), to: new Date(s.to * 1000).toISOString().slice(0, 19).replace('T', ' ') })
    const hist = await tr.q('relationship history bound', `SELECT toUnixTimestamp(min(first_seen)) AS earliest FROM ${ML('relationships')} WHERE direction = {rd:String}`, { rd: REL_DIR[dir] })
    relationships = { available: true, rows: r.rows, history_starts: num(hist.rows[0]?.earliest), note: 'First seen is relative to the retained history (or the backfill start), so early in a deployment most relationships look new.' }
  }
  let incidents: unknown = { available: false, reason: await need('investigations') }
  if (!(await need('investigations')) && assets.rows.length) {
    const keys = assets.rows.map((a) => String(a.key)).filter((k) => /^[0-9a-fA-F:.]{2,45}$/.test(k)).slice(0, 15)
    const ir = await tr.q('incidents for assets', `SELECT investigation_id AS id, key_value, severity, original_severity, risk_score, categories, toUnixTimestamp(last_seen) AS last_seen FROM ${ML('investigations')} FINAL WHERE key_value IN {k:Array(String)} AND last_seen >= {from:DateTime64(3,'UTC')} AND first_seen <= {to:DateTime64(3,'UTC')} AND day >= toDate({from:DateTime64(3,'UTC')}) - 8 ORDER BY risk_score DESC LIMIT 10`,
      { k: arrLit(keys), from: iso2(s.from), to: iso2(s.to) })
    const aiS = await aiSummaries(ir.rows.map((r) => String(r.id)))
    incidents = { available: true, rows: ir.rows.map((r) => ({ ...r, ai: aiS.get(String(r.id)) ?? null })) }
  }
  return tr.reply({
    direction: dir, interval: iv, incidents, mix: mix.rows, kpi: kpi.rows[0], series: series.rows, peers: peers.rows, assets: assets.rows, ports: ports.rows, apps: apps.rows, protocols: proto.rows, zones: zones.rows, basis: basis.rows, relationships,
    method: { classification: 'Zones first (WAN is outside by default), internal address ranges only when a zone is missing; ext-to-ext and unclassifiable rows are UNKNOWN and shown as such.', nat: dir === 'inbound' ? 'The asset is the DNAT target (nat_dst_ip) when present; the published address stays in the event.' : undefined,
      bytes: 'bytes_up = sent by the session source (client to server); bytes_down = server to client.' },
  })
}

// -------------------------------------------------------------- ML detections
const parseRow = (r: Record<string, any>): Record<string, any> => ({ ...r, baseline: safe(r.baseline, {}), observed: safe(r.observed, {}), evidence: safe(r.evidence, []), score_components: safe(r.score_components, {}), related_events: safe(r.related_events, {}) })
function safe(v: unknown, d: unknown) { try { return typeof v === 'string' ? JSON.parse(v) : (v ?? d) } catch { return d } }
const iso = (t: number) => new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ')

/** Short AI summaries for incidents, if analyses exist. The AI tables are optional: any failure just means no summary. */
async function aiSummaries(ids: string[]): Promise<Map<string, { summary: string; assessment: string; confidence: string; model: string }>> {
  try { const m = await aiBriefs(ids); return new Map([...m].map(([k, v]: [string, any]) => [k, { summary: String(v.result?.incident_summary ?? ''), assessment: String(v.result?.assessment ?? ''), confidence: String(v.result?.analysis_confidence ?? ''), model: String(v.model ?? '') }])) }
  catch { return new Map() }
}

async function lifecycleOf(ids: string[]) {
  if (!ids.length) return new Map<string, any>()
  try {
    const rows = await all<any>('SELECT id, status, delivery_failed, escalated, first_notified_at FROM ml_alerts WHERE id = ANY(?)', `{${ids.join(',')}}`)
    return new Map(rows.map((r: any) => [r.id, r]))
  } catch { return new Map<string, any>() }          // alert store unreachable: detections are still shown, without a lifecycle column
}

export const mlDetections: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const miss = await need('detections')
  if (miss) return unavailable(tr, miss)
  const p: Record<string, string | number> = { from: iso(s.from), to: iso(s.to) }
  const w = [`last_seen >= {from:DateTime64(3,'UTC')}`, `first_seen <= {to:DateTime64(3,'UTC')}`, `day >= toDate({from:DateTime64(3,'UTC')}) - 1`]
  const list = (v: unknown, name: string, allowed?: readonly string[]) => {
    const a = Array.isArray(v) ? v.map(String) : []
    if (a.length > 20 || a.some((x) => !/^[A-Za-z0-9_.:-]{1,64}$/.test(x) || (allowed && !allowed.includes(x)))) throw bad(`invalid ${name}`)
    return a
  }
  const sev = list(b.severity, 'severity', ['informational', 'low', 'medium', 'high', 'critical']), cat = list(b.category, 'category')
  if (sev.length) { w.push('severity IN {sev:Array(String)}'); p.sev = `[${sev.map((x) => `'${x}'`).join(',')}]` }
  if (cat.length) { w.push('category IN {cat:Array(String)}'); p.cat = `[${cat.map((x) => `'${x}'`).join(',')}]` }
  if (b.direction) { if (!isDir(b.direction)) throw bad('invalid direction'); w.push(`JSONExtractString(observed, 'direction') = {dir:String}`); p.dir = b.direction }
  if (b.q) { p.q = String(b.q).trim().slice(0, 64); w.push(`(src_ip = {q:String} OR dst_ip = {q:String} OR asset = {q:String} OR entity = {q:String} OR detection_id = {q:String} OR positionCaseInsensitive(category, {q:String}) > 0)`) }
  const order = ({ risk: 'risk_score DESC', time: 'last_seen DESC', severity: `multiIf(severity='critical',5,severity='high',4,severity='medium',3,severity='low',2,1) DESC, risk_score DESC` } as Record<string, string>)[String(b.sort ?? 'time')] ?? 'last_seen DESC'
  const limit = clamp(b.limit, 10, 200, 50), offset = clamp(b.offset, 0, 10_000, 0)
  const cond = `WHERE ${w.join(' AND ')}`
  const [rows, total, bySev, byCat] = await Promise.all([
    tr.q('ml detections', `SELECT detection_id, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, src_ip, dst_ip, asset, category, severity, risk_score, raw_score, algorithm, rule_id, model_name, model_version, entity_type, entity, observations, investigation_id, status,
        JSONExtractString(observed, 'direction') AS direction, JSONExtractString(evidence, 1) AS headline FROM ${ML('detections')} FINAL ${cond} ORDER BY ${order} LIMIT ${limit} OFFSET ${offset}`, p),
    tr.q('ml detections total', `SELECT count() AS n FROM ${ML('detections')} FINAL ${cond}`, p),
    tr.q('ml by severity', `SELECT severity, count() AS n FROM ${ML('detections')} FINAL ${cond} GROUP BY severity`, p),
    tr.q('ml by category', `SELECT category, count() AS n FROM ${ML('detections')} FINAL ${cond} GROUP BY category ORDER BY n DESC LIMIT 30`, p),
  ])
  const life = await lifecycleOf(rows.rows.map((r) => r.detection_id as string))
  return tr.reply({ available: true, rows: rows.rows.map((r) => ({ ...r, alert: life.get(r.detection_id) ?? null })), total: num(total.rows[0]?.n), by_severity: bySev.rows, by_category: byCat.rows })
}

export const mlDetection: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const miss = await need('detections')
  if (miss) return unavailable(tr, miss)
  const id = String(b.id ?? '')
  if (!/^[A-Za-z0-9_-]{6,64}$/.test(id)) throw bad('invalid id')
  const r = await tr.q('ml detection', `SELECT * FROM ${ML('detections')} FINAL WHERE detection_id = {id:String} AND day >= today() - 400`, { id })
  if (!r.rows[0]) throw new ApiError('bad_request', 'Detection not found', 404)
  const d = parseRow(r.rows[0])
  const rel = d.related_events as Record<string, any>
  const [related, life, events] = await Promise.all([
    d.investigation_id ? tr.q('related detections', `SELECT detection_id, category, severity, risk_score, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen FROM ${ML('detections')} FINAL WHERE investigation_id = {i:String} AND detection_id != {id:String} AND day >= today() - 400 ORDER BY risk_score DESC LIMIT 50`, { i: d.investigation_id, id }) : null,
    lifecycleOf([id]),
    rel?.entity && rel?.from ? supportingEvents(tr, rel) : null,
  ])
  // supervised opinion (separate from the detection and from the heuristic category; absent unless an evaluated, analyst-label-trained model is active)
  const cls = (await need('classifications')) ? [] : (await tr.q('classification', `SELECT model_version, predicted_class, confidence, payload, toUnixTimestamp(created_at) AS created_at FROM ${ML('classifications')} FINAL WHERE detection_id = {id:String} ORDER BY created_at DESC LIMIT 3`, { id }).catch(() => ({ rows: [] as any[] }))).rows.map((x) => ({ ...x, payload: safe(x.payload, {}) }))
  const fb = (await need('feedback')) ? [] : (await tr.q('feedback', `SELECT created_at, actor, action, status, comment FROM ${ML('feedback')} WHERE detection_id = {id:String} ORDER BY created_at DESC LIMIT 20`, { id })).rows
  return tr.reply({
    available: true, detection: { ...d, first_seen: Math.floor(Date.parse(String(d.first_seen).replace(' ', 'T') + 'Z') / 1000), last_seen: Math.floor(Date.parse(String(d.last_seen).replace(' ', 'T') + 'Z') / 1000) },
    related: related?.rows ?? [], classification: cls, alert: life.get(id) ?? null, supporting_events: events, feedback: fb,
    separation: { observed_facts: ['observed', 'baseline'], model_assessment: ['evidence', 'score_components', 'risk_score', 'severity'], analyst_conclusion: ['alert', 'feedback'] },
  })
}

/** Real flows behind a detection: re-queries traffic_logs for the detection's window, entity and direction (a bounded sample, newest first). */
async function supportingEvents(tr: Trace, rel: Record<string, any>) {
  if (!isDir(rel.direction) || typeof rel.entity !== 'string' || !/^[0-9a-fA-F:.]{2,45}$/.test(rel.entity)) return { available: false, reason: 'no supporting-event query was recorded for this detection' }
  const sd = sides[rel.direction as Direction]
  const col = rel.entity_type === 'src' ? 'src_ip' : sd.asset
  const r = await tr.q('supporting events', `SELECT toUnixTimestamp(event_time) AS t, src_ip, src_port, dst_ip, dst_port, nat_src_ip, nat_dst_ip, protocol, application, action, bytes_sent, bytes_received, elapsed_sec, session_end_reason, src_zone, dst_zone
      FROM ${TABLE.traffic} WHERE event_time >= {a:DateTime('UTC')} AND event_time < {z:DateTime('UTC')} AND ${DIR} = {dir:String} AND ${col} = {e:String} ORDER BY event_time DESC LIMIT 100`,
    { a: String(rel.from), z: String(rel.to), dir: rel.direction, e: rel.entity })
  return { available: true, rows: r.rows, note: 'A sample of the sessions in the detection window (newest 100), re-queried from traffic_logs.' }
}

export const mlOverview: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const miss = await need('detections')
  const base = { from: iso(s.from), to: iso(s.to) }
  const traffic = tr.q('latest traffic', `SELECT toUnixTimestamp(max(event_time)) AS latest, count() AS events FROM ${TABLE.traffic} WHERE event_time >= {from:DateTime64(3,'UTC')} - INTERVAL 1 HOUR`, { from: base.from })
  if (miss) return tr.reply({ available: false, reason: miss, latest_traffic: (await traffic).rows[0] })
  const cond = `WHERE last_seen >= {from:DateTime64(3,'UTC')} AND first_seen <= {to:DateTime64(3,'UTC')} AND day >= toDate({from:DateTime64(3,'UTC')}) - 1`
  const iv = bucketFor(s.to - s.from, 72)
  const [bySev, newHigh, topSrc, topAsset, trend, models, scored, cats] = await Promise.all([
    tr.q('overview severity', `SELECT severity, count() AS n FROM ${ML('detections')} FINAL ${cond} GROUP BY severity`, base),
    tr.q('overview new high', `SELECT count() AS n FROM ${ML('detections')} FINAL ${cond} AND severity IN ('high','critical') AND first_seen >= {from:DateTime64(3,'UTC')}`, base),
    tr.q('overview top sources', `SELECT src_ip AS key, count() AS detections, max(risk_score) AS max_risk FROM ${ML('detections')} FINAL ${cond} AND src_ip != '' GROUP BY key ORDER BY max_risk DESC LIMIT 10`, base),
    tr.q('overview top assets', `SELECT asset AS key, count() AS detections, max(risk_score) AS max_risk FROM ${ML('detections')} FINAL ${cond} AND asset != '' GROUP BY key ORDER BY max_risk DESC LIMIT 10`, base),
    tr.q('overview trend', `SELECT toUnixTimestamp(toStartOfInterval(first_seen, INTERVAL ${iv} SECOND)) AS t, severity, count() AS n FROM ${ML('detections')} FINAL ${cond} GROUP BY t, severity ORDER BY t`, base),
    tr.q('overview models', `SELECT model_name, version, status, n_samples, toUnixTimestamp(trained_to) AS trained_to, toUnixTimestamp(created_at) AS created_at FROM ${ML('model_registry')} FINAL WHERE status = 'active' ORDER BY model_name`).catch(() => ({ rows: [] as any[] })),
    tr.q('overview last scoring', `SELECT toUnixTimestamp(max(finished_at)) AS last_ok FROM ${ML('runs')} WHERE kind = 'score' AND ok = 1 AND started_at > now() - INTERVAL 2 DAY`).catch(() => ({ rows: [] as any[] })),
    tr.q('overview categories', `SELECT category, count() AS n FROM ${ML('detections')} FINAL ${cond} GROUP BY category ORDER BY n DESC LIMIT 10`, base),
  ])
  let notif: unknown = null
  try { notif = (await all<any>("SELECT channel_id, status, count(*) AS n FROM notif_outbox WHERE created_at > ? GROUP BY channel_id, status", Math.floor(Date.now() / 1000) - 86400)) } catch { notif = null }
  return tr.reply({
    available: true, latest_traffic: (await traffic).rows[0], by_severity: bySev.rows, new_high_risk: num(newHigh.rows[0]?.n), top_sources: topSrc.rows, top_assets: topAsset.rows, trend: trend.rows, interval: iv, active_models: models.rows,
    last_successful_scoring: num(scored.rows[0]?.last_ok) || null, categories: cats.rows, notification_delivery_24h: notif,
  })
}

export const mlBaseline: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const miss = await need('features', 'baselines')
  if (miss) return unavailable(tr, miss)
  const entity = String(b.entity ?? '')
  if (!/^[0-9a-fA-F:.*]{1,45}$/.test(entity)) throw bad('invalid entity')
  const et = b.entity_type === 'src' ? 'src' : 'asset'
  const metrics = (Array.isArray(b.metrics) && b.metrics.length ? b.metrics : ['out_sessions', 'out_up', 'in_sessions', 'in_up', 'out_peers']).map(String).slice(0, 12)
  if (metrics.some((m) => !/^[a-z_]{2,30}$/.test(m))) throw bad('invalid metric')
  const p = { e: entity, et, from: iso(s.from), to: iso(s.to) }
  const [feat, bl, pop] = await Promise.all([
    tr.q('asset features', `SELECT toUnixTimestamp(window_start) AS t, features FROM ${ML('features')} FINAL WHERE entity_type = {et:String} AND entity = {e:String} AND window_start >= {from:DateTime64(3,'UTC')} AND window_start < {to:DateTime64(3,'UTC')} ORDER BY window_start LIMIT 5000`, p),
    tr.q('asset baselines', `SELECT metric, bucket, median, mad, p95, max_value, n_samples, toUnixTimestamp(baseline_from) AS baseline_from, toUnixTimestamp(baseline_to) AS baseline_to FROM ${ML('baselines')} FINAL WHERE entity_type = {et:String} AND entity = {e:String} AND metric IN {m:Array(String)}`, { ...p, m: `[${metrics.map((m) => `'${m}'`).join(',')}]` }),
    tr.q('population baselines', `SELECT metric, bucket, median, mad, p95, n_samples FROM ${ML('baselines')} FINAL WHERE entity_type = {et:String} AND entity = '*' AND metric IN {m:Array(String)}`, { ...p, m: `[${metrics.map((m) => `'${m}'`).join(',')}]` }),
  ])
  const series: Record<string, { t: number; v: number }[]> = Object.fromEntries(metrics.map((m) => [m, []]))
  for (const r of feat.rows) for (const m of metrics) { const v = (r.features as Record<string, number>)?.[m]; if (typeof v === 'number') series[m].push({ t: num(r.t), v }) }
  const detections = (await need('detections')) ? [] : (await tr.q('asset detections', `SELECT detection_id, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, category, severity, risk_score FROM ${ML('detections')} FINAL WHERE entity = {e:String} AND last_seen >= {from:DateTime64(3,'UTC')} AND first_seen <= {to:DateTime64(3,'UTC')} AND day >= toDate({from:DateTime64(3,'UTC')}) - 1 ORDER BY first_seen LIMIT 200`, p)).rows
  const level = bl.rows.length ? 'entity' : pop.rows.length ? 'population' : 'none'
  return tr.reply({
    available: true, entity, entity_type: et, series, baselines: bl.rows, population_baselines: pop.rows, baseline_level: level, detections,
    note: level === 'none' ? 'No baseline exists for this entity yet (not enough history). Measured values are shown without an expected range.' : level === 'population' ? 'This entity has too little history of its own; the expected range is the population baseline (labelled), not an estimate for this asset.' : 'Expected ranges are robust baselines (median and MAD) from earlier clean windows; measured values are the stored per-window features.',
  })
}

export const mlModels: H = async (_b, ctx) => {
  const tr = new Trace(ctx)
  const miss = await need('model_registry')
  if (miss) return unavailable(tr, miss)
  const r = await tr.q('model registry', `SELECT model_name, version, status, algorithm, schema_version, feature_names, params, toUnixTimestamp(trained_from) AS trained_from, toUnixTimestamp(trained_to) AS trained_to, n_samples, metrics, reason, toUnixTimestamp(created_at) AS created_at, toUnixTimestamp(updated_at) AS updated_at FROM ${ML('model_registry')} FINAL ORDER BY created_at DESC LIMIT 100`)
  // the raw artifact name / path and the full score quantile table are not sent to the browser
  return tr.reply({ available: true, rows: r.rows.map((x) => { const m = safe(x.metrics, {}) as Record<string, unknown>; delete m.quantiles; return { ...x, metrics: m, params: safe(x.params, {}) } }) })
}

export const mlHealth: H = async (_b, ctx) => {
  const tr = new Trace(ctx)
  const tables = await mlTables()
  const present = [...tables]
  const latest = await tr.q('traffic freshness', `SELECT toUnixTimestamp(max(event_time)) AS latest, toUnixTimestamp(max(ingest_time)) AS ingested FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 1 DAY`)
  if (!tables.has('ndr_ml_state')) return tr.reply({ available: false, reason: MISSING, tables_present: present, traffic_latest: num(latest.rows[0]?.latest) })
  const [state, runs, vol, fb, models] = await Promise.all([
    tr.q('ml state', `SELECT component, k, v, toUnixTimestamp(updated_at) AS updated_at FROM ${ML('state')} FINAL`),
    tr.q('ml runs', `SELECT toUnixTimestamp(started_at) AS started_at, kind, ok, toUnixTimestamp(window_to) AS window_to, rows_read, detections, lag_sec, duration_ms, model_name, model_version, error FROM ${ML('runs')} ORDER BY started_at DESC LIMIT 40`),
    tr.q('ml volume', `SELECT toDate(first_seen) AS day, severity, count() AS n FROM ${ML('detections')} FINAL WHERE day >= today() - 14 GROUP BY day, severity ORDER BY day`).catch(() => ({ rows: [] as any[] })),
    tr.q('ml feedback', `SELECT action, count() AS n FROM ${ML('feedback')} WHERE created_at >= now() - INTERVAL 30 DAY GROUP BY action`).catch(() => ({ rows: [] as any[] })),
    tr.q('ml models', `SELECT model_name, version, status, n_samples, toUnixTimestamp(trained_to) AS trained_to, metrics FROM ${ML('model_registry')} FINAL WHERE status IN ('active','rejected') ORDER BY model_name, created_at DESC LIMIT 40`).catch(() => ({ rows: [] as any[] })),
  ])
  const st = Object.fromEntries(state.rows.map((r) => [`${r.component}.${r.k}`, r.v]))
  const wm = num(st['score.watermark'])
  const failed = runs.rows.filter((r) => num(r.ok) === 0).length
  return tr.reply({
    available: true, tables_present: present, traffic_latest: num(latest.rows[0]?.latest), watermark: wm || null, processing_lag_sec: wm ? Math.max(0, num(latest.rows[0]?.latest) - wm) : null,
    last_successful_scoring: num(st['score.last_success']) || null, last_baseline: num(st['baseline.built_at']) || null, last_training: num(st['train.last_success']) || null, history_from: num(st['score.history_from']) || null,
    recent_runs: runs.rows, recent_failures: failed, detections_per_day: vol.rows, feedback_30d: fb.rows,
    models: models.rows.map((x) => { const m = safe(x.metrics, {}) as any; return { model_name: x.model_name, version: x.version, status: x.status, n_samples: x.n_samples, trained_to: x.trained_to, flagged_fraction: m.flagged_fraction, out_of_range_fraction: m.out_of_range_fraction, holdout_n: m.holdout_n } }),
    telemetry: safe(st['telemetry.status'], null),
    supervised: { last_attempt: safe(st['supervised.last_attempt'], null), last_success: num(st['supervised.last_success']) || null },
    rollbacks: Object.entries(st).filter(([k]) => k.startsWith('rollback.')).map(([, v]) => safe(v, null)).filter(Boolean).sort((a: any, b: any) => num(b.at) - num(a.at)).slice(0, 10),
    drift: safe(st['drift.latest'], null), degraded: !wm ? 'The scorer has no checkpoint: backfill has not been run.' : null,
  })
}

export const mlFeatures: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const miss = await need('features')
  if (miss) return unavailable(tr, miss)
  const r = await tr.q('feature coverage', `SELECT entity_type, window_sec, count() AS rows, uniqExact(entity) AS entities, toUnixTimestamp(min(window_start)) AS first_window, toUnixTimestamp(max(window_start)) AS last_window FROM ${ML('features')} FINAL
      WHERE window_start >= {from:DateTime64(3,'UTC')} AND window_start < {to:DateTime64(3,'UTC')} GROUP BY entity_type, window_sec ORDER BY entity_type`, { from: iso(s.from), to: iso(s.to) })
  const keys = await tr.q('feature keys', `SELECT entity_type, k AS feature, count() AS present FROM (SELECT entity_type, arrayJoin(mapKeys(features)) AS k FROM ${ML('features')} WHERE window_start >= {from:DateTime64(3,'UTC')} AND window_start < {to:DateTime64(3,'UTC')} LIMIT 2000000) GROUP BY entity_type, k ORDER BY entity_type, k`, { from: iso(s.from), to: iso(s.to) })
  return tr.reply({ available: true, coverage: r.rows, feature_presence: keys.rows, note: 'Features exist only where their source columns exist; nothing is imputed. HTTP, DNS and TLS features are not produced because that telemetry is not in ClickHouse.' })
}

// --------------------------------------------------------- IP behaviour view
export const ipBehaviour: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const ip = String(b.ip ?? '')
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(ip)) throw bad('invalid ip')
  const dirFilter = b.direction == null || b.direction === '' ? null : String(b.direction)
  if (dirFilter && !isDir(dirFilter)) throw bad('invalid direction')
  const c = compile('traffic', s, [`(src_ip = {ip:String} OR dst_ip = {ip:String} OR nat_dst_ip = {ip:String} OR nat_src_ip = {ip:String})`])
  const params = { ...c.params, ip }
  const T = TABLE.traffic
  const limit = clamp(b.limit, 10, 200, 50), offset = clamp(b.offset, 0, 5000, 0)
  const port = b.dst_port != null && b.dst_port !== '' ? clamp(b.dst_port, 0, 65535, -1) : -1
  const extra = `${dirFilter ? ` AND ${DIR} = '${dirFilter}'` : ''}${port >= 0 ? ` AND dst_port = ${port}` : ''}`
  const [roles, history, first] = await Promise.all([
    tr.q('ip role by direction', `SELECT ${DIR} AS direction, if(src_ip = {ip:String}, 'as_source', 'as_destination') AS role, count() AS events, uniqCombined(${SESSION_KEY}) AS sessions, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down,
        uniqExact(if(src_ip = {ip:String}, dst_ip, src_ip)) AS peers, uniqExact(dst_port) AS ports, countIf(${DENIED}) AS denied, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
        FROM ${T} ${c.where} GROUP BY direction, role ORDER BY events DESC`, params),
    tr.q('ip communication history', `SELECT src_ip, dst_ip, nat_src_ip, nat_dst_ip, dst_port, protocol, application, ${DIR} AS direction, count() AS events, uniqCombined(${SESSION_KEY}) AS sessions, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down,
        avgIf(elapsed_sec, elapsed_sec > 0) AS avg_duration, max(elapsed_sec) AS max_duration, countIf(${DENIED}) AS denied, topK(1)(action)[1] AS action, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen
        FROM ${T} ${c.where}${extra} GROUP BY src_ip, dst_ip, nat_src_ip, nat_dst_ip, dst_port, protocol, application, direction ORDER BY events DESC LIMIT ${limit} OFFSET ${offset}`, params),
    tr.q('ip lifetime first/last', `SELECT toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, count() AS events FROM ${T} WHERE (src_ip = {ip:String} OR dst_ip = {ip:String} OR nat_dst_ip = {ip:String}) AND event_time >= now() - INTERVAL 90 DAY`, { ip }),
  ])
  // measured behaviour versus the stored baseline (only when the ML tables exist and this IP is a known asset); measured and expected are kept apart
  let baseline: unknown = { available: false, reason: await need('features', 'baselines') }
  if (!(await need('features', 'baselines'))) {
    const rows = await tr.q('ip baselines', `SELECT metric, bucket, median, mad, p95, n_samples FROM ${ML('baselines')} FINAL WHERE entity_type = 'asset' AND entity = {ip:String} AND bucket = 255`, { ip })
    const recent = await tr.q('ip recent features', `SELECT toUnixTimestamp(window_start) AS t, features FROM ${ML('features')} FINAL WHERE entity_type = 'asset' AND entity = {ip:String} AND window_start >= {from:DateTime64(3,'UTC')} AND window_start < {to:DateTime64(3,'UTC')} ORDER BY window_start LIMIT 2000`, { ip, from: iso(s.from), to: iso(s.to) })
    baseline = { available: rows.rows.length > 0, reason: rows.rows.length ? undefined : 'No asset baseline exists for this address (it is not a tracked internal asset, or there is not enough history).', baselines: rows.rows, measured: recent.rows, kind: 'baseline values are robust estimates from earlier windows; measured values are per-window facts' }
  }
  let detections: unknown = { available: false, reason: await need('detections') }
  if (!(await need('detections'))) {
    const d = await tr.q('ip detections', `SELECT detection_id, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, category, severity, risk_score, algorithm, JSONExtractString(observed, 'direction') AS direction, JSONExtractString(evidence, 1) AS headline
      FROM ${ML('detections')} FINAL WHERE (src_ip = {ip:String} OR dst_ip = {ip:String} OR asset = {ip:String} OR entity = {ip:String}) AND day >= today() - 400 ORDER BY last_seen DESC LIMIT 50`, { ip })
    detections = { available: true, rows: d.rows, max_risk: d.rows.reduce((m, r) => Math.max(m, num(r.risk_score)), 0) }
  }
  // firewall threat events for this address straight from threat_logs (no ML tables needed), with the action and what it means kept apart
  const tp = { ip, from: iso(s.from), to: iso(s.to) }
  const sevOk = `severity IN ('informational','low','medium','high','critical')`
  const [tAsSrc, tAsDst, tSigs, tActs, incLookup] = await Promise.all([
    tr.q('ip threats as source', `SELECT count() AS events, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high, uniqExact(threat_id) AS signatures, uniqExact(dst_ip) AS targets, uniqExact(dst_port) AS ports, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE.threat} WHERE src_ip = {ip:String} AND ${sevOk} AND event_time >= {from:DateTime64(3,'UTC')} AND event_time < {to:DateTime64(3,'UTC')}`, tp),
    tr.q('ip threats as target', `SELECT count() AS events, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high, uniqExact(threat_id) AS signatures, uniqExact(src_ip) AS sources, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TABLE.threat} WHERE (dst_ip = {ip:String} OR nat_dst_ip = {ip:String}) AND ${sevOk} AND event_time >= {from:DateTime64(3,'UTC')} AND event_time < {to:DateTime64(3,'UTC')}`, tp),
    tr.q('ip threat signatures', `SELECT threat_id, any(threat_name) AS name, any(threat_category) AS category, any(severity) AS severity, count() AS n, groupUniqArray(3)(action) AS actions FROM ${TABLE.threat} WHERE (src_ip = {ip:String} OR dst_ip = {ip:String} OR nat_dst_ip = {ip:String}) AND ${sevOk} AND event_time >= {from:DateTime64(3,'UTC')} AND event_time < {to:DateTime64(3,'UTC')} GROUP BY threat_id ORDER BY n DESC LIMIT 12`, tp),
    tr.q('ip threat actions', `SELECT action, count() AS n FROM ${TABLE.threat} WHERE (src_ip = {ip:String} OR dst_ip = {ip:String} OR nat_dst_ip = {ip:String}) AND ${sevOk} AND event_time >= {from:DateTime64(3,'UTC')} AND event_time < {to:DateTime64(3,'UTC')} GROUP BY action ORDER BY n DESC`, tp),
    (await need('investigations')) ? Promise.resolve(null) : tr.q('ip incidents', `SELECT investigation_id AS id, severity, original_severity, risk_score, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, length(detection_ids) AS detections, categories FROM ${ML('investigations')} FINAL WHERE key_value = {ip:String} AND day >= today() - 90 ORDER BY last_seen DESC LIMIT 5`, { ip }),
  ])
  const ACTION_MEANING: Record<string, string> = { alert: 'detected, not blocked by threat prevention (the session continued)', 'reset-server': 'connection reset by the firewall after the signature matched', 'reset-client': 'connection reset by the firewall after the signature matched', 'reset-both': 'connection reset by the firewall after the signature matched', drop: 'dropped by the firewall', 'drop-all-packets': 'dropped by the firewall' }
  const incRows = incLookup?.rows ?? []; const aiS = await aiSummaries(incRows.map((r) => String(r.id)))
  const threats = { as_source: tAsSrc.rows[0], as_target: tAsDst.rows[0], signatures: tSigs.rows, actions: tActs.rows.map((a) => ({ ...a, meaning: ACTION_MEANING[String(a.action)] ?? 'not interpreted: the original action is authoritative' })), incidents: incRows.map((r) => ({ ...r, ai: aiS.get(String(r.id)) ?? null })), note: 'A signature match is an attempt indicator. It does not show that the target was compromised.' }
  return tr.reply({ ip, threats, roles: roles.rows, history: history.rows, lifetime: first.rows[0], baseline, detections, filters: { direction: dirFilter, dst_port: port >= 0 ? port : null }, limits: 'Communication history is aggregated per (source, destination, port, protocol, application, direction); no HTTP request detail exists in this telemetry.' })
}


// ------------------------------------------------------------------ incidents

export const mlIncidents: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const miss = await need('investigations')
  if (miss) return unavailable(tr, miss)
  const w = [`last_seen >= {from:DateTime64(3,'UTC')}`, `first_seen <= {to:DateTime64(3,'UTC')}`, `day >= toDate({from:DateTime64(3,'UTC')}) - 8`]
  const p: Record<string, string | number> = { from: iso(s.from), to: iso(s.to) }
  const sev = (Array.isArray(b.severity) ? b.severity : []).map(String)
  if (sev.some((x) => !['informational', 'low', 'medium', 'high', 'critical'].includes(x))) throw bad('invalid severity')
  if (sev.length) { w.push('severity IN {sev:Array(String)}'); p.sev = arrLit(sev) }
  if (b.q) { p.q = String(b.q).trim().slice(0, 64); w.push('(key_value = {q:String} OR investigation_id = {q:String} OR has(categories, {q:String}))') }
  const order = ({ risk: 'risk_score DESC', time: 'last_seen DESC', severity: `multiIf(severity='critical',5,severity='high',4,severity='medium',3,severity='low',2,1) DESC, risk_score DESC` } as Record<string, string>)[String(b.sort ?? 'severity')] ?? 'risk_score DESC'
  const limit = clamp(b.limit, 10, 200, 50), offset = clamp(b.offset, 0, 5000, 0)
  const cond = `WHERE ${w.join(' AND ')}`
  const [rows, total, bySev] = await Promise.all([
    tr.q('ml incidents', `SELECT investigation_id AS id, key_type, key_value, severity, original_severity, risk_score, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, length(detection_ids) AS detections, categories, summary FROM ${ML('investigations')} FINAL ${cond} ORDER BY ${order} LIMIT ${limit} OFFSET ${offset}`, p),
    tr.q('ml incidents total', `SELECT count() AS n FROM ${ML('investigations')} FINAL ${cond}`, p),
    tr.q('ml incidents by severity', `SELECT severity, count() AS n FROM ${ML('investigations')} FINAL ${cond} GROUP BY severity`, p),
  ])
  const life = await lifecycleOf(rows.rows.map((r) => r.id as string))
  return tr.reply({ available: true, rows: rows.rows.map((r) => ({ ...r, alert: life.get(r.id) ?? null })), total: num(total.rows[0]?.n), by_severity: bySev.rows })
}

/** The full investigation of one incident: facts from the logs, rule and ML detections, correlation-derived stages, supporting events, and what is missing. */
export const mlIncident: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const miss = await need('investigations', 'detections')
  if (miss) return unavailable(tr, miss)
  const id = String(b.id ?? '')
  if (!/^[A-Za-z0-9_-]{6,64}$/.test(id)) throw bad('invalid id')
  const r = await tr.q('incident', `SELECT investigation_id AS id, key_type, key_value, severity, original_severity, risk_score, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, detection_ids, categories, summary, details FROM ${ML('investigations')} FINAL WHERE investigation_id = {id:String} AND day >= today() - 400`, { id })
  if (!r.rows[0]) throw new ApiError('bad_request', 'Incident not found', 404)
  const inc = r.rows[0] as Record<string, any>
  const details = safe(inc.details, {}) as Record<string, any>
  const key = String(inc.key_value)
  const from = iso2(num(inc.first_seen) - 3600), to = iso2(num(inc.last_seen) + 3600)
  const [dets, life] = await Promise.all([
    tr.q('incident detections', `SELECT detection_id, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, category, severity, original_severity, risk_score, algorithm, rule_id, rule_version, model_name, model_version, observations, status, evidence, score_components, observed, baseline, event_refs
      FROM ${ML('detections')} FINAL WHERE investigation_id = {id:String} AND day >= today() - 400 ORDER BY risk_score DESC LIMIT 100`, { id }),
    lifecycleOf([id]),
  ])
  const hasThreat = !(await need('threat_events'))
  const isSrc = inc.key_type === 'src'
  const col = isSrc ? 'src_ip' : 'asset'
  const p = { k: key, a: from, z: to }
  let threat: any = { available: false, reason: await need('threat_events') }
  let sessions: any = { available: false }, timeline: any[] = [], history: any = null, others: any[] = []
  let returnedAgg: { sessions: number; bytes: number } | null = null, hourlyRows: { t: number; threats: number }[] = []
  if (hasThreat) {
    const [events, sigs, actions, sev, targets, app, hours, returned] = await Promise.all([
      tr.q('threat events', `SELECT event_id, toUnixTimestamp(event_time) AS t, serial_number, session_id, sequence_number, src_ip, dst_ip, asset, src_port, dst_port, protocol, application, direction, threat_id, threat_name, threat_category, family, severity, action, interpretation, rule_name, traffic_matched, traffic_action, traffic_end_reason, traffic_bytes_sent, traffic_bytes_received
        FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} ORDER BY event_time DESC LIMIT 300`, p),
      tr.q('threat signatures', `SELECT threat_id, any(threat_name) AS name, any(threat_category) AS category, any(family) AS family, any(severity) AS severity, count() AS n, groupUniqArray(3)(action) AS actions, uniqExact(asset) AS targets FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY threat_id ORDER BY n DESC LIMIT 25`, p),
      tr.q('threat actions', `SELECT action, interpretation, count() AS n FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY action, interpretation ORDER BY n DESC`, p),
      tr.q('threat severity', `SELECT severity, count() AS n FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY severity`, p),
      tr.q('threat targets', `SELECT asset, count() AS n, uniqExact(dst_port) AS ports, any(dst_ip) AS published_ip FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY asset ORDER BY n DESC LIMIT 15`, p),
      tr.q('threat applications', `SELECT application, dst_port, count() AS n FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY application, dst_port ORDER BY n DESC LIMIT 10`, p),
      tr.q('threat hourly', `SELECT toUnixTimestamp(toStartOfHour(event_time)) AS t, count() AS threats FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY t ORDER BY t`, p),
      tr.q('threat returned bytes', `SELECT uniqExact(session_id) AS sessions, sum(traffic_bytes_received) AS bytes FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')}`, p),
    ])
    returnedAgg = { sessions: num(returned.rows[0]?.sessions), bytes: num(returned.rows[0]?.bytes) }
    hourlyRows = hours.rows.map((h) => ({ t: num(h.t), threats: num(h.threats) }))
    threat = { available: true, events: events.rows, signatures: sigs.rows, actions: actions.rows, severity: sev.rows, targets: targets.rows, applications: app.rows }
    const byT = new Map<number, any>(); for (const h of hours.rows) byT.set(num(h.t), { t: num(h.t), threats: num(h.threats), allowed: 0, denied: 0 })
    timeline = [...byT.values()]
    if (isSrc) {
      const tl = await tr.q('incident traffic hourly', `SELECT toUnixTimestamp(toStartOfHour(event_time)) AS t, countIf(action = 'allow') AS allowed, countIf(action != 'allow') AS denied FROM ${TABLE.traffic} WHERE src_ip = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY t ORDER BY t`, p)
      const m = new Map<number, any>(timeline.map((x) => [x.t, x]))
      for (const h of tl.rows) { const e = m.get(num(h.t)) ?? { t: num(h.t), threats: 0, allowed: 0, denied: 0 }; e.allowed = num(h.allowed); e.denied = num(h.denied); m.set(e.t, e) }
      timeline = [...m.values()].sort((a, b) => a.t - b.t)
      const ss = await tr.q('incident sessions', `SELECT toUnixTimestamp(event_time) AS t, toString(sequence_number) AS sequence_number, src_ip, src_port, dst_ip, dst_port, nat_dst_ip, protocol, application, action, session_end_reason, rule_name, bytes_sent, bytes_received, elapsed_sec, serial_number, session_id, dst_zone
        FROM ${TABLE.traffic} WHERE src_ip = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} ORDER BY event_time DESC LIMIT 300`, p)
      sessions = { available: true, rows: ss.rows, note: 'Traffic sessions of this source in the incident window (newest 300). Threat events join to a session by firewall serial number and session id; a denied and an allowed event are never merged because they share an address.' }
      const h = await tr.q('source history', `SELECT toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, count() AS events, uniqExact(dst_ip) AS dsts, countIf(action = 'allow') AS allowed, countIf(action != 'allow') AS denied FROM ${TABLE.traffic} WHERE src_ip = {k:String} AND event_time >= now() - INTERVAL 90 DAY`, p)
      const d7 = await tr.q('source history by day', `SELECT toUnixTimestamp(toStartOfDay(event_time)) AS t, countIf(action = 'allow') AS allowed, countIf(action != 'allow') AS denied FROM ${TABLE.traffic} WHERE src_ip = {k:String} AND event_time >= now() - INTERVAL 14 DAY GROUP BY t ORDER BY t`, p)
      const th = await tr.q('source threat history', `SELECT count() AS threats, toUnixTimestamp(min(event_time)) AS first_threat FROM ${ML('threat_events')} FINAL WHERE src_ip = {k:String}`, p)
      history = { ...h.rows[0], daily: d7.rows, threats_ever: num(th.rows[0]?.threats), first_threat: num(th.rows[0]?.first_threat) || null, note: 'Retained history only (90 days); "first seen" cannot be earlier than that.' }
      const oth = await tr.q('other sources same targets', `SELECT src_ip, count() AS n, uniqExact(threat_id) AS sigs, max(multiIf(severity='critical',4,severity='high',3,severity='medium',2,1)) AS sev FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND asset IN (SELECT asset FROM ${ML('threat_events')} FINAL WHERE day >= toDate({a:DateTime('UTC')}) AND src_ip = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')}) AND src_ip != {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')} GROUP BY src_ip ORDER BY n DESC LIMIT 10`, p)
      others = oth.rows
    }
  }
  // supervised opinion per detection (separate from the heuristic category; none unless an evaluated classifier is active)
  const clsMap = new Map<string, any>()
  if (!(await need('classifications')) && dets.rows.length) {
    const ids = dets.rows.map((d) => String(d.detection_id)).filter((x) => /^[A-Za-z0-9_-]{6,64}$/.test(x))
    const c = await tr.q('incident classifications', `SELECT detection_id, model_version, predicted_class, confidence, payload FROM ${ML('classifications')} FINAL WHERE detection_id IN ${arrLit(ids)} ORDER BY created_at DESC LIMIT 300`).catch(() => ({ rows: [] as any[] }))
    for (const x of c.rows) if (!clsMap.has(x.detection_id)) clsMap.set(x.detection_id, { model_version: x.model_version, predicted_class: x.predicted_class, confidence: x.confidence == null ? null : Number(x.confidence), ...(safe(x.payload, {}) as object) })
  }
  const detRows = dets.rows.map((d) => ({ ...d, classification: clsMap.get(String(d.detection_id)) ?? null, evidence: safe(d.evidence, []), score_components: safe(d.score_components, {}), observed: safe(d.observed, {}), baseline: safe(d.baseline, {}), event_refs: safe(d.event_refs, []) }))
  // deterministic assessment: outcome, compromise status, severity explanation, MITRE, timeline, recommendations. Plain code over the rows above; no model.
  let analyst: { confirmed_attack?: boolean; suspicious?: boolean } = {}
  try { const fb = await all<any>("SELECT DISTINCT action FROM ml_feedback_queue WHERE alert_id = ? AND action IN ('confirmed_attack','suspicious')", id); analyst = { confirmed_attack: fb.some((x: any) => x.action === 'confirmed_attack'), suspicious: fb.some((x: any) => x.action === 'suspicious') } } catch { /* alert store unreachable: no analyst decision is shown */ }
  const assessment = assess({ ...inputFromIncident({ inc, detections: detRows, threat, hourly: hourlyRows, returned: returnedAgg, stages: (details.stages ?? []).map((x: any) => ({ stage: String(x.stage), start: num(x.start), end: num(x.end), basis: String(x.basis ?? '') })), analyst }) })
  assessment.missing_telemetry = missingTelemetry(inputFromIncident({ inc, detections: detRows, threat, analyst }), (details.missing_evidence ?? []).map(String))
  // which server was hit (administrator inventory only) and the calculated risk, from the same code the notifier uses
  let targetServers: any[] = [], risk: any = null, inventoryConfigured = false, sessionTargets: any[] = []
  try {
    const ix = await loadIndex()
    inventoryConfigured = ix.size > 0
    const tt = (threat.available ? threat.targets : []) as any[]
    targetServers = mapTargets(ix, { target_detail: tt.map((t: any) => ({ asset: String(t.asset), published_ip: String(t.published_ip ?? ''), n: num(t.n), ports: [] })) }, detRows.map((d: any) => ({ asset: d.observed?.asset ?? '', dst_ip: '', observations: d.observations })), isSrc ? [] : [{ asset: key }])
    const pairs = new Map<string, any>()
    for (const sRow of (sessions.available ? sessions.rows : []) as any[]) { const k = `${sRow.dst_ip}|${sRow.nat_dst_ip}`; if (pairs.size < 40 && !pairs.has(k)) pairs.set(k, { asset: String(sRow.nat_dst_ip && !['0.0.0.0', '::'].includes(String(sRow.nat_dst_ip)) ? sRow.nat_dst_ip : sRow.dst_ip), published_ip: String(sRow.nat_dst_ip && !['0.0.0.0', '::'].includes(String(sRow.nat_dst_ip)) ? sRow.dst_ip : ''), n: 0, ports: [num(sRow.dst_port)], protocol: String(sRow.protocol ?? '') }) }
    sessionTargets = [...pairs.values()].map((x) => viewOf(ix, x))
    const algos = [...new Set(detRows.map((d: any) => String(d.algorithm)))]
    risk = riskOf({ severity: String(inc.severity), events: assessment.counts.threat_events || detRows.reduce((a: number, d: any) => a + num(d.observations), 0), outcome_state: assessment.outcome.state, confidence: assessment.confidence.level, algorithms: algos,
      mlStrength: Math.max(0, ...detRows.map((d: any) => Number(d.score_components?.components?.ml?.value ?? 0))), targets: targetServers, hasAsset: !isSrc || tt.length > 0 })
  } catch { /* the inventory is optional: the page then shows no server mapping and no calculated risk, and says so */ }
  const classify = (d: any) => (d.algorithm === 'rule' ? 'rule' : d.algorithm === 'isolation_forest' || d.algorithm === 'clustering' ? 'ml' : d.algorithm === 'statistical' ? 'statistical' : 'combined')
  return tr.reply({
    available: true, incident: { ...inc, details: undefined }, details, assessment, target_servers: targetServers, session_targets: sessionTargets, inventory_configured: inventoryConfigured, risk, alert: life.get(id) ?? null, detections: detRows.map((d) => ({ ...d, kind: classify(d) })), threat, sessions, timeline, history, other_sources: others,
    sections: {
      observed_facts: 'threat.events, sessions, history, timeline: rows read from the firewall logs',
      rule_detections: 'detections with kind rule: deterministic thresholds on those facts',
      ml_anomalies: 'detections with kind ml or statistical: deviations from learned or historical behaviour',
      correlation_conclusions: 'details.stages and the incident summary: derived from event timestamps, an analyst judgement is still required',
      analyst_findings: 'alert status and feedback: only what an analyst recorded',
    },
  })
}

/** Latest incident for a source address: lets a threat event link to its correlated incident. */
export const mlIncidentLookup: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const miss = await need('investigations')
  if (miss) return unavailable(tr, miss)
  const ip = String(b.ip ?? '')
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(ip)) throw bad('invalid ip')
  const r = await tr.q('incident lookup', `SELECT investigation_id AS id, severity, original_severity, risk_score, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, length(detection_ids) AS detections, categories FROM ${ML('investigations')} FINAL WHERE key_value = {ip:String} AND day >= today() - 90 ORDER BY last_seen DESC LIMIT 5`, { ip })
  return tr.reply({ available: true, rows: r.rows })
}

export const ML_DEFS = {
  'POST /api/v4/traffic/direction': { perm: 'network.view', h: trafficDirection, cache: true, heavy: true },
  'POST /api/v4/ml/incidents': { perm: 'alerts.view', h: mlIncidents, heavy: true },
  'POST /api/v4/ml/incident': { perm: 'alerts.view', h: mlIncident, heavy: true },
  'POST /api/v4/ml/incident/lookup': { perm: 'alerts.view', h: mlIncidentLookup },
  'POST /api/v4/ml/overview': { perm: 'detection.view', h: mlOverview, cache: true, heavy: true },
  'POST /api/v4/ml/detections': { perm: 'detection.view', h: mlDetections, heavy: true },
  'POST /api/v4/ml/detection': { perm: 'detection.view', h: mlDetection },
  'POST /api/v4/ml/baseline': { perm: 'detection.view', h: mlBaseline, heavy: true },
  'POST /api/v4/ml/models': { perm: 'detection.view', h: mlModels, cache: true },
  'POST /api/v4/ml/health': { perm: 'detection.view', h: mlHealth },
  'POST /api/v4/ml/features': { perm: 'detection.view', h: mlFeatures, cache: true, heavy: true },
  'POST /api/v4/ip/behaviour': { perm: 'investigation.view', h: ipBehaviour, heavy: true },
}
