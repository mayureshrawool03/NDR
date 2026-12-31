// Detection persistence (PostgreSQL ti_detections). One row per (rule, host, peer, port, action, UTC day): repeated observations of the same thing update ONE row, so the
// analyst sees a finding with a count, not a flood. A row is never deleted by the engine; analysts change its status and every change is kept in the note/timeline fields.
import { all, get, now, run, tx } from '../auth/db.ts'
import { sevRank, type Severity } from '../notify/policy.ts'

export type Confidence = 'exact_indicator' | 'behavioral' | 'weak' | 'policy'
export interface DetectionInput {
  dedupe_key: string; rule: string; category: string; severity: Severity; confidence: Confidence
  host_ip: string | null; host_name?: string | null; host_env?: string | null; host_criticality?: string | null
  peer_ip: string | null; dst_port: number | null; protocol: string | null; direction: string | null; action: string | null
  ioc_id: number | null; indicator: string | null; advisories: string[]
  first_seen: number; last_seen: number; events: number; bytes: number | null; window_sec: number | null
  evidence: Record<string, unknown>
  /** 'add': this run saw NEW rows (ingest-window scans), so the counter grows. 'set': this run recomputed a whole window, so the counter is replaced by the larger value. */
  mode: 'add' | 'set'
}
export interface Upserted { id: number; inserted: boolean; severity: Severity; old_severity: Severity | null; status: string; reopened: boolean }

const SEV_SQL = "array_position(ARRAY['informational','low','medium','high','critical'], ?)"
const day = (t: number) => new Date(t * 1000).toISOString().slice(0, 10)
export const dayKey = (t: number) => day(t)

export async function upsertDetection(d: DetectionInput): Promise<Upserted> {
  const t = now()
  const r = await get<any>(`WITH old AS (SELECT severity, status FROM ti_detections WHERE dedupe_key = ?)
    INSERT INTO ti_detections (dedupe_key, rule, category, severity, confidence, host_ip, host_name, host_env, host_criticality, peer_ip, dst_port, protocol, direction, action, ioc_id, indicator, advisories,
      first_seen, last_seen, events, bytes, window_sec, evidence, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?)
    ON CONFLICT (dedupe_key) DO UPDATE SET
      severity = CASE WHEN array_position(ARRAY['informational','low','medium','high','critical'], EXCLUDED.severity) > array_position(ARRAY['informational','low','medium','high','critical'], ti_detections.severity) THEN EXCLUDED.severity ELSE ti_detections.severity END,
      events = CASE WHEN ? = 'add' THEN ti_detections.events + EXCLUDED.events ELSE GREATEST(ti_detections.events, EXCLUDED.events) END,
      bytes = CASE WHEN ? = 'add' THEN COALESCE(ti_detections.bytes, 0) + COALESCE(EXCLUDED.bytes, 0) ELSE GREATEST(ti_detections.bytes, EXCLUDED.bytes) END,
      first_seen = LEAST(ti_detections.first_seen, EXCLUDED.first_seen), last_seen = GREATEST(ti_detections.last_seen, EXCLUDED.last_seen),
      host_name = COALESCE(EXCLUDED.host_name, ti_detections.host_name), host_env = COALESCE(EXCLUDED.host_env, ti_detections.host_env), host_criticality = COALESCE(EXCLUDED.host_criticality, ti_detections.host_criticality),
      evidence = EXCLUDED.evidence, status = CASE WHEN ti_detections.status = 'resolved' THEN 'open' ELSE ti_detections.status END, updated_at = EXCLUDED.updated_at
    RETURNING id, (xmax = 0) AS inserted, severity, status, (SELECT severity FROM old) AS old_severity, (SELECT status FROM old) AS old_status`,
  d.dedupe_key, d.dedupe_key, d.rule, d.category, d.severity, d.confidence, d.host_ip, d.host_name ?? null, d.host_env ?? null, d.host_criticality ?? null, d.peer_ip, d.dst_port, d.protocol, d.direction, d.action, d.ioc_id, d.indicator, d.advisories,
  d.first_seen, d.last_seen, d.events, d.bytes, d.window_sec, JSON.stringify(d.evidence), t, t, d.mode, d.mode)
  if (r.inserted && d.ioc_id != null) await run('UPDATE ti_iocs SET detections = detections + 1, last_detection_at = GREATEST(COALESCE(last_detection_at, 0), ?) WHERE id = ?', d.last_seen, d.ioc_id)
  else if (d.ioc_id != null) await run('UPDATE ti_iocs SET last_detection_at = GREATEST(COALESCE(last_detection_at, 0), ?) WHERE id = ?', d.last_seen, d.ioc_id)
  return { id: r.id, inserted: r.inserted, severity: r.severity, old_severity: r.old_severity ?? null, status: r.status, reopened: r.old_status === 'resolved' }
}


export interface DetFilter { category?: string | string[]; rule?: string; severity?: string; min_severity?: string; status?: string; host_ip?: string; peer_ip?: string; ip?: string; src_ip?: string; dst_ip?: string; port?: number; ioc_id?: number; from?: number; to?: number; direction?: string; q?: string; limit?: number; offset?: number; only_actionable?: boolean }
const esc = (s: string) => s.replace(/[\\%_]/g, (m) => `\\${m}`)

export async function listDetections(f: DetFilter) {
  const w: string[] = [], a: unknown[] = []
  const cats = f.category ? (Array.isArray(f.category) ? f.category : [f.category]) : []
  if (cats.length) { w.push('d.category = ANY(?)'); a.push(`{${cats.join(',')}}`) }
  if (f.rule) { w.push('d.rule = ?'); a.push(f.rule) }
  if (f.severity) { w.push('d.severity = ?'); a.push(f.severity) }
  if (f.min_severity) { w.push("array_position(ARRAY['informational','low','medium','high','critical'], d.severity) >= ?"); a.push(sevRank(f.min_severity) + 1) }
  if (f.status) { w.push('d.status = ?'); a.push(f.status) }
  if (f.only_actionable) w.push("d.status IN ('open','reviewing') AND d.severity <> 'informational'")
  if (f.host_ip) { w.push('d.host_ip = ?'); a.push(f.host_ip) }
  if (f.peer_ip) { w.push('d.peer_ip = ?'); a.push(f.peer_ip) }
  // Source and destination follow the direction: for an inbound finding the peer is the source, otherwise the host is (the same rule the Critical Alerts card uses for its title).
  if (f.ip) { w.push('(d.host_ip = ? OR d.peer_ip = ?)'); a.push(f.ip, f.ip) }
  if (f.src_ip) { w.push("((d.direction = 'inbound' AND d.peer_ip = ?) OR (COALESCE(d.direction,'') <> 'inbound' AND d.host_ip = ?))"); a.push(f.src_ip, f.src_ip) }
  if (f.dst_ip) { w.push("((d.direction = 'inbound' AND d.host_ip = ?) OR (COALESCE(d.direction,'') <> 'inbound' AND d.peer_ip = ?))"); a.push(f.dst_ip, f.dst_ip) }
  if (f.port != null) { w.push('d.dst_port = ?'); a.push(f.port) }
  if (f.ioc_id != null) { w.push('d.ioc_id = ?'); a.push(f.ioc_id) }
  if (f.direction) { w.push('d.direction = ?'); a.push(f.direction) }
  if (f.from) { w.push('d.last_seen >= ?'); a.push(f.from) }
  if (f.to) { w.push('d.first_seen <= ?'); a.push(f.to) }
  if (f.q) { const p = `%${esc(f.q.trim().slice(0, 100))}%`; w.push('(d.host_ip ILIKE ? OR d.peer_ip ILIKE ? OR d.indicator ILIKE ? OR d.host_name ILIKE ? OR d.rule ILIKE ?)'); a.push(p, p, p, p, p) }
  const where = w.length ? `WHERE ${w.join(' AND ')}` : ''
  const limit = Math.min(500, Math.max(1, Math.floor(f.limit ?? 50))), offset = Math.min(100_000, Math.max(0, Math.floor(f.offset ?? 0)))
  const total = (await get<{ n: number }>(`SELECT count(*) AS n FROM ti_detections d ${where}`, ...a))!.n
  const rows = await all<any>(`SELECT d.* FROM ti_detections d ${where} ORDER BY array_position(ARRAY['informational','low','medium','high','critical'], d.severity) DESC, d.last_seen DESC, d.id DESC LIMIT ? OFFSET ?`, ...a, limit, offset)
  return { total, rows }
}

export const getDetection = (id: number) => get<any>('SELECT * FROM ti_detections WHERE id = ?', id)

export async function detectionSummary(sinceSec: number) {
  const t = now()
  const open = "status IN ('open','reviewing')"
  const c = (await get<any>(`SELECT count(*) FILTER (WHERE ${open}) AS open, count(*) FILTER (WHERE ${open} AND severity IN ('high','critical')) AS high_open,
      count(*) FILTER (WHERE last_seen >= ?) AS recent, count(DISTINCT host_ip) FILTER (WHERE ${open} AND severity <> 'informational' AND host_ip IS NOT NULL) AS hosts
    FROM ti_detections`, t - sinceSec))!
  const by = await all<any>(`SELECT category, count(*) AS n, count(*) FILTER (WHERE ${open} AND severity <> 'informational') AS open FROM ti_detections GROUP BY category`)
  const sev = await all<any>(`SELECT severity, count(*) AS n FROM ti_detections WHERE ${open} GROUP BY severity`)
  return { open: c.open, high_open: c.high_open, recent: c.recent, affected_hosts: c.hosts, by_category: by, by_severity: sev }
}

export type DetStatus = 'open' | 'reviewing' | 'resolved' | 'false_positive'
export async function setDetectionStatus(id: number, status: DetStatus, actor: string, note: string) {
  return tx(async () => {
    const cur = await get<any>('SELECT * FROM ti_detections WHERE id = ? FOR UPDATE', id)
    if (!cur) return null
    await run('UPDATE ti_detections SET status = ?, status_by = ?, status_at = ?, note = ?, updated_at = ? WHERE id = ?', status, actor, now(), note.slice(0, 1000), now(), id)
    return { from: cur.status as string, row: (await get<any>('SELECT * FROM ti_detections WHERE id = ?', id))! }
  })
}

export const markNotified = (id: number) => run('UPDATE ti_detections SET notified_at = ? WHERE id = ?', now(), id)

// ---------------------------------------------------------------- scanner state (watermarks, last results)
export async function getState<T = any>(key: string): Promise<T | null> { const r = await get<{ value: T }>('SELECT value FROM ti_state WHERE key = ?', key); return r ? r.value : null }
export const setState = (key: string, value: unknown) => run('INSERT INTO ti_state (key, value, updated_at) VALUES (?, ?::jsonb, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at', key, JSON.stringify(value), now())

export async function loadRuleSettings(): Promise<Map<string, { enabled: boolean; params: Record<string, any> }>> {
  const rows = await all<any>('SELECT rule, enabled, params FROM ti_rule_settings')
  return new Map(rows.map((r: any) => [r.rule, { enabled: r.enabled, params: r.params }]))
}
export async function saveRuleSettings(rule: string, enabled: boolean, params: Record<string, unknown>, actor: string) {
  await run(`INSERT INTO ti_rule_settings (rule, enabled, params, updated_by, updated_at) VALUES (?, ?, ?::jsonb, ?, ?)
    ON CONFLICT (rule) DO UPDATE SET enabled = EXCLUDED.enabled, params = EXCLUDED.params, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`, rule, enabled, JSON.stringify(params), actor, now())
}
export const resetRuleSettings = (rule: string) => run('DELETE FROM ti_rule_settings WHERE rule = ?', rule)
