// PostgreSQL access for indicators: applying an import, search and filters, manual review, history and the active matching set.
// No function here touches ClickHouse, a firewall or the enforcement tables: indicators are data.
import { all, get, now, q, run, tx } from '../auth/db.ts'
import { IMPORT_LIMITS, planImport, type Candidate, type ExistingIoc, type ImportReport, type PlanOptions, type SourceMeta } from './importer.ts'
import { TYPE_INFO, iocKey, type IocType, type RawEntry } from './ioc.ts'

export type IocStatus = 'active' | 'expired' | 'revoked'
export type ReviewStatus = 'pending' | 'confirmed' | 'needs_attention' | 'false_positive'
export interface IocRow {
  id: number; type: IocType; normalized: string; original: string; matchable: boolean; status: IocStatus; review_status: ReviewStatus; classification: string | null; source_confidence: number | null
  expires_at: number | null; expiry_basis: string; first_imported_at: number; last_seen_in_source_at: number; imported_by: string | null; reviewed_by: string | null; reviewed_at: number | null; review_note: string | null
  detections: number; last_detection_at: number | null; effective_status: 'active' | 'expired' | 'revoked' | 'false_positive'
}

/** An indicator may drive detection only while it is active, unexpired and not marked false positive. SQL form (alias `i`) and the pure form agree. */
export const ACTIVE_SQL = (a = 'i') => `${a}.status = 'active' AND ${a}.review_status <> 'false_positive' AND (${a}.expires_at IS NULL OR ${a}.expires_at > ?)`
export const effectiveStatus = (r: { status: string; review_status: string; expires_at: number | null }, at = now()): IocRow['effective_status'] =>
  r.status === 'revoked' ? 'revoked' : r.status === 'expired' || (r.expires_at != null && r.expires_at <= at) ? 'expired' : r.review_status === 'false_positive' ? 'false_positive' : 'active'

const chunks = <T>(a: T[], n: number): T[][] => { const o: T[][] = []; for (let i = 0; i < a.length; i += n) o.push(a.slice(i, i + n)); return o }

export async function existingFor(cands: { type: string; normalized: string }[]): Promise<Map<string, ExistingIoc>> {
  const out = new Map<string, ExistingIoc>()
  for (const part of chunks(cands, 2000)) {
    const rows = await all<any>(`SELECT i.id, i.type, i.normalized, i.status, COALESCE(array_agg(s.source_id) FILTER (WHERE s.source_id IS NOT NULL), '{}') AS sources
      FROM ti_iocs i LEFT JOIN ti_ioc_sources s ON s.ioc_id = i.id
      WHERE (i.type, i.normalized) IN (SELECT * FROM unnest(?::text[], ?::text[])) GROUP BY i.id`, part.map((c) => c.type), part.map((c) => c.normalized))
    for (const r of rows) out.set(iocKey(r.type, r.normalized), { id: r.id, sources: [...new Set<string>(r.sources)], status: r.status })
  }
  return out
}

export interface ImportRequest { entries: RawEntry[]; sources: SourceMeta[]; actor: string; apply: boolean; label?: string; ttlDays?: number }
export interface ImportOutcome { report: ImportReport; applied: boolean; import_id: number | null }

/** Plans against what is stored, and (only when `apply`) writes everything in ONE transaction: either the whole import lands or none of it does. */
export async function importIocs(req: ImportRequest): Promise<ImportOutcome> {
  const t = now()
  const srcMap = Object.fromEntries(req.sources.map((s) => [s.id, s]))
  const firstPass = planImport(req.entries, new Map(), { nowSec: t, ttlDays: req.ttlDays, sources: srcMap } satisfies PlanOptions)
  const existing = await existingFor(firstPass.candidates)
  const { report, candidates } = planImport(req.entries, existing, { nowSec: t, ttlDays: req.ttlDays, sources: srcMap })
  if (!req.apply) return { report, applied: false, import_id: null }
  const importId = await tx(async () => {
    for (const s of req.sources) await run(`INSERT INTO ti_sources (id, title, reference, issued, tlp, severity, classification, kind, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (id) DO UPDATE SET title = EXCLUDED.title, reference = EXCLUDED.reference, issued = EXCLUDED.issued, tlp = EXCLUDED.tlp, severity = EXCLUDED.severity, classification = EXCLUDED.classification`,
    s.id, s.title.slice(0, 300), (s.reference ?? '').slice(0, 300), s.issued ?? null, s.tlp ?? null, s.severity ?? null, s.classification ?? null, s.kind ?? 'advisory', t, req.actor)
    const imp = (await get<{ id: number }>('INSERT INTO ti_imports (ts, actor, label, counts, report) VALUES (?, ?, ?, ?::jsonb, ?::jsonb) RETURNING id', t, req.actor, (req.label ?? '').slice(0, 200) || null, JSON.stringify(report.indicators), JSON.stringify(report)))!.id
    const ids = new Map<string, { id: number; inserted: boolean }>()
    for (const part of chunks(candidates, 250)) {
      const vals: unknown[] = []
      const ph = part.map((c) => { vals.push(c.type, c.normalized, c.links[0].original, c.matchable, c.classification, c.confidence, c.expires_at, c.expiry_basis, t, t, req.actor); return '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)' }).join(',')
      const rows = await all<any>(`INSERT INTO ti_iocs (type, normalized, original, matchable, classification, source_confidence, expires_at, expiry_basis, first_imported_at, last_seen_in_source_at, imported_by) VALUES ${ph}
        ON CONFLICT (type, normalized) DO UPDATE SET last_seen_in_source_at = EXCLUDED.last_seen_in_source_at RETURNING id, type, normalized, (xmax = 0) AS inserted`, ...vals)
      for (const r of rows) ids.set(iocKey(r.type, r.normalized), { id: r.id, inserted: r.inserted })
    }
    const links: { ioc: number; c: Candidate; l: Candidate['links'][number] }[] = []
    for (const c of candidates) for (const l of c.links) links.push({ ioc: ids.get(iocKey(c.type, c.normalized))!.id, c, l })
    const newLink = new Set<number>()
    for (const part of chunks(links, 250)) {
      const vals: unknown[] = []
      const ph = part.map((x) => { vals.push(x.ioc, x.l.source_id, x.l.original, x.l.expanded_from, x.l.section, x.l.note, x.l.file_name, t, imp); return '(?, ?, ?, ?, ?, ?, ?, ?, ?)' }).join(',')
      const rows = await all<any>(`INSERT INTO ti_ioc_sources (ioc_id, source_id, original, expanded_from, section, note, file_name, imported_at, import_id) VALUES ${ph} ON CONFLICT DO NOTHING RETURNING ioc_id`, ...vals)
      for (const r of rows) newLink.add(r.ioc_id)
    }
    const hist: [number, string, string | null, string | null, string][] = []
    for (const c of candidates) {
      const r = ids.get(iocKey(c.type, c.normalized))!
      if (r.inserted) hist.push([r.id, 'imported', null, c.links.map((l) => l.source_id).join(','), JSON.stringify({ import_id: imp, sources: [...new Set(c.links.map((l) => l.source_id))] })])
      else if (newLink.has(r.id)) hist.push([r.id, 'seen_in_additional_source', null, c.links.map((l) => l.source_id).join(','), JSON.stringify({ import_id: imp })])
    }
    for (const part of chunks(hist, 250)) {
      const vals: unknown[] = []
      const ph = part.map((h) => { vals.push(h[0], t, req.actor, h[1], h[2], h[3], h[4]); return '(?, ?, ?, ?, ?, ?, ?::jsonb)' }).join(',')
      await run(`INSERT INTO ti_ioc_history (ioc_id, ts, actor, event, from_value, to_value, detail) VALUES ${ph}`, ...vals)
    }
    // an indicator that had expired or been revoked and appears again in a source is NOT silently revived: it is flagged for a person to decide
    const back = candidates.filter((c) => { const e = existing.get(iocKey(c.type, c.normalized)); return e && e.status !== 'active' && !ids.get(iocKey(c.type, c.normalized))!.inserted })
    for (const c of back) {
      const id = ids.get(iocKey(c.type, c.normalized))!.id
      await run("UPDATE ti_iocs SET review_status = 'needs_attention' WHERE id = ? AND review_status <> 'false_positive'", id)
      await run("INSERT INTO ti_ioc_history (ioc_id, ts, actor, event, detail) VALUES (?, ?, ?, 'reappeared_in_source', ?::jsonb)", id, t, req.actor, JSON.stringify({ import_id: imp, note: 'was expired or revoked; review before it is used again' }))
    }
    return imp
  })
  return { report, applied: true, import_id: importId }
}

// ---------------------------------------------------------------- search
export interface IocFilter { q?: string; type?: string; source_id?: string; status?: string; review_status?: string; matchable?: boolean; expiring_days?: number; limit?: number; offset?: number }
const esc = (s: string) => s.replace(/[\\%_]/g, (m) => `\\${m}`)

export async function listIocs(f: IocFilter) {
  const t = now()
  const w: string[] = [], a: unknown[] = []
  if (f.q) { const p = `%${esc(f.q.trim().slice(0, 100))}%`; w.push(`(i.normalized ILIKE ? OR i.original ILIKE ? OR EXISTS (SELECT 1 FROM ti_ioc_sources s WHERE s.ioc_id = i.id AND (s.original ILIKE ? OR s.file_name ILIKE ?)))`); a.push(p, p, p, p) }
  if (f.type) { w.push('i.type = ?'); a.push(f.type) }
  if (f.source_id) { w.push('EXISTS (SELECT 1 FROM ti_ioc_sources s WHERE s.ioc_id = i.id AND s.source_id = ?)'); a.push(f.source_id) }
  if (f.matchable != null) { w.push('i.matchable = ?'); a.push(f.matchable) }
  if (f.review_status) { w.push('i.review_status = ?'); a.push(f.review_status) }
  if (f.status === 'active') { w.push(ACTIVE_SQL()); a.push(t) }
  else if (f.status === 'expired') { w.push("i.status <> 'revoked' AND (i.status = 'expired' OR (i.expires_at IS NOT NULL AND i.expires_at <= ?))"); a.push(t) }
  else if (f.status === 'revoked') w.push("i.status = 'revoked'")
  if (f.expiring_days) { w.push("i.status = 'active' AND i.expires_at IS NOT NULL AND i.expires_at > ? AND i.expires_at <= ?"); a.push(t, t + Math.min(365, Math.max(1, Math.floor(f.expiring_days))) * 86400) }
  const where = w.length ? `WHERE ${w.join(' AND ')}` : ''
  const limit = Math.min(200, Math.max(1, Math.floor(f.limit ?? 50))), offset = Math.min(100_000, Math.max(0, Math.floor(f.offset ?? 0)))
  const total = (await get<{ n: number }>(`SELECT count(*) AS n FROM ti_iocs i ${where}`, ...a))!.n
  const rows = await all<any>(`SELECT i.*, COALESCE((SELECT array_agg(DISTINCT s.source_id) FROM ti_ioc_sources s WHERE s.ioc_id = i.id), '{}') AS sources
    FROM ti_iocs i ${where} ORDER BY i.last_detection_at DESC NULLS LAST, i.first_imported_at DESC, i.id DESC LIMIT ? OFFSET ?`, ...a, limit, offset)
  return { total, rows: rows.map((r: any) => ({ ...r, effective_status: effectiveStatus(r, t) })) as (IocRow & { sources: string[] })[] }
}

export async function iocSummary() {
  const t = now()
  const by = await all<any>(`SELECT type, count(*) AS n, count(*) FILTER (WHERE ${ACTIVE_SQL()}) AS active FROM ti_iocs i GROUP BY type ORDER BY type`, t)
  const src = await all<any>(`SELECT s.id, s.title, s.reference, s.issued, s.tlp, s.classification, count(DISTINCT l.ioc_id) AS indicators, max(l.imported_at) AS last_import
    FROM ti_sources s LEFT JOIN ti_ioc_sources l ON l.source_id = s.id GROUP BY s.id ORDER BY s.issued DESC NULLS LAST, s.id`)
  const c = (await get<any>(`SELECT count(*) AS total, count(*) FILTER (WHERE ${ACTIVE_SQL()}) AS active, count(*) FILTER (WHERE status = 'revoked') AS revoked,
      count(*) FILTER (WHERE review_status = 'pending') AS pending, count(*) FILTER (WHERE review_status = 'needs_attention') AS needs_attention, count(*) FILTER (WHERE review_status = 'false_positive') AS false_positive,
      count(*) FILTER (WHERE status = 'active' AND expires_at > ? AND expires_at <= ?) AS expiring_14d, count(*) FILTER (WHERE detections > 0) AS with_detections
    FROM ti_iocs i`, t, t, t + 14 * 86400))!
  const last = await get<any>('SELECT id, ts, actor, label, counts FROM ti_imports ORDER BY id DESC LIMIT 1')
  return { counts: { total: c.total, active: c.active, revoked: c.revoked, pending_review: c.pending, needs_attention: c.needs_attention, false_positive: c.false_positive, expiring_14d: c.expiring_14d, with_detections: c.with_detections }, by_type: by.map((r: any) => ({ type: r.type, label: TYPE_INFO[r.type as IocType]?.label ?? r.type, matchable: TYPE_INFO[r.type as IocType]?.matchable ?? false, total: r.n, active: r.active })), sources: src, last_import: last ?? null }
}

export async function iocDetail(id: number) {
  const r = await get<any>('SELECT * FROM ti_iocs WHERE id = ?', id)
  if (!r) return null
  const sources = await all<any>('SELECT l.source_id, s.title, s.reference, s.issued, l.original, l.expanded_from, l.section, l.note, l.file_name, l.imported_at FROM ti_ioc_sources l JOIN ti_sources s ON s.id = l.source_id WHERE l.ioc_id = ? ORDER BY l.imported_at, l.source_id', id)
  const history = await all<any>('SELECT id, ts, actor, event, from_value, to_value, detail FROM ti_ioc_history WHERE ioc_id = ? ORDER BY id DESC LIMIT 100', id)
  return { ...r, effective_status: effectiveStatus(r), sources, history, type_info: TYPE_INFO[r.type as IocType] }
}

// ---------------------------------------------------------------- manual review
export type ReviewAction = 'confirm' | 'needs_attention' | 'false_positive' | 'revoke' | 'reactivate' | 'extend' | 'set_pending'
const NEXT: Record<Exclude<ReviewAction, 'extend'>, { status?: IocStatus; review?: ReviewStatus }> = {
  confirm: { review: 'confirmed' }, needs_attention: { review: 'needs_attention' }, false_positive: { review: 'false_positive' }, revoke: { status: 'revoked' }, reactivate: { status: 'active' }, set_pending: { review: 'pending' },
}
export async function reviewIoc(id: number, action: ReviewAction, actor: string, note: string, extendDays?: number): Promise<IocRow | null> {
  return tx(async () => {
    const cur = await get<any>('SELECT * FROM ti_iocs WHERE id = ? FOR UPDATE', id)
    if (!cur) return null
    const t = now()
    if (action === 'extend') {
      const d = Math.min(IMPORT_LIMITS.maxTtlDays, Math.max(1, Math.floor(extendDays ?? 0)))
      const base = Math.max(cur.expires_at ?? t, t)
      await run("UPDATE ti_iocs SET expires_at = ?, expiry_basis = ?, status = CASE WHEN status = 'expired' THEN 'active' ELSE status END, reviewed_by = ?, reviewed_at = ?, review_note = ? WHERE id = ?", base + d * 86400, `extended by ${actor}: ${note.slice(0, 120)}`, actor, t, note.slice(0, 500), id)
      await run("INSERT INTO ti_ioc_history (ioc_id, ts, actor, event, from_value, to_value, detail) VALUES (?, ?, ?, 'expiry_extended', ?, ?, ?::jsonb)", id, t, actor, String(cur.expires_at ?? ''), String(base + d * 86400), JSON.stringify({ days: d, note: note.slice(0, 500) }))
    } else {
      const n = NEXT[action]
      if (!n) throw new Error('unknown review action')
      if (n.status === 'active' && cur.status === 'active') return get<any>('SELECT * FROM ti_iocs WHERE id = ?', id)
      await run('UPDATE ti_iocs SET status = COALESCE(?, status), review_status = COALESCE(?, review_status), reviewed_by = ?, reviewed_at = ?, review_note = ? WHERE id = ?', n.status ?? null, n.review ?? null, actor, t, note.slice(0, 500), id)
      await run('INSERT INTO ti_ioc_history (ioc_id, ts, actor, event, from_value, to_value, detail) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb)', id, t, actor, `review:${action}`, n.status ? cur.status : cur.review_status, n.status ?? n.review ?? null, JSON.stringify({ note: note.slice(0, 500) }))
    }
    const row = await get<any>('SELECT * FROM ti_iocs WHERE id = ?', id)
    return { ...row, effective_status: effectiveStatus(row) }
  })
}

/** Marks indicators whose expiry passed as expired (they were already excluded from matching by ACTIVE_SQL; this makes the state and the history explicit). */
export async function expireIocs(): Promise<number> {
  const t = now()
  return tx(async () => {
    const rows = await all<{ id: number }>("UPDATE ti_iocs SET status = 'expired' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ? RETURNING id", t)
    for (const part of chunks(rows, 250)) {
      const vals: unknown[] = []
      const ph = part.map((r: any) => { vals.push(r.id, t); return "(?, ?, 'system', 'expired', 'active', 'expired')" }).join(',')
      await run(`INSERT INTO ti_ioc_history (ioc_id, ts, actor, event, from_value, to_value) VALUES ${ph}`, ...vals)
    }
    return rows.length
  })
}

// ---------------------------------------------------------------- the active set used by detection
export interface ActiveIoc { id: number; type: IocType; normalized: string; classification: string | null; review_status: ReviewStatus; sources: string[]; expires_at: number | null }
export async function activeIocs(types: IocType[]): Promise<ActiveIoc[]> {
  const rows = await all<any>(`SELECT i.id, i.type, i.normalized, i.classification, i.review_status, i.expires_at,
      COALESCE((SELECT array_agg(DISTINCT s.source_id) FROM ti_ioc_sources s WHERE s.ioc_id = i.id), '{}') AS sources
    FROM ti_iocs i WHERE i.matchable AND i.type = ANY(?) AND ${ACTIVE_SQL()}`, `{${types.join(',')}}`, now())
  return rows as ActiveIoc[]
}

export async function noteDetection(iocId: number, at: number, n = 1) { await run('UPDATE ti_iocs SET detections = detections + ?, last_detection_at = GREATEST(COALESCE(last_detection_at, 0), ?) WHERE id = ?', n, at, iocId) }

