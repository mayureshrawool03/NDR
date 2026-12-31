// Bulk import planning. Pure: raw entries + what is already stored in, a validation report and the exact set of indicators to write out. Nothing here touches a database,
// and nothing here can reach enforcement: an imported indicator is only DATA for detection and review.
import { parseCsv } from '../inventory/model.ts'
import { IOC_TYPES, TYPE_INFO, iocKey, isIocType, normaliseEntry, type IocType, type Normalised, type RawEntry } from './ioc.ts'

export interface SourceMeta { id: string; title: string; reference?: string; issued?: string | null; tlp?: string | null; severity?: string | null; classification?: string | null; kind?: string }
export const SOURCE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/

export const IMPORT_LIMITS = { maxBytes: 900_000, maxEntries: 20_000, defaultTtlDays: 90, maxTtlDays: 730 }

export interface Candidate {
  type: IocType; normalized: string; matchable: boolean; classification: string | null; confidence: number | null
  expires_at: number; expiry_basis: string
  links: { source_id: string; original: string; expanded_from: string | null; section: string | null; note: string | null; file_name: string | null }[]
}
export interface RejectRow { row: number; source_id: string; section: string | null; original: string; token: string; code: string; message: string }
export interface ImportReport {
  total_entries: number; entries_with_rejections: number; entries_expanded: number
  indicators: { valid: number; unique: number; new: number; already_stored: number; cross_source: number; duplicates_in_file: number }
  by_type: Record<string, { unique: number; new: number }>
  rejected: RejectRow[]; rejected_total: number; warnings: { row: number; original: string; message: string }[]
  unsupported_matching: { type: string; label: string; count: number; needs: string }[]
  sources: string[]
  notes: string[]
}
export interface ExistingIoc { id: number; sources: string[]; status: string }

const SEV_NOTE = 'Importing an indicator never changes a firewall. It only makes the indicator available to detection and to analyst review.'

export interface PlanOptions { nowSec: number; ttlDays?: number; sources: Record<string, SourceMeta>; maxTtlDays?: number }

export function planImport(entries: RawEntry[], existing: Map<string, ExistingIoc>, opt: PlanOptions): { report: ImportReport; candidates: Candidate[] } {
  const ttl = Math.min(opt.maxTtlDays ?? IMPORT_LIMITS.maxTtlDays, Math.max(1, Math.floor(opt.ttlDays ?? IMPORT_LIMITS.defaultTtlDays)))
  const cand = new Map<string, Candidate>()
  const rejected: RejectRow[] = [], warnings: ImportReport['warnings'] = []
  let valid = 0, dupInFile = 0, expanded = 0, withRej = 0
  entries.forEach((e, i) => {
    const row = i + 1
    const r = normaliseEntry(e)
    if (r.rejects.length) withRej++
    for (const x of r.rejects) rejected.push({ row, source_id: e.source_id, section: e.section ?? null, original: r.entry.raw.slice(0, 300), token: x.token.slice(0, 120), code: x.code, message: x.message })
    if (r.items.some((x: Normalised) => x.expanded_from)) expanded++
    for (const it of r.items) {
      valid++
      for (const w of it.warnings) warnings.push({ row, original: it.original.slice(0, 200), message: w })
      const key = iocKey(it.type, it.normalized)
      const src = opt.sources[e.source_id]
      const exp = e.expires_at ?? opt.nowSec + ttl * 86400
      const link = { source_id: e.source_id, original: it.original.slice(0, 2000), expanded_from: it.expanded_from?.slice(0, 2000) ?? null, section: e.section ?? null, note: e.note ?? null, file_name: e.file_name ?? null }
      const have = cand.get(key)
      if (have) {
        dupInFile++
        if (!have.links.some((l) => l.source_id === link.source_id && l.original === link.original)) have.links.push(link)
        if (have.classification == null && (e.classification ?? src?.classification)) have.classification = e.classification ?? src?.classification ?? null
        continue
      }
      cand.set(key, {
        type: it.type, normalized: it.normalized, matchable: TYPE_INFO[it.type].matchable,
        classification: e.classification ?? src?.classification ?? null, confidence: typeof e.confidence === 'number' && e.confidence >= 0 && e.confidence <= 100 ? e.confidence : null,
        expires_at: exp, expiry_basis: e.expires_at ? 'set by the importer' : `platform default of ${ttl} days from import (the source gives none)`, links: [link],
      })
    }
  })
  const list = [...cand.values()]
  let isNew = 0, same = 0, cross = 0
  const byType: ImportReport['by_type'] = {}
  for (const c of list) {
    const ex = existing.get(iocKey(c.type, c.normalized))
    const t = (byType[c.type] ??= { unique: 0, new: 0 })
    t.unique++
    if (!ex) { isNew++; t.new++ }
    else if (c.links.every((l) => ex.sources.includes(l.source_id))) same++
    else cross++
  }
  const unsupported = IOC_TYPES.filter((t) => !TYPE_INFO[t].matchable && byType[t]).map((t) => ({ type: t, label: TYPE_INFO[t].label, count: byType[t].unique, needs: TYPE_INFO[t].needs ?? '' }))
  const rejectedAll = rejected.length
  return {
    candidates: list,
    report: {
      total_entries: entries.length, entries_with_rejections: withRej, entries_expanded: expanded,
      indicators: { valid, unique: list.length, new: isNew, already_stored: same, cross_source: cross, duplicates_in_file: dupInFile },
      by_type: byType, rejected: rejected.slice(0, 500), rejected_total: rejectedAll, warnings: warnings.slice(0, 200), unsupported_matching: unsupported,
      sources: [...new Set(entries.map((e) => e.source_id))],
      notes: [SEV_NOTE, ...(unsupported.length ? ['Some indicator types need telemetry this platform does not ingest. They are stored and searchable but can never produce a detection.'] : []), ...(rejectedAll ? [`${rejectedAll} token(s) were rejected and will NOT be used for detection or enforcement. Review them and correct the source if needed.`] : [])],
    },
  }
}

// ---------------------------------------------------------------- input formats
export interface ParsedInput { entries: RawEntry[]; errors: string[] }

/** Plain text (one indicator or shorthand list per line, `#` comments) or CSV with a header: indicator,type,classification,confidence,expires,notes. */
export function parseTextInput(content: string, format: 'text' | 'csv', source: SourceMeta): ParsedInput {
  const errors: string[] = []
  const entries: RawEntry[] = []
  if (format === 'csv') {
    const cells = parseCsv(content.replace(/^﻿/, ''))
    const head = (cells[0] ?? []).map((h) => h.trim().toLowerCase())
    const col = (n: string) => head.indexOf(n)
    const iv = ['indicator', 'value', 'ioc'].map(col).find((x) => x >= 0)
    if (iv === undefined) return { entries, errors: ['The CSV needs a header row with an "indicator" column (optional: type, classification, confidence, expires, section, notes).'] }
    for (const r of cells.slice(1)) {
      if (r.every((c) => !c.trim())) continue
      const g = (n: string) => (col(n) >= 0 ? (r[col(n)] ?? '').trim() : '')
      const conf = g('confidence'), exp = g('expires')
      let expires: number | null = null
      if (exp) { const t = Date.parse(exp); if (Number.isFinite(t)) expires = Math.floor(t / 1000); else errors.push(`expires "${exp.slice(0, 30)}" is not a date; the platform default is used`) }
      entries.push({ raw: r[iv] ?? '', type_hint: g('type') || null, source_id: source.id, section: g('section') || undefined, note: g('notes') || undefined, classification: g('classification') || null, confidence: conf !== '' && Number.isFinite(Number(conf)) ? Number(conf) : null, expires_at: expires })
    }
    return { entries, errors }
  }
  for (const line of content.split(/\r?\n/)) {
    const t = line.trim()
    if (!t || t.startsWith('#') || t.startsWith('//')) continue
    entries.push({ raw: t, source_id: source.id })
  }
  return { entries, errors }
}

export function parseJsonInput(content: string, source: SourceMeta): ParsedInput {
  let j: any
  try { j = JSON.parse(content) } catch (e) { return { entries: [], errors: [`The file is not valid JSON: ${(e as Error).message.slice(0, 120)}`] } }
  const arr = Array.isArray(j) ? j : Array.isArray(j?.entries) ? j.entries : Array.isArray(j?.indicators) ? j.indicators : null
  if (!arr) return { entries: [], errors: ['The JSON must be an array of indicators or an object with an "entries" array.'] }
  const entries: RawEntry[] = [], errors: string[] = []
  arr.forEach((x: any, i: number) => {
    if (typeof x === 'string') return entries.push({ raw: x, source_id: source.id })
    if (!x || typeof x !== 'object' || typeof (x.raw ?? x.indicator ?? x.value) !== 'string') return errors.push(`item ${i + 1} has no "indicator" text`)
    const type = x.type ?? x.type_hint
    entries.push({ raw: String(x.raw ?? x.indicator ?? x.value), type_hint: typeof type === 'string' ? type : null, source_id: source.id, section: typeof x.section === 'string' ? x.section : undefined, note: typeof x.note === 'string' ? x.note : typeof x.notes === 'string' ? x.notes : undefined,
      classification: typeof x.classification === 'string' ? x.classification : null, confidence: typeof x.confidence === 'number' ? x.confidence : null, expires_at: typeof x.expires_at === 'number' ? x.expires_at : null })
  })
  return { entries, errors }
}

export const typeOk = (t: string): t is IocType => isIocType(t)
