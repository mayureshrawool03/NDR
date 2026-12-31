// The two CSIRT-Fin advisories as bundled data (data/csirt-fin-advisories.json, produced by scripts/ti-extract-advisories.py from the supplied PDFs).
// The file holds every indicator exactly as printed; this loader only types it. Validation, expansion and de-duplication happen in the importer, so the bundled advisories
// and a user's upload go through the same checks and produce the same kind of report.
import { readFileSync } from 'node:fs'
import type { RawEntry } from './ioc.ts'
import type { SourceMeta } from './importer.ts'

export interface Bundled { generated_from: string[]; sources: SourceMeta[]; entries: RawEntry[] }

let cache: Bundled | null = null
export function loadBundledAdvisories(): Bundled {
  if (cache) return cache
  const j = JSON.parse(readFileSync(new URL('./data/csirt-fin-advisories.json', import.meta.url), 'utf8'))
  cache = {
    generated_from: j.generated_from,
    sources: j.sources.map((s: any): SourceMeta => ({ id: s.id, title: s.title, reference: s.reference, issued: s.issued, tlp: s.tlp, severity: s.severity, classification: s.classification, kind: 'advisory' })),
    entries: j.entries.map((e: any): RawEntry => ({ raw: e.raw, type_hint: e.type_hint, source_id: e.source_id, section: e.section, note: e.note, file_name: e.file_name })),
  }
  return cache
}
