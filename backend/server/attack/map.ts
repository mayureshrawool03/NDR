// Per-event ATT&CK mapping for firewall threat events. Pure functions: no I/O, never throws, nothing is stored.
//   * A mapping is only made from what the signature itself names (threat_category, and a few words in threat_name).
//   * Every mapping is an ATTEMPTED technique (the firewall saw a signature match; nothing here shows execution on a host).
//   * An event no rule covers is reported as `unmapped` with a reason. There is no default technique.
import { resolve } from './catalog.ts'

export const MAPPER_VERSION = 1
export type Confidence = 'low' | 'medium' | 'high'
const RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 }

export interface Evidence { field: string; value: string }
export interface AttackMapping {
  tactic_id: string; tactic: string; technique_id: string; technique: string
  confidence: Confidence; basis: string; evidence: Evidence[]; rule_id: string; evidenced_as: 'attempt'
}
export type UnmappedReason = 'no_rule' | 'insufficient_fields' | 'malformed'
export type EventAttack = { status: 'mapped'; mappings: AttackMapping[] } | { status: 'unmapped'; reason: UnmappedReason }

/** Fields the rules read. Everything arrives from logs and is untrusted. */
export type EventLike = Record<string, unknown>

/** Printable, length-bounded copy of a log value. Control characters (including ANSI and newlines) become spaces. */
export const clean = (v: unknown, max = 120): string => {
  if (v == null) return ''
  const s = typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'bigint' || typeof v === 'boolean' ? String(v) : ''
  // eslint-disable-next-line no-control-regex
  return s.slice(0, max * 2).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)
}

const EXTERNAL_ZONE = /^(wan|untrust|internet|external|outside)$/i
/** Inbound = the source zone is external and the destination zone is not. Unknown when either zone is missing. */
const inbound = (e: EventLike): boolean | null => {
  const s = clean(e.src_zone, 40), d = clean(e.dst_zone, 40)
  if (!s || !d) return null
  return EXTERNAL_ZONE.test(s) && !EXTERNAL_ZONE.test(d)
}

interface Rule {
  id: string
  /** returns the mappings this rule contributes for an event, or [] */
  apply: (e: EventLike, cat: string, name: string) => Array<{ technique: string; confidence: Confidence; basis: string; evidence: Evidence[] }>
}

const catEv = (cat: string): Evidence[] => [{ field: 'threat_category', value: cat }]
const exploit = (what: string) => (e: EventLike, cat: string) => {
  const inb = inbound(e)
  return [{ technique: 'T1190', confidence: (inb ? 'high' : 'medium') as Confidence, basis: `Firewall signature category "${cat}" identifies ${what}${inb ? ' from an external source' : inb === false ? ' (not clearly from an external source)' : ' (direction unknown)'}. Whether it succeeded is not shown.`, evidence: [...catEv(cat), ...(inb == null ? [] : [{ field: 'zones', value: `${clean(e.src_zone, 40)} → ${clean(e.dst_zone, 40)}` }])] }]
}

const RULES: Rule[] = [
  { id: 'pan.code-execution', apply: (e, c, n) => (c === 'code-execution' ? exploit('a code-execution attempt')(e, c) : []) },
  { id: 'pan.sql-injection', apply: (e, c, n) => (c === 'sql-injection' ? exploit('a SQL-injection attempt')(e, c) : []) },
  { id: 'pan.overflow', apply: (e, c) => (c === 'overflow' ? [{ technique: 'T1190', confidence: 'medium', basis: `Firewall signature category "${c}" identifies an overflow exploit attempt.`, evidence: catEv(c) }] : []) },
  { id: 'pan.info-leak', apply: (e, c) => (c === 'info-leak' ? [
    { technique: 'T1190', confidence: 'low', basis: `Firewall signature category "${c}" is an information-disclosure probe; it may precede exploitation of a public-facing service.`, evidence: catEv(c) },
    { technique: 'T1595', confidence: 'low', basis: `The same probe may be reconnaissance. The log cannot tell the two apart.`, evidence: catEv(c) },
  ] : []) },
  { id: 'pan.brute-force', apply: (e, c) => (c === 'brute-force' ? [{ technique: 'T1110', confidence: 'medium', basis: `Firewall signature category "${c}". Whether any credential was guessed is not visible.`, evidence: catEv(c) }] : []) },
  { id: 'pan.dos', apply: (e, c) => (c === 'dos' ? [{ technique: 'T1498', confidence: 'medium', basis: `Firewall signature category "${c}" is a denial-of-service signature.`, evidence: catEv(c) }] : []) },
  { id: 'pan.command-and-control', apply: (e, c) => (c === 'command-and-control' ? [{ technique: 'T1071', confidence: 'medium', basis: `Firewall signature category "${c}". The specific protocol is not named by the category.`, evidence: catEv(c) }] : []) },
  { id: 'pan.spyware', apply: (e, c) => (c === 'spyware' ? [{ technique: 'T1071', confidence: 'low', basis: `Firewall signature category "${c}" (callback or beacon signatures). Command-and-control is inferred, not shown.`, evidence: catEv(c) }] : []) },
  { id: 'name.webshell', apply: (e, c, n) => (/\bweb\s?shell\b/i.test(n) ? [{ technique: 'T1505.003', confidence: 'low', basis: 'The signature name refers to a web shell. Installation of one is not shown by this telemetry.', evidence: [{ field: 'threat_name', value: clean(n, 90) }] }] : []) },
]

const MAX_MAPPINGS = 5

/** Map one threat event. Never throws: a malformed event becomes `unmapped`. */
export function mapEvent(e: EventLike): EventAttack {
  try {
    if (!e || typeof e !== 'object') return { status: 'unmapped', reason: 'malformed' }
    const cat = clean(e.threat_category, 60).toLowerCase()
    const name = clean(e.threat_name, 200)
    if (!cat && !name) return { status: 'unmapped', reason: 'insufficient_fields' }
    const out = new Map<string, AttackMapping>()
    for (const rule of RULES) {
      let hits: ReturnType<Rule['apply']> = []
      try { hits = rule.apply(e, cat, name) } catch { continue } // one broken rule must not hide the others
      for (const h of hits) {
        const r = resolve(h.technique)
        if (!r) continue // a rule that names an id missing from the catalog contributes nothing (the catalog test fails first)
        const cur = out.get(r.techniqueId)
        if (cur && RANK[cur.confidence] >= RANK[h.confidence]) continue
        out.set(r.techniqueId, { tactic_id: r.tacticId, tactic: r.tactic, technique_id: r.techniqueId, technique: r.technique, confidence: h.confidence, basis: h.basis.slice(0, 400), evidence: h.evidence.slice(0, 4).map((x) => ({ field: x.field, value: clean(x.value) })), rule_id: rule.id, evidenced_as: 'attempt' })
      }
    }
    if (!out.size) return { status: 'unmapped', reason: 'no_rule' }
    const mappings = [...out.values()].sort((a, b) => RANK[b.confidence] - RANK[a.confidence] || a.technique_id.localeCompare(b.technique_id)).slice(0, MAX_MAPPINGS)
    return { status: 'mapped', mappings }
  } catch {
    return { status: 'unmapped', reason: 'malformed' }
  }
}
