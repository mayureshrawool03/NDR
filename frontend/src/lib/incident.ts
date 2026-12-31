// Types and pure helpers for the incident investigation view. The assessment itself is computed by the backend (server/v4/assess.ts); nothing here decides an outcome.
export type Outcome = 'attempt_observed' | 'blocked_or_reset' | 'possible_exploitation' | 'inconclusive'
export type Compromise = 'unverified' | 'suspected' | 'confirmed_by_analyst'
export interface Mitre { tactic: string; tactic_id: string; technique: string; technique_id: string; confidence: 'low' | 'medium' | 'high'; basis: string; evidenced_as: 'attempt' }
export interface Recs { immediate: string[]; evidence_collection: string[]; containment: string[]; remediation: string[]; validation: string[] }
export interface Assessment {
  headline: string
  severity: { final: string; original_firewall: string | null; risk_score: number; differs: boolean; explanation: string }
  outcome: { state: Outcome; label: string; statement: string; basis: string[]; not_blocked_events: number; reset_events: number; dropped_events: number; unknown_events: number }
  compromise: { status: Compromise; label: string; statement: string }
  confidence: { level: 'low' | 'medium' | 'high'; reason: string }
  duration: { seconds: number; human: string; first: number; last: number }
  counts: { threat_events: number; signatures: number; targets: number; detections: number; sessions: number | null }
  mitre: Mitre[]
  timeline: { t: number; kind: string; text: string }[]
  recommendations: Recs
  missing_telemetry: string[]
  next_action: string
}

export const OUTCOME_TONE: Record<Outcome, string> = { attempt_observed: 'warn', blocked_or_reset: 'neutral', possible_exploitation: 'bad', inconclusive: 'neutral' }
export const COMPROMISE_TONE: Record<Compromise, string> = { unverified: 'neutral', suspected: 'warn', confirmed_by_analyst: 'bad' }
export const REC_GROUPS: [keyof Recs, string, string][] = [
  ['immediate', 'Immediate investigation', 'First things to check, in order.'], ['evidence_collection', 'Evidence collection', 'What to gather to confirm or rule out compromise.'],
  ['containment', 'Containment, if justified', 'Only when the evidence supports it; these are decisions for people, never automatic.'], ['remediation', 'Remediation and hardening', 'Reduce the chance of a repeat.'],
  ['validation', 'Post-incident validation', 'How to verify the fix and watch for recurrence.'],
]
export const sevLabel = (s?: string | null) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : '')

/** The instant in India Standard Time (Asia/Kolkata). */
export function istTime(sec: number | null | undefined): string {
  if (!sec) return 'Not available'
  const o: Intl.DateTimeFormatOptions = { timeZone: 'Asia/Kolkata', year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }
  return `${new Intl.DateTimeFormat('en-GB', o).format(new Date(sec * 1000))} IST`
}

// ------------------------------------------------------------------ raw/threat event table helpers (client-side: the backend already bounded the set to the newest 300)
export interface EventRow { event_id: string; t: number; severity: string; threat_name: string; threat_id: number; action: string; interpretation: string; src_ip: string; dst_ip: string; asset: string; dst_port: number; protocol: string; application: string; family: string; [k: string]: any }
export interface EventFilter { q: string; severity: string[]; src: string; dst: string; signature: string; from: number | null; to: number | null }
export const NO_FILTER: EventFilter = { q: '', severity: [], src: '', dst: '', signature: '', from: null, to: null }
const has = (hay: unknown, needle: string) => String(hay ?? '').toLowerCase().includes(needle.toLowerCase())
export function filterEvents(rows: EventRow[], f: EventFilter): EventRow[] {
  const q = f.q.trim(), src = f.src.trim(), dst = f.dst.trim(), sig = f.signature.trim()
  // A purely numeric signature filter is a signature ID and must match exactly: real names end in "(95097)", so a substring match on digits would pick up unrelated signatures.
  const bySigId = /^\d+$/.test(sig)
  return rows.filter((r) =>
    (!f.severity.length || f.severity.includes(r.severity)) &&
    (!src || has(r.src_ip, src)) && (!dst || has(r.dst_ip, dst) || has(r.asset, dst)) && (!sig || (bySigId ? String(r.threat_id) === sig : has(r.threat_name, sig))) &&
    (f.from == null || r.t >= f.from) && (f.to == null || r.t <= f.to) &&
    (!q || [r.threat_name, r.threat_id, r.src_ip, r.dst_ip, r.asset, r.action, r.application, r.family, r.dst_port, r.severity].some((v) => has(v, q))))
}
export type SortKey = 't' | 'severity' | 'threat_name' | 'action' | 'dst_port' | 'src_ip'
const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 }
export function sortEvents(rows: EventRow[], key: SortKey, dir: 'asc' | 'desc'): EventRow[] {
  const m = dir === 'asc' ? 1 : -1
  const val = (r: EventRow) => (key === 'severity' ? SEV_RANK[r.severity] ?? -1 : key === 't' || key === 'dst_port' ? Number(r[key]) : String(r[key] ?? '').toLowerCase())
  return [...rows].sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * m || a.t - b.t })
}
/** Distinct signatures in the set, most frequent first, for the signature filter. */
export function signaturesOf(rows: EventRow[]): { id: number; name: string; n: number }[] {
  const m = new Map<number, { id: number; name: string; n: number }>()
  for (const r of rows) { const e = m.get(r.threat_id) ?? { id: r.threat_id, name: r.threat_name, n: 0 }; e.n++; m.set(r.threat_id, e) }
  return [...m.values()].sort((a, b) => b.n - a.n)
}
export const CONF_LABEL: Record<string, string> = { low: 'Low', medium: 'Medium', high: 'High' }

/** "Name(35374)" already carries its ID: do not print it twice. */
export const sigLabel = (name: string, id: number | null | undefined) => (id == null || name.includes(`(${id})`) ? name : `${name} (ID ${id})`)
