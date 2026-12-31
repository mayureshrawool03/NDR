// The evidence-based brief attached to every notification: what happened, what the firewall did, whether compromise is established, and the first thing to do. It is computed by the
// same deterministic assessment the console uses (v4/assess.ts), from fixed read-only aggregates over the incident's firewall threat events. No model, no invented values.
import { query } from '../ch.ts'
import { config } from '../config.ts'
import { assess, fmtDuration, inputFromIncident, type Assessment } from '../v4/assess.ts'

export interface Brief {
  at: number; headline: string; outcome_state: string; outcome_label: string; outcome_statement: string; compromise_status: string; compromise_label: string
  next_action: string; threat_events: number; actions: { action: string; n: number }[]; signatures: { id: number | null; name: string; n: number }[]; targets: string[]; ports: number[]
  /** firewall-reported protocol of the destination service (tcp/udp), when logged */
  protocol?: string
  investigation?: string[]; mitigation?: string[]; basis?: string[]; missing?: string[]; timeline?: { t: number; text: string }[]
  target_detail?: { asset: string; published_ip: string; n: number; ports: number[]; first_ts?: number }[]
  duration: string; confidence: string; mitre: { id: string; name: string; confidence: string }[]; severity_explanation: string; final_severity: string; original_severity: string | null
}
type Q = (sql: string, params: Record<string, string | number>) => Promise<Record<string, any>[]>
const defaultQ: Q = async (sql, params) => (await query(sql, params)).rows as Record<string, any>[]
const num = (v: unknown) => { const n = Number(v); return Number.isFinite(n) ? n : 0 }
const ts = (v: unknown) => Math.floor(Date.parse(String(v).replace(' ', 'T') + (String(v).endsWith('Z') ? '' : 'Z')) / 1000)
const stamp = (t: number) => new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ')

/** At most 5 timeline lines: the first and last, plus the ones that change the picture (first of each firewall action, correlation stages). */
function pickTimeline(tl: Assessment['timeline']): { t: number; text: string }[] {
  if (tl.length <= 5) return tl.map((x) => ({ t: x.t, text: x.text }))
  const keep = [tl[0], ...tl.slice(1, -1).filter((x) => x.kind === 'correlation' || x.kind === 'firewall').slice(0, 3), tl[tl.length - 1]]
  return keep.map((x) => ({ t: x.t, text: x.text }))
}
export function briefOf(a: Assessment, nowSec: number): Brief {
  return {
    at: nowSec, headline: a.headline, outcome_state: a.outcome.state, outcome_label: a.outcome.label, outcome_statement: a.outcome.statement, compromise_status: a.compromise.status, compromise_label: a.compromise.label,
    next_action: a.next_action, threat_events: a.counts.threat_events, actions: [], signatures: [], targets: [], ports: [], duration: a.duration.human, confidence: a.confidence.level,
    mitre: a.mitre.slice(0, 3).map((m) => ({ id: m.technique_id, name: m.technique, confidence: m.confidence })), severity_explanation: a.severity.explanation, final_severity: a.severity.final, original_severity: a.severity.original_firewall,
    investigation: [...a.recommendations.immediate, ...a.recommendations.evidence_collection].slice(0, 3), mitigation: [...a.recommendations.containment, ...a.recommendations.remediation].slice(0, 3),
    basis: a.outcome.basis.slice(0, 3), missing: a.missing_telemetry.slice(0, 4), timeline: pickTimeline(a.timeline),
  }
}

/** One incident -> brief. Threat aggregates are exact (ClickHouse), not sampled. A missing threat table just means the brief says "no firewall threat events". */
export async function computeBrief(inv: Record<string, any>, dets: Record<string, any>[], nowSec: number, q: Q = defaultQ): Promise<Brief> {
  const first = ts(inv.first_seen), last = ts(inv.last_seen)
  const col = inv.key_type === 'src' ? 'src_ip' : 'asset'
  const key = String(inv.key_value)
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(key)) throw new Error('invalid incident key')
  const p = { k: key, a: stamp(first - 3600), z: stamp(last + 3600) }
  const T = `\`${config.database}\`.\`ndr_ml_threat_events\``
  const W = `day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')}`
  let threat: Record<string, any> | null = null
  let returned: { sessions: number; bytes: number } | null = null
  let sigs: Record<string, any>[] = [], acts: Record<string, any>[] = [], tgts: Record<string, any>[] = [], apps: Record<string, any>[] = []
  try {
    ;[acts, sigs, tgts, apps] = await Promise.all([
      q(`SELECT action, interpretation, count() AS n FROM ${T} FINAL WHERE ${W} GROUP BY action, interpretation`, p),
      q(`SELECT threat_id, any(threat_name) AS name, any(family) AS family, any(severity) AS severity, count() AS n, groupUniqArray(3)(action) AS actions FROM ${T} FINAL WHERE ${W} GROUP BY threat_id ORDER BY n DESC LIMIT 8`, p),
      q(`SELECT asset, any(dst_ip) AS published_ip, count() AS n, groupUniqArray(4)(dst_port) AS ports, toUnixTimestamp(min(event_time)) AS first_ts FROM ${T} FINAL WHERE ${W} GROUP BY asset ORDER BY n DESC LIMIT 10`, p),
      q(`SELECT application, dst_port, any(protocol) AS protocol, count() AS n FROM ${T} FINAL WHERE ${W} GROUP BY application, dst_port ORDER BY n DESC LIMIT 10`, p),
    ])
    if (acts.length) {
      threat = { available: true, actions: acts, signatures: sigs, targets: tgts, applications: apps, events: [] }
      const r = (await q(`SELECT uniqExact(session_id) AS sessions, sum(traffic_bytes_received) AS bytes FROM ${T} FINAL WHERE ${W}`, p))[0]
      returned = r ? { sessions: num(r.sessions), bytes: num(r.bytes) } : null
    }
  } catch (e) {
    if (!/UNKNOWN_TABLE|Unknown table|doesn't exist|Code: 60/.test((e as Error).message)) throw e
  }
  const detections = dets.map((d) => ({ ...d, score_components: typeof d.score_components === 'string' ? safe(d.score_components) : (d.score_components ?? {}), observed: typeof d.observed === 'string' ? safe(d.observed) : (d.observed ?? {}) }))
  const a = assess(inputFromIncident({ inc: { id: inv.investigation_id, key_type: inv.key_type, key_value: key, severity: inv.severity, original_severity: inv.original_severity, risk_score: inv.risk_score, first_seen: first, last_seen: last }, detections, threat, returned }))
  const b = briefOf(a, nowSec)
  b.actions = acts.map((x) => ({ action: String(x.action), n: num(x.n) })).sort((x, y) => y.n - x.n)
  b.signatures = sigs.map((s) => ({ id: s.threat_id != null ? num(s.threat_id) : null, name: String(s.name ?? ''), n: num(s.n) }))
  const okIp = (x: unknown) => /^[0-9a-fA-F:.]{2,45}$/.test(String(x))
  b.target_detail = tgts.filter((x) => okIp(x.asset)).slice(0, 10).map((x) => ({ asset: String(x.asset), published_ip: okIp(x.published_ip) ? String(x.published_ip) : '', n: num(x.n), ports: (x.ports ?? []).map(num).filter((n: number) => n > 0).slice(0, 4), ...(num(x.first_ts) > 0 ? { first_ts: num(x.first_ts) } : {}) }))
  b.targets = tgts.map((x) => String(x.asset)).filter(okIp).slice(0, 5)
  const proto = apps.map((x) => String(x.protocol ?? '').toLowerCase()).find((x) => /^[a-z0-9]{2,10}$/.test(x))
  if (proto) b.protocol = proto
  b.ports = [...new Set(apps.map((x) => num(x.dst_port)).filter((x) => x > 0))].slice(0, 5)
  return b
}
function safe(v: string): any { try { return JSON.parse(v) } catch { return {} } }
export { fmtDuration }
