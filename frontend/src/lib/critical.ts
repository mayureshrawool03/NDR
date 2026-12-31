// Builds one Critical Alerts card from a stored finding or NDR alert. Pure and deterministic: no model, no scoring, no guessing.
// Evidence lines are tagged: 'fact' (read from logs or recorded by a person) or 'rule' (a fixed rule's conclusion). Anything not established goes under Unknowns.
// A missing value is written "Not recorded"; it is never turned into a reassuring one, and no live check is ever claimed (none is stored anywhere).
import { fmtFull, fmtInt } from './format'
import { ageText, label } from './ti'

export type Kind = 'fact' | 'rule'
export interface Line { kind: Kind; text: string }
export interface Card { title: string; finding: string; observed: string; outcome: string; lastSeen: string; evidence: Line[]; unknowns: string[]; next: string }

const NR = 'Not recorded'
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const plural = (n: number, w: string) => `${fmtInt(n)} ${w}${n === 1 ? '' : 's'}`
const mins = (s: number) => (s % 60 === 0 && s >= 60 ? plural(s / 60, 'minute') : plural(s, 'second'))

export function destination(d: any): string {
  const p = d.peer_ip || d.indicator || 'Destination not recorded'
  return d.dst_port ? `${p}:${d.dst_port}` : String(p)
}
export function title(d: any): string {
  if (d.source === 'alert' && d.src_ip) return `${d.host_name ? `${d.host_name} (${d.src_ip})` : d.src_ip} → ${destination(d)}`
  const h = d.host_ip ? (d.host_name ? `${d.host_name} (${d.host_ip})` : d.host_ip) : 'Source host not recorded'
  return `${h} → ${destination(d)}`
}

/** Firewall action names as the log records them, in plain words. */
const ACTION: [RegExp, string][] = [[/^allow/, 'Allowed'], [/^(deny|block)/, 'Denied'], [/^drop/, 'Dropped'], [/^reset/, 'Reset'], [/^alert/, 'Alert-only']]
export function outcome(d: any): string {
  const o = d.evidence?.observed ?? {}
  const parts: string[] = []
  const names = String(d.action ?? '').split(/[,\s/]+/).map((x) => x.trim().toLowerCase()).filter(Boolean)
  for (const n of [...new Set(names)]) parts.push(ACTION.find(([r]) => r.test(n))?.[1] ? `${ACTION.find(([r]) => r.test(n))![1]} (${n})` : n)
  const a = num(o.allowed ?? o.allowed_sessions), n = num(o.denied ?? o.denied_sessions)
  if (a != null && n != null) parts.push(`sessions: ${fmtInt(a)} allowed, ${fmtInt(n)} denied`)
  return parts.length ? parts.join('; ') : NR
}

export function observed(d: any): string {
  const o = d.evidence?.observed ?? {}, c = num(d.events)
  let s = c != null ? plural(c, 'event') : 'Event count not recorded'
  s += d.first_seen && d.last_seen ? `, ${fmtFull(d.first_seen)} to ${fmtFull(d.last_seen)}` : ', time range not recorded'
  const win = num(o.window_sec), n = num(o.connections ?? o.sessions ?? o.denied_sessions)
  if (win && n != null) s += `. The detection rule counted ${plural(n, 'session')} in one ${mins(win)} window${num(o.window_start) ? ` starting ${fmtFull(o.window_start)}` : ''}`
  return s
}

export function nextStep(d: any, out: string, compromised: boolean): string {
  if (d.evidence?.next_action) return String(d.evidence.next_action)
  const host = d.host_ip ? `host ${d.host_ip}` : 'the source'
  if (compromised) return `Confirm ${host} is contained, then review all its findings in Host Investigation and record the result.`
  if (/Denied|Dropped|Reset/.test(out) && !/Allowed/.test(out)) return `Run Historical Hunting on ${host} for activity after ${fmtFull(d.last_seen)}, and check which firewall rule refused the traffic.`
  if (/Allowed/.test(out)) return `Open Host Investigation for ${host} and run a live watch to see whether the connections are still happening; record the result.`
  return `Open the ${d.source === 'alert' ? 'alert' : 'finding'} and Host Investigation to establish whether the traffic was allowed; the record does not say.`
}

export function buildCard(d: any, asOf: number, feedFresh: boolean | null): Card {
  const o = d.evidence?.observed ?? {}, ev: Line[] = [], unk: string[] = []
  const out = outcome(d), hs = d.host_state, compromised = hs?.verdict === 'confirmed_compromise'
  const status = d.status === 'open' ? 'Open' : d.status === 'reviewing' || d.status === 'acknowledged' || d.status === 'investigating' ? `Under review (${label(d.status)})` : label(d.status)
  if (d.evidence?.threats?.length) ev.push({ kind: 'fact', text: `Firewall threat signatures: ${d.evidence.threats.join(', ')}` })
  if (d.indicator) ev.push({ kind: 'fact', text: `Matched indicator: ${d.indicator}${d.advisories?.length ? ` (advisory ${d.advisories.join(', ')})` : ''}` })
  if (d.evidence?.targets?.length) ev.push({ kind: 'fact', text: `Targets named by the alert (at most 5 are stored): ${d.evidence.targets.join(', ')}` })
  if (Array.isArray(o.ports) && o.ports.length) ev.push({ kind: 'fact', text: `Ports: ${o.ports.slice(0, 8).join(', ')}` })
  if (Array.isArray(o.rules) && o.rules.length) ev.push({ kind: 'fact', text: `Firewall rules: ${o.rules.slice(0, 4).join(', ')}` })
  if (Array.isArray(o.applications) && o.applications.length) ev.push({ kind: 'fact', text: `Applications: ${o.applications.slice(0, 4).join(', ')}` })
  if (d.evidence?.verdict || d.evidence?.severity_basis) ev.push({ kind: 'rule', text: `Rule conclusion: ${d.evidence.severity_basis ?? d.evidence.verdict}` })
  if (d.evidence?.compromise) ev.push({ kind: 'rule', text: `Automated compromise assessment: ${d.evidence.compromise} (a rule result, not an analyst verdict)` })
  if (compromised) ev.push({ kind: 'fact', text: `Analyst verdict: confirmed compromise, recorded by ${hs.verdict_by ?? 'an analyst'} on ${fmtFull(hs.verdict_at)}${hs.verdict_basis ? `. Basis: ${hs.verdict_basis}` : ''}` })
  else if (hs?.verdict && hs.verdict !== 'none') ev.push({ kind: 'fact', text: `Analyst verdict: ${label(hs.verdict)}${hs.verdict_basis ? `. Basis: ${hs.verdict_basis}` : ''}` })
  if (hs?.status && hs.status !== 'new') ev.push({ kind: 'fact', text: `Host investigation status: ${label(hs.status)}${hs.assignee ? `, assigned to ${hs.assignee}` : ''}` })
  if (d.host_note) ev.push({ kind: 'fact', text: `Latest analyst note (${d.host_note.author}, ${fmtFull(d.host_note.ts)}): "${String(d.host_note.body).slice(0, 240)}"` })
  if (!ev.length) ev.push({ kind: 'fact', text: 'No supporting detail is recorded beyond the counts above.' })

  unk.push('Whether the activity is still happening: no live check is recorded.')
  if (!compromised) unk.push('Compromise: not established. No analyst verdict is recorded' + (hs?.verdict && hs.verdict !== 'none' ? ' of compromise.' : ' for this host.'))
  if (out === NR) unk.push('Whether the traffic was allowed or blocked: not recorded.')
  if (!d.peer_ip && !d.indicator) unk.push('Destination: not recorded.')
  if (!num(d.dst_port)) unk.push('Destination port: not recorded.')
  for (const l of (d.evidence?.limitations ?? []).slice(0, 2)) unk.push(String(l))
  if (feedFresh === false) unk.push('The traffic feed looks stalled, so a quiet period may be missing data, not real silence.')

  return { title: title(d), finding: `${label(d.rule)}, ${status}`, observed: observed(d), outcome: out,
    lastSeen: d.last_seen ? `${fmtFull(d.last_seen)} (${ageText(Math.max(0, asOf - d.last_seen))} as of the panel time)` : NR, evidence: ev, unknowns: unk, next: nextStep(d, out, compromised) }
}
