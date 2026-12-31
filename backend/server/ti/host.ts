// Host threat investigation: what the firewall telemetry and this module's findings say about ONE address, with a classification whose evidence is shown.
// Firewall logs show sessions, not processes, files, users, cron jobs or persistence. Nothing here claims otherwise.
//   NORMAL                 telemetry exists and nothing significant was found in it
//   SUSPICIOUS             one or more findings need investigation
//   HIGH RISK              several independent signals, or a critical finding
//   CONFIRMED COMPROMISE   ONLY by a recorded analyst verdict with a written basis and evidence references (see verdict())
//   UNKNOWN                not enough telemetry to say (nothing logged, or the feed itself is stale)
import { all, get, now, run, tx } from '../auth/db.ts'
import { loadIndex } from '../inventory/store.ts'
import { resolveTarget } from '../inventory/resolve.ts'
import { SERVER_ASSET, NO_NAT, directionSql } from '../v4/direction.ts'
import { Trace, bucketFor, num } from '../v4/common.ts'
import { ApiError } from '../ch.ts'
import { sevRank } from '../notify/policy.ts'
import { FAMILY } from './analysis.ts'
import { hostInfoFor, telemetryStatus, TRAFFIC, THREAT } from './detect.ts'
import { normalizeIp } from '../inventory/model.ts'
import type { Ctx } from '../routes.ts'

export type Level = 'NORMAL' | 'SUSPICIOUS' | 'HIGH_RISK' | 'CONFIRMED_COMPROMISE' | 'UNKNOWN'
export const LEVEL_LABEL: Record<Level, string> = { NORMAL: 'Normal', SUSPICIOUS: 'Suspicious', HIGH_RISK: 'High risk', CONFIRMED_COMPROMISE: 'Confirmed compromise', UNKNOWN: 'Unknown' }
export const LEVEL_MEANING: Record<Level, string> = {
  NORMAL: 'No significant suspicious behavior was identified in the available telemetry for the selected period.',
  SUSPICIOUS: 'One or more events require investigation.',
  HIGH_RISK: 'Multiple indicators suggest a possible compromise.',
  CONFIRMED_COMPROMISE: 'Supported by verified evidence and an authorized analyst verdict.',
  UNKNOWN: 'Insufficient telemetry to determine the host\'s status.',
}

export interface DetLite { confidence?: string; id: number; rule: string; category: string; severity: string; status: string; indicator: string | null; action: string | null; direction: string | null; last_seen: number; first_seen: number; peer_ip: string | null; evidence?: any }
export interface Verdict { verdict: 'none' | 'confirmed_compromise' | 'false_positive' | 'benign_activity'; by: string | null; at: number | null; basis: string | null }
export interface ClassifyInput { events: number; feedFresh: boolean; feedNote: string; detections: DetLite[]; verdict: Verdict | null }
export interface Classification { level: Level; label: string; meaning: string; evidence: string[]; caveats: string[]; counted: number[]; analyst: Verdict | null }

const CAVEATS = ['Firewall logs show network sessions only: the host\'s processes, files, users, cron jobs and persistence are NOT visible here.', 'No application, API or endpoint events are ingested for this host.']

export function classifyHost(x: ClassifyInput): Classification {
  const v = x.verdict && x.verdict.verdict !== 'none' ? x.verdict : null
  let live = x.detections.filter((d) => d.status !== 'false_positive' && d.status !== 'resolved' && d.severity !== 'informational')
  // after an analyst closed the host as benign / false positive, only activity NEWER than the verdict counts
  if (v && (v.verdict === 'false_positive' || v.verdict === 'benign_activity') && v.at) live = live.filter((d) => d.last_seen > v.at!)
  const ev = (d: DetLite) => `#${d.id} ${d.rule.replace(/_/g, ' ')} (${d.severity})${d.indicator ? ` indicator ${d.indicator}` : ''}${d.peer_ip && !d.indicator ? ` peer ${d.peer_ip}` : ''}${d.direction ? `, ${d.direction}` : ''}${d.action ? `, ${d.action}` : ''}`
  const out = (level: Level, evidence: string[], extra: Partial<Classification> = {}): Classification => ({ level, label: LEVEL_LABEL[level], meaning: LEVEL_MEANING[level], evidence, caveats: CAVEATS, counted: live.map((d) => d.id), analyst: v, ...extra })

  if (v?.verdict === 'confirmed_compromise') return out('CONFIRMED_COMPROMISE', [`Analyst verdict recorded by ${v.by ?? 'an authorised analyst'} at ${v.at ? new Date(v.at * 1000).toISOString() : 'unknown time'}: ${v.basis ?? ''}`, ...live.slice(0, 8).map(ev)])
  if (x.events === 0 && !live.length) return out('UNKNOWN', [`No firewall traffic events involve this address in the selected period.${x.feedFresh ? '' : ` ${x.feedNote}`}`, 'A quiet host, an address the firewall does not see and a gap in the feed look the same from here.'])
  if (!x.feedFresh && !live.length) return out('UNKNOWN', [x.feedNote, 'Until the feed recovers, the absence of findings is not evidence of normal behaviour.'])
  const strong = live.filter((d) => d.confidence !== 'weak')       // a weak indicator (a bare file name) is shown, but never counts toward "several signals"
  // the correlation finding is DERIVED from the others, so it is never one of the independent signals
  const families = new Set(strong.filter((d) => d.category !== 'correlation' && (sevRank(d.severity) >= sevRank('medium') || d.category === 'ioc_match')).map((d) => FAMILY[d.rule] ?? d.rule))
  const iocsOutbound = new Set(strong.filter((d) => d.category === 'ioc_match' && d.direction === 'outbound' && d.action !== 'denied' && d.indicator).map((d) => d.indicator))
  const critical = live.filter((d) => d.severity === 'critical')
  const corr = live.find((d) => d.category === 'correlation')
  if (critical.length || families.size >= 2 || iocsOutbound.size >= 2 || corr) {
    const why: string[] = []
    if (critical.length) why.push(`${critical.length} critical finding(s)`)
    if (families.size >= 2) why.push(`independent signal types: ${[...families].join(', ').replace(/_/g, ' ')}`)
    if (iocsOutbound.size >= 2) why.push(`${iocsOutbound.size} distinct listed indicators were reached by allowed outbound sessions`)
    if (corr) why.push('this module correlated several findings on the host')
    return out('HIGH_RISK', [`Why: ${why.join('; ')}.`, ...strong.filter((d) => sevRank(d.severity) >= sevRank('medium')).slice(0, 10).map(ev)])
  }
  if (live.length) return out('SUSPICIOUS', live.slice(0, 10).map(ev))
  const after = v && v.verdict !== 'none' ? [`An analyst closed this host as ${v.verdict.replace('_', ' ')} on ${v.at ? new Date(v.at * 1000).toISOString().slice(0, 10) : 'an earlier date'} (${v.by ?? 'unknown'}); no newer findings.`] : []
  return out('NORMAL', [`${x.events.toLocaleString('en-US')} firewall event(s) examined; no open finding above informational.`, ...after, ...(x.detections.some((d) => d.severity === 'informational') ? ['Informational findings (established patterns) exist and are listed below.'] : [])])
}

// ---------------------------------------------------------------- analyst workflow
export const HOST_STATUSES = ['new', 'investigating', 'contained', 'closed'] as const
export const VERDICTS = ['none', 'confirmed_compromise', 'false_positive', 'benign_activity'] as const
export const getHostState = (ip: string) => get<any>('SELECT * FROM ti_host_state WHERE host_ip = ?', ip)

export async function setHostStatus(ip: string, status: string, assignee: string | null | undefined, actor: string) {
  if (!HOST_STATUSES.includes(status as any)) throw new ApiError('bad_request', 'invalid status', 400)
  const t = now()
  await run(`INSERT INTO ti_host_state (host_ip, status, assignee, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (host_ip) DO UPDATE SET status = EXCLUDED.status, assignee = COALESCE(EXCLUDED.assignee, ti_host_state.assignee), updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by`, ip, status, assignee ?? null, t, actor)
  await run("INSERT INTO ti_host_notes (host_ip, ts, author, body) VALUES (?, ?, ?, ?)", ip, t, 'system', `Status set to ${status} by ${actor}${assignee ? `, assigned to ${assignee}` : ''}.`)
}
export async function addHostNote(ip: string, author: string, body: string) {
  const b = body.trim()
  if (!b || b.length > 4000) throw new ApiError('bad_request', 'a note needs 1 to 4000 characters', 400)
  await run('INSERT INTO ti_host_notes (host_ip, ts, author, body) VALUES (?, ?, ?, ?)', ip, now(), author, b)
}
/**
 * The only route to CONFIRMED COMPROMISE. Needs: an authorised caller (checked by the API: response.contain), a written basis of at least 30 characters, and at least one finding
 * that belongs to THIS host as evidence. The classification never reaches that level by scoring.
 */
export async function recordVerdict(ip: string, verdict: string, basis: string, evidenceIds: number[], actor: string): Promise<void> {
  if (!VERDICTS.includes(verdict as any) || verdict === 'none') throw new ApiError('bad_request', 'invalid verdict', 400)
  const b = basis.trim()
  if (b.length < 30 || b.length > 2000) throw new ApiError('bad_request', 'The basis must explain the evidence in 30 to 2000 characters.', 400)
  if (verdict === 'confirmed_compromise') {
    const ids = [...new Set(evidenceIds.filter((n) => Number.isInteger(n)))].slice(0, 50)
    if (!ids.length) throw new ApiError('bad_request', 'A confirmed compromise needs at least one finding as evidence.', 400)
    const ok = await all<{ id: number }>('SELECT id FROM ti_detections WHERE id = ANY(?) AND (host_ip = ? OR peer_ip = ?)', `{${ids.join(',')}}`, ip, ip)
    if (ok.length !== ids.length) throw new ApiError('bad_request', 'Every evidence finding must involve this host.', 400)
  }
  const t = now()
  await tx(async () => {
    await run(`INSERT INTO ti_host_state (host_ip, verdict, verdict_by, verdict_at, verdict_basis, status, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (host_ip) DO UPDATE SET verdict = EXCLUDED.verdict, verdict_by = EXCLUDED.verdict_by, verdict_at = EXCLUDED.verdict_at, verdict_basis = EXCLUDED.verdict_basis, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by`,
    ip, verdict, actor, t, `${b}${verdict === 'confirmed_compromise' ? ` [evidence findings: ${evidenceIds.join(', ')}]` : ''}`, verdict === 'confirmed_compromise' ? 'investigating' : 'closed', t, actor)
    await run('INSERT INTO ti_host_notes (host_ip, ts, author, body) VALUES (?, ?, ?, ?)', ip, t, 'system', `Verdict "${verdict.replace('_', ' ')}" recorded by ${actor}: ${b.slice(0, 300)}`)
  })
}
export async function clearVerdict(ip: string, actor: string, reason: string) {
  if (reason.trim().length < 10) throw new ApiError('bad_request', 'Give a reason for withdrawing the verdict.', 400)
  const t = now()
  await run("UPDATE ti_host_state SET verdict = 'none', verdict_by = NULL, verdict_at = NULL, verdict_basis = NULL, updated_at = ?, updated_by = ? WHERE host_ip = ?", t, actor, ip)
  await run('INSERT INTO ti_host_notes (host_ip, ts, author, body) VALUES (?, ?, ?, ?)', ip, t, 'system', `Verdict withdrawn by ${actor}: ${reason.trim().slice(0, 300)}`)
}

// ---------------------------------------------------------------- the profile
const DIR = directionSql()
export interface Range { from: number; to: number }
export const parseRange = (b: any, maxDays = 31): Range => {
  const to = Math.floor(Number(b?.to ?? b?.scope?.to) || now()), from = Math.floor(Number(b?.from ?? b?.scope?.from) || to - 86400)
  if (!(from < to)) throw new ApiError('bad_request', 'from must be before to', 400)
  if (to - from > maxDays * 86400) throw new ApiError('bad_request', `The range is limited to ${maxDays} days.`, 400)
  return { from, to }
}

export async function hostProfile(ipRaw: unknown, range: Range, ctx: Ctx) {
  const ip = typeof ipRaw === 'string' ? normalizeIp(ipRaw) : null
  if (!ip) throw new ApiError('bad_request', 'a valid IP address is required', 400)
  const tr = new Trace(ctx)
  const p = { ip, from: range.from, to: range.to }
  const W = "event_time >= toDateTime({from:UInt32}, 'UTC') AND event_time < toDateTime({to:UInt32}, 'UTC')"
  const isHost = `(src_ip = {ip:String} OR dst_ip = {ip:String} OR nat_dst_ip = {ip:String})`
  const span = Math.max(1, range.to - range.from), bucket = bucketFor(span, 72)
  const [tel, byDir, peersOut, peersIn, ports, timeline, threats, fresh] = await Promise.all([
    tr.q('host: telemetry summary', `SELECT count() AS n, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen, sum(bytes_sent) AS bs, sum(bytes_received) AS br, uniqExact(session_id) AS sessions FROM ${TRAFFIC} WHERE ${W} AND ${isHost}`, p),
    tr.q('host: direction and action', `SELECT ${DIR} AS d_dir, if(action = 'allow', 'allowed', 'denied') AS act, count() AS n, sum(bytes_sent) AS bs, sum(bytes_received) AS br, uniqExact(if(src_ip = {ip:String}, dst_ip, src_ip)) AS peers FROM ${TRAFFIC} WHERE ${W} AND ${isHost} GROUP BY d_dir, act ORDER BY n DESC`, p),
    tr.q('host: outbound peers', `SELECT dst_ip AS peer, count() AS n, countIf(action = 'allow') AS allowed, sum(bytes_sent) AS bs, topK(3)(dst_port) AS ports, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TRAFFIC} WHERE ${W} AND src_ip = {ip:String} AND (${DIR}) = 'outbound' GROUP BY peer ORDER BY n DESC LIMIT 15`, p),
    tr.q('host: inbound peers', `SELECT src_ip AS peer, count() AS n, countIf(action = 'allow') AS allowed, sum(bytes_received) AS br, topK(3)(dst_port) AS ports, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen FROM ${TRAFFIC} WHERE ${W} AND (dst_ip = {ip:String} OR nat_dst_ip = {ip:String}) AND (${DIR}) = 'inbound' GROUP BY peer ORDER BY n DESC LIMIT 15`, p),
    tr.q('host: ports, protocols, applications', `SELECT dst_port AS port, protocol AS proto, topK(2)(application) AS apps, if(src_ip = {ip:String}, 'out', 'in') AS side, count() AS n, countIf(action = 'allow') AS allowed FROM ${TRAFFIC} WHERE ${W} AND ${isHost} GROUP BY port, proto, side ORDER BY n DESC LIMIT 20`, p),
    tr.q('host: connection timeline', `SELECT toUnixTimestamp(toStartOfInterval(event_time, INTERVAL {b:UInt32} SECOND, 'UTC')) AS t, countIf(src_ip = {ip:String} AND action = 'allow') AS out_allowed, countIf(src_ip = {ip:String} AND action != 'allow') AS out_denied, countIf(src_ip != {ip:String} AND action = 'allow') AS in_allowed, countIf(src_ip != {ip:String} AND action != 'allow') AS in_denied, sum(if(src_ip = {ip:String}, bytes_sent, bytes_received)) AS bytes_out FROM ${TRAFFIC} WHERE ${W} AND ${isHost} GROUP BY t ORDER BY t`, { ...p, b: bucket }),
    tr.q('host: firewall threat events', `SELECT toUnixTimestamp(event_time) AS t, threat_name, severity, action, src_ip, dst_ip, dst_port, url_or_filename FROM ${THREAT} WHERE ${W} AND (src_ip = {ip:String} OR dst_ip = {ip:String} OR nat_dst_ip = {ip:String}) ORDER BY event_time DESC LIMIT 25`, p),
    telemetryStatus(now()),
  ])
  const dets = await all<any>('SELECT * FROM ti_detections WHERE (host_ip = ? OR peer_ip = ?) AND last_seen >= ? AND first_seen <= ? ORDER BY last_seen DESC LIMIT 200', ip, ip, range.from, range.to)
  const state = await getHostState(ip)
  const notes = await all<any>('SELECT id, ts, author, body FROM ti_host_notes WHERE host_ip = ? ORDER BY id DESC LIMIT 100', ip)
  const incidents = await all<any>('SELECT id, category, severity, risk, status, src_ip, dst_ip, asset, first_seen, last_seen, observations FROM ml_alerts WHERE src_ip = ? OR dst_ip = ? OR asset = ? ORDER BY last_seen DESC LIMIT 20', ip, ip, ip)
  const tiIncidents = await all<any>('SELECT id, ts, severity, kind, title, status FROM ti_incidents WHERE host_ip = ? ORDER BY ts DESC LIMIT 20', ip)
  const ix = await loadIndex()
  const info = hostInfoFor(ix, ip), resolution = resolveTarget(ix, { published_ip: ip, internal_ip: null })
  const t0 = tel.rows[0] ?? {}
  const events = num(t0.n)
  const own = dets.filter((d: any) => d.host_ip === ip)
  // the classification is about THIS host: findings where it is the host (a finding where it is only the peer is shown, but does not classify it)
  const cls = classifyHost({ events, feedFresh: fresh.fresh, feedNote: fresh.note, verdict: state && state.verdict !== 'none' ? { verdict: state.verdict, by: state.verdict_by, at: state.verdict_at, basis: state.verdict_basis } : null,
    detections: own.map((d: any): DetLite => ({ confidence: d.confidence, id: d.id, rule: d.rule, category: d.category, severity: d.severity, status: d.status, indicator: d.indicator, action: d.action, direction: d.direction, last_seen: d.last_seen, first_seen: d.first_seen, peer_ip: d.peer_ip })) })
  const timelineEvents = [
    ...dets.map((d: any) => ({ ts: d.first_seen, kind: 'finding', severity: d.severity, text: `${String(d.rule).replace(/_/g, ' ')}${d.indicator ? ` (${d.indicator})` : ''}: ${d.events} event(s)`, ref: d.id })),
    ...notes.map((n: any) => ({ ts: n.ts, kind: n.author === 'system' ? 'status' : 'note', severity: null, text: `${n.author}: ${n.body}`.slice(0, 300), ref: n.id })),
    ...incidents.map((i: any) => ({ ts: i.first_seen, kind: 'incident', severity: i.severity, text: `Incident ${i.id}: ${String(i.category).replace(/_/g, ' ')} (${i.status})`, ref: i.id })),
  ].sort((a, b) => b.ts - a.ts).slice(0, 150)
  return tr.reply({
    ip, range, bucket_sec: bucket, inventory: { name: info.name, environment: info.env, criticality: info.criticality, resolution: resolution.status === 'resolved' ? { matched_by: resolution.matched_by, confidence: resolution.confidence, role: resolution.target.role, hostname: resolution.target.hostname, owner: resolution.target.owner, services: resolution.target.services } : { status: 'unknown', reason: resolution.status === 'unknown' ? resolution.reason : '' } },
    classification: cls, telemetry: { feed: fresh, events, sessions: num(t0.sessions), first_seen: num(t0.first_seen) || null, last_seen: num(t0.last_seen) || null, bytes_sent: num(t0.bs), bytes_received: num(t0.br) },
    activity: { by_direction: byDir.rows.map((r: any) => ({ direction: r.d_dir, action: r.act, events: num(r.n), bytes_sent: num(r.bs), bytes_received: num(r.br), peers: num(r.peers) })), outbound_peers: peersOut.rows.map((r: any) => ({ peer: r.peer, events: num(r.n), allowed: num(r.allowed), bytes_sent: num(r.bs), ports: (r.ports ?? []).map(Number), first_seen: num(r.first_seen), last_seen: num(r.last_seen) })),
      inbound_peers: peersIn.rows.map((r: any) => ({ peer: r.peer, events: num(r.n), allowed: num(r.allowed), bytes_received: num(r.br), ports: (r.ports ?? []).map(Number), first_seen: num(r.first_seen), last_seen: num(r.last_seen) })),
      ports: ports.rows.map((r: any) => ({ port: num(r.port), protocol: r.proto, applications: r.apps ?? [], side: r.side, events: num(r.n), allowed: num(r.allowed) })), timeline: timeline.rows.map((r: any) => ({ t: num(r.t), out_allowed: num(r.out_allowed), out_denied: num(r.out_denied), in_allowed: num(r.in_allowed), in_denied: num(r.in_denied), bytes_out: num(r.bytes_out) })), threat_events: threats.rows },
    findings: dets.map((d: any) => ({ id: d.id, rule: d.rule, category: d.category, severity: d.severity, confidence: d.confidence, status: d.status, role: d.host_ip === ip ? 'host' : 'peer', indicator: d.indicator, peer_ip: d.peer_ip, host_ip: d.host_ip, dst_port: d.dst_port, direction: d.direction, action: d.action, events: d.events, first_seen: d.first_seen, last_seen: d.last_seen, advisories: d.advisories, verdict: d.evidence?.verdict ?? d.evidence?.severity_basis ?? null })),
    volume_anomalies: own.filter((d: any) => d.rule === 'outbound_volume_spike').map((d: any) => ({ id: d.id, at: d.last_seen, severity: d.severity, observed: d.evidence?.observed })),
    incidents: [...incidents.map((i: any) => ({ source: 'ml', ...i })), ...tiIncidents.map((i: any) => ({ source: 'ti', ...i }))], workflow: { status: state?.status ?? 'new', assignee: state?.assignee ?? null, verdict: state?.verdict ?? 'none', verdict_by: state?.verdict_by ?? null, verdict_at: state?.verdict_at ?? null, verdict_basis: state?.verdict_basis ?? null }, notes, timeline_events: timelineEvents,
    not_available: ['Local processes, files, users, cron jobs and persistence mechanisms (no endpoint telemetry).', 'Application and API events (none are ingested).', 'DNS, TLS and HTTP detail (the firewall traffic log does not carry it).'],
  })
}

/** Hosts worth looking at, ranked: findings first. Used by the Host Investigation list. */
export async function hostList(limit = 50, minSeverity = 'low') {
  const rows = await all<any>(`SELECT host_ip, max(host_name) AS host_name, max(host_env) AS host_env, max(host_criticality) AS host_criticality, count(*) AS findings, count(DISTINCT rule) AS rules,
      max(array_position(ARRAY['informational','low','medium','high','critical'], severity)) AS worst, max(last_seen) AS last_seen, min(first_seen) AS first_seen, count(DISTINCT indicator) FILTER (WHERE category = 'ioc_match') AS iocs
    FROM ti_detections WHERE host_ip IS NOT NULL AND status IN ('open','reviewing') AND array_position(ARRAY['informational','low','medium','high','critical'], severity) >= ? GROUP BY host_ip ORDER BY worst DESC, findings DESC, last_seen DESC LIMIT ?`, sevRank(minSeverity) + 1, Math.min(200, Math.max(1, limit)))
  const states = rows.length ? await all<any>('SELECT host_ip, status, verdict, assignee FROM ti_host_state WHERE host_ip = ANY(?)', `{${rows.map((r: any) => r.host_ip).join(',')}}`) : []
  const sm = new Map(states.map((s: any) => [s.host_ip, s]))
  return rows.map((r: any) => ({ ...r, worst: ['informational', 'low', 'medium', 'high', 'critical'][r.worst - 1], workflow: sm.get(r.host_ip) ?? { status: 'new', verdict: 'none', assignee: null } }))
}

void NO_NAT; void SERVER_ASSET
