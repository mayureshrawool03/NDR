// Enforcement WORKFLOW: assess, request, approve, record pre-change health, apply (by a person), verify, roll back, expire. Every step is audited in an append-only table.
//
// What this software does NOT do: it never writes to a firewall. There is no firewall adapter that applies a change. The default (and only) path produces an exact change
// specification for an approved request and waits for a person to apply it and say so; the module then measures website health and decides whether a rollback is justified.
// A detection or an import can never reach this code: requests are created by a person, approved by a DIFFERENT person with response.contain, and refused when the assessment
// forbids the block. While TI_ENFORCEMENT_ENABLED is off (the default) nothing past a saved recommendation is possible.
import { all, get, now, run, tx } from '../auth/db.ts'
import { ApiError, query } from '../ch.ts'
import { tiConfig, type TiConfig } from './config.ts'
import { TRAFFIC, THREAT, ipList, inCidrs } from './detect.ts'
import { evaluateRollback, runChecks, type RollbackVerdict, type Summary } from './health.ts'
import { sendTi } from './notify.ts'
import { assessBlock, describeTarget, type Assessment, type Candidate } from './safety.ts'
import { addressesOf } from './safety.ts'
import { parseCidr } from './ioc.ts'

export const STATUSES = ['draft', 'pending_approval', 'approved', 'rejected', 'applied', 'verified', 'unhealthy', 'rolled_back', 'expired', 'cancelled', 'failed'] as const
export type Status = (typeof STATUSES)[number]
export const TRANSITIONS: Record<Status, Status[]> = {
  draft: ['pending_approval', 'cancelled'], pending_approval: ['approved', 'rejected', 'cancelled'], approved: ['applied', 'cancelled', 'expired'],
  applied: ['verified', 'unhealthy', 'rolled_back', 'expired'], verified: ['unhealthy', 'rolled_back', 'expired'], unhealthy: ['verified', 'rolled_back', 'expired'],
  rejected: [], rolled_back: [], expired: [], cancelled: [], failed: [],
}
export const canTransition = (from: Status, to: Status) => TRANSITIONS[from]?.includes(to) ?? false
export const isOpen = (s: Status) => ['draft', 'pending_approval', 'approved', 'applied', 'verified', 'unhealthy'].includes(s)
const APPROVAL_VALID_SEC = 24 * 3600

export const mode = (cfg: TiConfig = tiConfig()) => (cfg.enforcementEnabled ? 'manual_change' : 'alert_only')
export function requireEnabled(cfg: TiConfig = tiConfig()) {
  if (!cfg.enforcementEnabled) throw new ApiError('conflict', 'The enforcement workflow is switched off (alert-only mode). Assessments and saved recommendations work; approval and recording of changes need an administrator to set TI_ENFORCEMENT_ENABLED=1. Nothing in this module changes a firewall in either mode.', 409)
}

// ---------------------------------------------------------------- audit
export async function audit(actor: string, requestId: string | null, action: string, from: string | null, to: string | null, detail: Record<string, unknown> = {}) {
  await run('INSERT INTO ti_enforcement_audit (ts, actor, request_id, action, from_status, to_status, detail) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb)', now(), actor, requestId, action, from, to, JSON.stringify(detail))
}
export async function listAudit(f: { request_id?: string; limit?: number; offset?: number } = {}) {
  const w = f.request_id ? 'WHERE request_id = ?' : ''
  const a = f.request_id ? [f.request_id] : []
  const total = (await get<{ n: number }>(`SELECT count(*) AS n FROM ti_enforcement_audit ${w}`, ...a))!.n
  const rows = await all<any>(`SELECT id, ts, actor, request_id, action, from_status, to_status, detail FROM ti_enforcement_audit ${w} ORDER BY id DESC LIMIT ? OFFSET ?`, ...a, Math.min(500, f.limit ?? 100), Math.max(0, f.offset ?? 0))
  return { total, rows }
}

// ---------------------------------------------------------------- requests
const newId = () => `BLK-${new Date().getUTCFullYear()}-${String(Math.floor(Math.random() * 100000)).padStart(5, '0')}`
export const getRequest = (id: string) => get<any>('SELECT * FROM ti_block_requests WHERE id = ?', id)
export async function listRequests(f: { status?: string; limit?: number; offset?: number } = {}) {
  const w = f.status ? 'WHERE status = ?' : ''
  const a = f.status ? [f.status] : []
  const total = (await get<{ n: number }>(`SELECT count(*) AS n FROM ti_block_requests ${w}`, ...a))!.n
  const rows = await all<any>(`SELECT id, target, target_kind, direction, scope, reason, status, requested_by, requested_at, verdict, approved_by, approved_at, expires_at, applied_by, applied_at, health_verdict, firewall_change_ref, incident_id, updated_at FROM ti_block_requests ${w} ORDER BY requested_at DESC LIMIT ? OFFSET ?`, ...a, Math.min(200, f.limit ?? 50), Math.max(0, f.offset ?? 0))
  return { total, rows }
}

export interface CreateInput { target: string; direction: string; ports?: number[]; protocol?: string; ttl_hours: number; reason: string; detection_ids?: number[]; ioc_ids?: number[]; attest_not_shared?: string }
export function normaliseCandidate(b: CreateInput, actor: string, cfg: TiConfig): Candidate {
  const bad = (m: string): never => { throw new ApiError('bad_request', m, 400) }
  const direction = (['inbound', 'outbound', 'both'] as const).find((d) => d === b.direction) ?? bad('direction must be inbound, outbound or both')
  const ttl = Number(b.ttl_hours); if (!Number.isFinite(ttl) || ttl < cfg.minBlockHours || ttl > cfg.maxBlockHours) bad(`The rule must expire in ${cfg.minBlockHours} to ${cfg.maxBlockHours} hours. An open-ended block is not allowed.`)
  const ports = Array.isArray(b.ports) ? b.ports.map(Number) : undefined
  if (ports && (ports.length > 20 || ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535))) bad('ports must be up to 20 values from 1 to 65535')
  const reason = String(b.reason ?? '').trim()
  if (reason.length < 20 || reason.length > 1000) bad('Give the reason for the block in 20 to 1000 characters (what was observed, and why a block is justified).')
  const att = String(b.attest_not_shared ?? '').trim()
  if (att && att.length < 20) bad('An attestation that the address is not shared infrastructure needs a basis of at least 20 characters.')
  return { target: b.target, direction, ports: ports?.length ? [...new Set(ports)] : undefined, protocol: b.protocol ? String(b.protocol).toLowerCase().slice(0, 8) : undefined, ttl_hours: ttl, reason, attest_not_shared: att ? { by: actor, note: att.slice(0, 500) } : null }
}

/** A saved recommendation. Allowed in alert-only mode. A target the policy PROHIBITS cannot even be saved: the refusal (with the full assessment) is audited instead. */
export async function createRequest(b: CreateInput, actor: string, cfg: TiConfig = tiConfig()): Promise<{ id: string; assessment: Assessment }> {
  const c = normaliseCandidate(b, actor, cfg)
  const tgt = describeTarget(c.target); if ('error' in tgt) throw new ApiError('bad_request', tgt.error, 400)
  c.target = tgt.text
  const a = await assessBlock(c, cfg)
  if (a.verdict === 'prohibited') {
    await audit(actor, null, 'refused_by_policy', null, null, { target: tgt.text, verdict: a.verdict, blockers: a.blockers.slice(0, 5) })
    throw new ApiError('conflict', `This block is prohibited by policy and cannot be requested: ${a.blockers[0] ?? a.summary}`, 409)
  }
  const t = now()
  for (let i = 0; i < 5; i++) {
    const id = newId()
    const n = await run(`INSERT INTO ti_block_requests (id, target, target_kind, direction, scope, reason, evidence_refs, status, requested_by, requested_at, assessment, assessment_at, verdict, expires_at, mode, updated_at)
      VALUES (?, ?, ?, ?, ?::jsonb, ?, ?::jsonb, 'draft', ?, ?, ?::jsonb, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
    id, tgt.text, tgt.kind, c.direction, JSON.stringify({ ports: c.ports ?? [], protocol: c.protocol ?? null, ttl_hours: c.ttl_hours, attest_not_shared: c.attest_not_shared ?? null }), c.reason, JSON.stringify({ detection_ids: b.detection_ids ?? [], ioc_ids: b.ioc_ids ?? [] }), actor, t, JSON.stringify(a), t, a.verdict, t + c.ttl_hours * 3600, mode(cfg), t)
    if (n) { await audit(actor, id, 'created', null, 'draft', { target: tgt.text, direction: c.direction, ttl_hours: c.ttl_hours, verdict: a.verdict }); return { id, assessment: a } }
  }
  throw new ApiError('internal', 'could not allocate a request id', 500)
}

async function move(id: string, from: Status, to: Status, actor: string, set: Record<string, unknown>, detail: Record<string, unknown> = {}, action = to as string) {
  if (!canTransition(from, to)) throw new ApiError('conflict', `A request cannot go from ${from} to ${to}.`, 409)
  const cols = Object.keys(set)
  const sql = `UPDATE ti_block_requests SET status = ?, updated_at = ?${cols.map((c) => `, ${c} = ?${['assessment', 'scope', 'pre_health', 'post_health', 'rollback', 'evidence_refs'].includes(c) ? '::jsonb' : ''}`).join('')} WHERE id = ? AND status = ?`
  const n = await run(sql, to, now(), ...cols.map((c) => (typeof set[c] === 'object' && set[c] !== null ? JSON.stringify(set[c]) : set[c])), id, from)
  if (!n) throw new ApiError('conflict', 'The request changed while you were working: reload and try again.', 409)
  await audit(actor, id, action, from, to, detail)
}

const need = async (id: string, ...ok: Status[]) => {
  const r = await getRequest(id)
  if (!r) throw new ApiError('bad_request', 'request not found', 404)
  if (!ok.includes(r.status)) throw new ApiError('conflict', `The request is ${r.status}; this step needs ${ok.join(' or ')}.`, 409)
  return r
}
const candidateOf = (r: any): Candidate => ({ target: r.target, direction: r.direction, ports: r.scope?.ports?.length ? r.scope.ports : undefined, protocol: r.scope?.protocol ?? undefined, ttl_hours: r.scope?.ttl_hours, reason: r.reason, attest_not_shared: r.scope?.attest_not_shared ?? null })

/** Re-assesses (facts change), stores the new assessment on the request, and notifies approvers. */
export async function submit(id: string, actor: string, cfg: TiConfig = tiConfig()) {
  requireEnabled(cfg)
  const r = await need(id, 'draft')
  const a = await assessBlock(candidateOf(r), cfg)
  if (a.verdict === 'prohibited' || a.verdict === 'not_recommended') throw new ApiError('conflict', `The current assessment does not support this block (${a.verdict.replace('_', ' ')}): ${a.blockers[0] ?? a.summary}`, 409)
  await move(id, 'draft', 'pending_approval', actor, { assessment: a, assessment_at: now(), verdict: a.verdict }, { verdict: a.verdict, impact: a.impact.level }, 'submitted')
  await sendTi({ dedupe: `ti:enf:${id}:submitted`, event: 'enforcement_requested', severity: 'high', title: `Block request ${id} for ${r.target}`, summary: `${actor} asks to block ${r.target} (${r.direction}) for ${r.scope.ttl_hours} h. Assessment: ${a.verdict.replace('_', ' ')}. ${a.impact.summary}`,
    facts: [['Request', id], ['Target', r.target], ['Direction', r.direction], ['Verdict', a.verdict.replace('_', ' ')], ['Website impact', a.impact.level.toUpperCase()], ['Requested by', actor], ['Expires after', `${r.scope.ttl_hours} h`]], advisories: [] })
  if (a.impact.level === 'high' || a.impact.level === 'unknown') await sendTi({ dedupe: `ti:enf:${id}:impact`, event: 'website_impact', severity: a.impact.level === 'high' ? 'high' : 'medium', title: `Possible website impact: ${r.target}`, summary: a.impact.summary, facts: [['Request', id], ['Target', r.target], ['Impact', a.impact.level.toUpperCase()]], advisories: [] })
  return a
}

export interface Approver { user: string; permissions: ReadonlySet<string> }
export async function approve(id: string, who: Approver, note: string, cfg: TiConfig = tiConfig()) {
  requireEnabled(cfg)
  if (!who.permissions.has('response.contain')) throw new ApiError('forbidden', 'Approving a firewall change needs the response.contain permission.', 403)
  const r = await need(id, 'pending_approval')
  if (cfg.requireSecondApprover && r.requested_by === who.user) throw new ApiError('forbidden', 'A request must be approved by a different person than the one who made it.', 403)
  const a = await assessBlock(candidateOf(r), cfg)       // facts may have changed since the request was submitted
  if (a.verdict === 'prohibited' || a.verdict === 'not_recommended') { await audit(who.user, id, 'approval_refused', r.status, r.status, { verdict: a.verdict, blockers: a.blockers.slice(0, 5) }); throw new ApiError('conflict', `Approval refused: the assessment now says ${a.verdict.replace('_', ' ')}. ${a.blockers[0] ?? a.summary}`, 409) }
  const n = note.trim()
  if (a.verdict === 'review_required' && n.length < 20) throw new ApiError('bad_request', 'The assessment says REVIEW REQUIRED. Approve only after addressing it, and record in at least 20 characters what you checked (unknown items: ' + a.unknown.length + ', risky: ' + a.needs_review.length + ').', 400)
  const t = now()
  await move(id, 'pending_approval', 'approved', who.user, { assessment: a, assessment_at: t, verdict: a.verdict, approved_by: who.user, approved_at: t, approval_note: n.slice(0, 1000), expires_at: t + APPROVAL_VALID_SEC }, { verdict: a.verdict, note: n.slice(0, 300), valid_for_hours: 24 }, 'approved')
  return a
}
export async function reject(id: string, who: Approver, note: string) {
  const r = await need(id, 'pending_approval', 'draft')
  if (!who.permissions.has('response.contain') && who.user !== r.requested_by) throw new ApiError('forbidden', 'Only the requester or someone with response.contain can reject a request.', 403)
  const n = note.trim(); if (n.length < 5) throw new ApiError('bad_request', 'Give a reason.', 400)
  await move(id, r.status, who.user === r.requested_by ? 'cancelled' : 'rejected', who.user, { rejected_by: who.user, rejected_at: now(), reject_note: n.slice(0, 1000) }, { note: n.slice(0, 300) }, who.user === r.requested_by ? 'cancelled' : 'rejected')
}

/** The exact change, for a person to apply. Generic data plus a firewall CLI TEMPLATE. This module never runs it. */
export function changeSpec(r: any) {
  const t = r.target, id = String(r.id).toLowerCase(), obj = `ndr-block-${id}`
  const ports: number[] = r.scope?.ports ?? []
  const lines: string[] = [`# TEMPLATE for a Palo Alto firewall (PAN-OS). Review against your rulebase before use: the NDR never executes this.`, `set address ${obj} ip-netmask ${t.includes('/') ? t : t.includes(':') ? `${t}/128` : `${t}/32`} description "NDR ${r.id}: expires ${new Date(r.expires_at * 1000).toISOString()}"`]
  const svc = ports.length ? `service ndr-svc-${id}` : 'service any'
  if (ports.length) lines.push(...ports.map((p) => `set service ndr-svc-${id} protocol ${r.scope?.protocol === 'udp' ? 'udp' : 'tcp'} port ${p}`))
  if (r.direction !== 'outbound') lines.push(`set rulebase security rules ${obj}-in from any to any source ${obj} destination any application any ${svc} action deny log-end yes description "NDR ${r.id} inbound"`)
  if (r.direction !== 'inbound') lines.push(`set rulebase security rules ${obj}-out from any to any source any destination ${obj} application any ${svc} action deny log-end yes description "NDR ${r.id} outbound"`)
  lines.push(`# place the rule(s) above the allow rules that would match, then commit.`, `# PAN-OS rules have no built-in expiry: attach a one-time schedule object ending ${new Date(r.expires_at * 1000).toISOString()} or remove the rule(s) by then.`)
  return { request_id: r.id, target: t, direction: r.direction, ports, protocol: r.scope?.protocol ?? null, expires_at: r.expires_at, approved_by: r.approved_by, approved_at: r.approved_at, scope_note: 'One address/object. No network ranges.', cli_template: lines.join('\n'), rollback: ['Delete the rule(s) and the address/service objects named above, then commit.', 'Re-run the website health checks and record the result on the request.'] }
}
export async function exportChange(id: string, who: Approver) {
  if (!who.permissions.has('response.contain')) throw new ApiError('forbidden', 'Exporting an approved change needs the response.contain permission.', 403)
  const r = await need(id, 'approved', 'applied', 'verified', 'unhealthy')
  await audit(who.user, id, 'exported', r.status, r.status, {})
  return changeSpec(r)
}

/** Step 1 of applying: health of the website and its dependencies BEFORE the change. Required, recent, and the service must be healthy. */
export async function recordPreChange(id: string, who: Approver, cfg: TiConfig = tiConfig()): Promise<Summary> {
  requireEnabled(cfg)
  if (!who.permissions.has('response.contain')) throw new ApiError('forbidden', 'This needs the response.contain permission.', 403)
  await need(id, 'approved')
  const s = await runChecks('pre', id)
  await run('UPDATE ti_block_requests SET pre_health = ?::jsonb, updated_at = ? WHERE id = ?', JSON.stringify(s), now(), id)
  await audit(who.user, id, 'pre_change_health', 'approved', 'approved', { configured: s.configured, healthy: s.healthy, failed: s.failed.map((f) => f.target_name) })
  return s
}

export async function markApplied(id: string, who: Approver, changeRef: string, note: string, cfg: TiConfig = tiConfig()) {
  requireEnabled(cfg)
  if (!who.permissions.has('response.contain')) throw new ApiError('forbidden', 'This needs the response.contain permission.', 403)
  const r = await need(id, 'approved')
  const ref = changeRef.trim()
  if (ref.length < 3 || ref.length > 120) throw new ApiError('bad_request', 'Give the firewall change reference (ticket, commit or job id) of the change you made.', 400)
  if (r.expires_at <= now()) throw new ApiError('conflict', 'The approval has expired (it is valid for 24 hours). Request a new approval.', 409)
  const pre = r.pre_health as Summary | null
  if (!pre) throw new ApiError('conflict', 'Record the website health BEFORE the change first (it is the baseline that decides whether a later failure is yours).', 409)
  if (now() - pre.at > 30 * 60) throw new ApiError('conflict', 'The pre-change health record is older than 30 minutes. Record it again immediately before the change.', 409)
  if (pre.configured && !pre.healthy) throw new ApiError('conflict', `The service was already unhealthy before the change (${pre.failed.map((f) => f.target_name).join(', ')}). Do not change the firewall while it is failing; fix that first.`, 409)
  const t = now()
  await move(id, 'approved', 'applied', who.user, { applied_by: who.user, applied_at: t, firewall_change_ref: ref, expires_at: t + r.scope.ttl_hours * 3600, post_health: [] }, { change_ref: ref, note: note.slice(0, 300), change_time: new Date(t * 1000).toISOString(), expires_at: new Date((t + r.scope.ttl_hours * 3600) * 1000).toISOString(), health_baseline_configured: pre.configured }, 'applied')
}

// ---------------------------------------------------------------- after the change
async function refusedSince(r: any): Promise<number | null> {
  try {
    const tg = describeTarget(r.target); if ('error' in tg) return null
    const members = tg.kind === 'cidr' ? addressesOf((parseCidr(tg.text) as any).cidr) : [tg.first_ip]
    const side = (col: string) => (members ? `${col} IN ${ipList(members)}` : inCidrs(col, [tg.text]))
    const q = await query<any>(`SELECT count() AS n FROM ${TRAFFIC} WHERE event_time >= toDateTime({t:UInt32}, 'UTC') AND action != 'allow' AND (${side('src_ip')} OR ${side('dst_ip')})`, { t: r.applied_at }, { heavy: true })
    return Number(q.rows[0]?.n ?? 0)
  } catch { return null }
}

export async function postCheck(id: string, actor: string, cfg: TiConfig = tiConfig()): Promise<{ summary: Summary; verdict: RollbackVerdict; status: Status }> {
  const r = await need(id, 'applied', 'verified', 'unhealthy')
  const s = await runChecks('post', id)
  const post: Summary[] = [...(Array.isArray(r.post_health) ? r.post_health : []), s].slice(-20)
  const denied = await refusedSince(r)
  const v = evaluateRollback({ pre: r.pre_health, post, consecutive: cfg.healthConsecutiveFails, deniedSinceChange: denied })
  let status: Status = r.status
  const healthyStreak = post.slice(-2).length === 2 && post.slice(-2).every((x) => x.configured && x.healthy && !x.degraded)
  const set: Record<string, unknown> = { post_health: post, health_verdict: v.decision, rollback: { ...v, evaluated_at: now(), refused_sessions_since_change: denied, policy: 'recommend only: a person carries out any rollback' } }
  if (v.decision === 'healthy' && healthyStreak && r.status !== 'verified') status = 'verified'
  else if (v.decision === 'healthy' && r.status === 'unhealthy') status = 'verified'
  else if (['rollback_recommended', 'unlikely_related', 'not_attributable'].includes(v.decision) && r.status !== 'unhealthy') status = 'unhealthy'
  if (status !== r.status) await move(id, r.status, status, actor, set, { decision: v.decision, failed: s.failed.map((f) => f.target_name) }, status === 'verified' ? 'verified' : 'health_failed')
  else { await run('UPDATE ti_block_requests SET post_health = ?::jsonb, health_verdict = ?, rollback = ?::jsonb, updated_at = ? WHERE id = ?', JSON.stringify(post), v.decision, JSON.stringify(set.rollback), now(), id); await audit(actor, id, 'post_change_health', r.status, r.status, { decision: v.decision, failed: s.failed.map((f) => f.target_name) }) }
  if (status === 'unhealthy' && r.status !== 'unhealthy') await onUnhealthy(r, s, v, cfg)
  // a non-critical dependency degraded: the service is up, so no incident, but the SOC is told once
  if (v.decision === 'degraded_only') await sendTi({ dedupe: `ti:enf:${id}:degraded`, event: 'health_failed', severity: 'high', title: `${v.newly_failing.join(', ')} degraded after firewall change ${id}`, summary: v.reason, facts: [['Request', id], ['Blocked', `${r.target} (${r.direction})`], ['Failing', v.newly_failing.join(', ')]], advisories: [] })
  return { summary: s, verdict: v, status }
}

/** The service is failing after a change: a critical incident, a record of the change time, a notice to the SOC, and a snapshot of the relevant firewall logs. The rollback itself is a person's decision. */
async function onUnhealthy(r: any, s: Summary, v: RollbackVerdict, cfg: TiConfig) {
  void cfg
  const t = now(), incId = `TIINC-${new Date().getUTCFullYear()}-${String(Math.floor(Math.random() * 100000)).padStart(5, '0')}`
  const names = s.failed.map((f) => f.target_name)
  await run(`INSERT INTO ti_incidents (id, ts, severity, kind, title, host_ip, request_id, status, summary, updated_at) VALUES (?, ?, 'critical', 'service_unhealthy_after_change', ?, NULL, ?, 'open', ?::jsonb, ?)`, incId, t, `Service unhealthy after firewall change ${r.id}`, r.id,
    JSON.stringify({ change_time: r.applied_at, change_ref: r.firewall_change_ref, target: r.target, direction: r.direction, failed_checks: s.failed.map((f) => ({ name: f.target_name, status: f.status_code, error: f.error, reasons: f.reasons })), rollback: v, note: 'Detection and alerting only. The rule was applied by a person; rolling it back is a person\'s decision.' }), t)
  await run('UPDATE ti_block_requests SET incident_id = ?, updated_at = ? WHERE id = ?', incId, t, r.id)
  let preserved = 0
  try { preserved = await preserveEvidence(r, incId) } catch { /* the incident exists regardless */ }
  await audit('system', r.id, 'incident_created', 'unhealthy', 'unhealthy', { incident: incId, evidence_rows: preserved, failed: names })
  await sendTi({ dedupe: `ti:enf:${r.id}:unhealthy`, event: 'health_failed', severity: 'critical', title: `${names.join(', ')} failing after firewall change ${r.id}`, summary: `${v.reason} Change recorded at ${new Date(r.applied_at * 1000).toISOString()} (${r.firewall_change_ref}). Critical incident ${incId} opened; relevant firewall logs were preserved.`,
    facts: [['Request', r.id], ['Blocked', `${r.target} (${r.direction})`], ['Failing', names.join(', ') || 'n/a'], ['Rollback', v.recommended ? 'RECOMMENDED' : v.decision.replace(/_/g, ' ')], ['Incident', incId]], advisories: [], bypassCap: true })
}

/** Preserves the firewall rows that mention the blocked address since an hour before the change, plus the health results, with the incident. Application logs are not available to this module. */
export async function preserveEvidence(r: any, incidentId: string): Promise<number> {
  const tg = describeTarget(r.target); if ('error' in tg) return 0
  const members = tg.kind === 'cidr' ? addressesOf((parseCidr(tg.text) as any).cidr) : [tg.first_ip]
  const side = (col: string) => (members ? `${col} IN ${ipList(members)}` : inCidrs(col, [tg.text]))
  const from = Math.max(0, (r.applied_at ?? now()) - 3600)
  const tr = await query<any>(`SELECT toUnixTimestamp(event_time) AS t, src_ip, dst_ip, nat_dst_ip, src_port, dst_port, protocol, action, rule_name, application, src_zone, dst_zone, bytes_sent, bytes_received, firewall_host FROM ${TRAFFIC} WHERE event_time >= toDateTime({f:UInt32}, 'UTC') AND (${side('src_ip')} OR ${side('dst_ip')}) ORDER BY event_time DESC LIMIT 2000`, { f: from }, { heavy: true })
  const th = await query<any>(`SELECT toUnixTimestamp(event_time) AS t, src_ip, dst_ip, dst_port, threat_name, severity, action, url_or_filename FROM ${THREAT} WHERE event_time >= toDateTime({f:UInt32}, 'UTC') AND (${side('src_ip')} OR ${side('dst_ip')}) ORDER BY event_time DESC LIMIT 500`, { f: from }, { heavy: true })
  const health = await all<any>('SELECT ts, phase, target_name, ok, status_code, latency_ms, error FROM ti_health_checks WHERE request_id = ? ORDER BY id', r.id)
  const data = { request: { id: r.id, target: r.target, direction: r.direction, applied_at: r.applied_at, firewall_change_ref: r.firewall_change_ref }, firewall_traffic: tr.rows, firewall_threat: th.rows, health_checks: health,
    not_preserved: ['Application, web-server and API logs: this module has no access to them. Preserve them on the servers now.'] }
  await run('INSERT INTO ti_evidence_snapshots (ts, request_id, incident_id, kind, row_count, data) VALUES (?, ?, ?, ?, ?, ?::jsonb)', now(), r.id, incidentId, 'firewall_and_health', tr.rows.length + th.rows.length + health.length, JSON.stringify(data))
  return tr.rows.length + th.rows.length
}

/** A person says: "I removed the rule." The module records it and re-measures health. */
export async function confirmRollback(id: string, who: Approver, note: string, cfg: TiConfig = tiConfig()) {
  requireEnabled(cfg)
  if (!who.permissions.has('response.contain')) throw new ApiError('forbidden', 'This needs the response.contain permission.', 403)
  const r = await need(id, 'applied', 'verified', 'unhealthy')
  const n = note.trim(); if (n.length < 10) throw new ApiError('bad_request', 'Say how the rule was removed (change reference) in at least 10 characters.', 400)
  const s = await runChecks('post', id)
  await move(id, r.status, 'rolled_back', who.user, { rollback: { ...(r.rollback ?? {}), executed_by: who.user, executed_at: now(), note: n.slice(0, 500), health_after_rollback: { healthy: s.healthy, failed: s.failed.map((f) => f.target_name) } } }, { note: n.slice(0, 300), healthy_after: s.healthy }, 'rolled_back')
  if (r.incident_id) await run("UPDATE ti_incidents SET status = ?, updated_at = ?, updated_by = ? WHERE id = ?", s.healthy ? 'resolved' : 'investigating', now(), who.user, r.incident_id)
  if (s.configured && !s.healthy) await sendTi({ dedupe: `ti:enf:${id}:rollback-unhealthy`, event: 'enforcement_failed', severity: 'high', title: `Service still failing after the rollback of ${id}`, summary: `${who.user} rolled back the rule for ${r.target}, but ${s.failed.map((f) => f.target_name).join(', ')} is still failing. The firewall rule was probably not the cause: investigate the service itself.`, facts: [['Request', id], ['Target', r.target], ['Still failing', s.failed.map((f) => f.target_name).join(', ')]], advisories: [], bypassCap: true })
  return s
}

export async function cancel(id: string, who: Approver, note: string) {
  const r = await need(id, 'draft', 'pending_approval', 'approved')
  if (who.user !== r.requested_by && !who.permissions.has('response.contain')) throw new ApiError('forbidden', 'Only the requester or someone with response.contain can cancel a request.', 403)
  await move(id, r.status, 'cancelled', who.user, { reject_note: note.slice(0, 500) }, { note: note.slice(0, 300) }, 'cancelled')
}

/** Periodic: approvals that were never applied expire; applied rules past their expiry are flagged for removal; due post-change checks run. */
export async function enforcementTick(cfg: TiConfig = tiConfig()): Promise<{ expired: number; checked: number }> {
  const t = now(); let expired = 0, checked = 0
  for (const r of await all<any>("SELECT * FROM ti_block_requests WHERE status = 'approved' AND expires_at <= ?", t)) { try { await move(r.id, 'approved', 'expired', 'system', {}, { reason: 'approved but never applied within 24 hours' }, 'expired'); expired++ } catch { /* raced */ } }
  for (const r of await all<any>("SELECT * FROM ti_block_requests WHERE status IN ('applied','verified','unhealthy') AND expires_at <= ?", t)) {
    try {
      await move(r.id, r.status, 'expired', 'system', { rollback: { ...(r.rollback ?? {}), pending_removal: true } }, { reason: 'the rule reached its expiry: it must be REMOVED from the firewall' }, 'expired'); expired++
      await sendTi({ dedupe: `ti:enf:${r.id}:expired`, event: 'enforcement_failed', severity: 'medium', title: `Block ${r.id} reached its expiry: remove the rule`, summary: `The rule for ${r.target} was approved for ${r.scope.ttl_hours} h and must now be removed from the firewall. The NDR cannot remove it; confirm the removal on the request.`, facts: [['Request', r.id], ['Target', r.target], ['Change ref', r.firewall_change_ref ?? 'n/a']], advisories: [] })
    } catch { /* raced */ }
  }
  // post-change monitoring: the first check after the configured delay, then regular re-checks for six hours (more often while the service is failing or not yet verified)
  const due = await all<any>("SELECT id, post_health, status, applied_at FROM ti_block_requests WHERE status IN ('applied','unhealthy','verified') AND applied_at > ?", t - 6 * 3600)
  for (const r of due) {
    const posts = Array.isArray(r.post_health) ? r.post_health : []
    const lastAt = posts.length ? posts[posts.length - 1].at : 0
    const gap = r.status === 'verified' ? Math.max(cfg.healthRecheckSec, 600) : cfg.healthRecheckSec
    if (posts.length === 0 ? t - r.applied_at >= cfg.healthDelaySec : t - lastAt >= gap) { try { await postCheck(r.id, 'system', cfg); checked++ } catch { /* the next tick tries again */ } }
  }
  return { expired, checked }
}

export const incidents = (limit = 50) => all<any>('SELECT * FROM ti_incidents ORDER BY ts DESC LIMIT ?', Math.min(200, limit))
export const evidenceFor = (requestId: string) => all<any>('SELECT id, ts, request_id, incident_id, kind, row_count FROM ti_evidence_snapshots WHERE request_id = ? ORDER BY id DESC', requestId)
