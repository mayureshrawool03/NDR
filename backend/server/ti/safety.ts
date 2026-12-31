// BLOCK SAFETY AND IMPACT ASSESSMENT. Answers one question before anyone proposes a firewall block: "could this take the website (or a dependency) down, and is there real evidence?"
//
// Hard rules, enforced in judge() and re-checked at approval time (enforce.ts):
//   * a block target is ONE address (or, at most, a tiny range that the advisories list address by address). Anything broader is PROHIBITED, whatever the evidence;
//   * cloud, CDN, reverse-proxy and shared-hosting ownership is never evidence of malice; a CDN or proxy range is PROHIBITED as a block target, a cloud address needs extra review;
//   * an address with no observed threat evidence, an expired / revoked / false-positive indicator, an allow-listed address, or one of our own servers is never recommended;
//   * anything the platform cannot know (provider ownership, application dependencies, website reliance) is shown as UNKNOWN and keeps the verdict at "review required".
// judge() is pure (facts in, assessment out) so each rule is unit-tested; collectFacts() gathers the facts from PostgreSQL and ClickHouse (read-only).
import { all, get, now } from '../auth/db.ts'
import { query } from '../ch.ts'
import { loadIndex } from '../inventory/store.ts'
import { resolveTarget } from '../inventory/resolve.ts'
import { SERVER_ASSET, directionSql } from '../v4/direction.ts'
import { sevRank } from '../notify/policy.ts'
import { num } from './analysis.ts'
import { tiConfig, type TiConfig } from './config.ts'
import { TRAFFIC, inCidrs, ipList } from './detect.ts'
import { cidrContainsIp, cidrSize, parseCidr, parseIp, type Cidr } from './ioc.ts'
import { ownershipOf, type Ownership } from './providers.ts'
import { normalizeIp } from '../inventory/model.ts'

export type FactorStatus = 'pass' | 'warn' | 'fail' | 'unknown'
export interface Factor { id: string; label: string; status: FactorStatus; blocking: boolean; detail: string }
export type Verdict = 'prohibited' | 'not_recommended' | 'review_required' | 'acceptable'
export const VERDICT_TEXT: Record<Verdict, string> = {
  prohibited: 'PROHIBITED: policy forbids this block regardless of the threat evidence.',
  not_recommended: 'NOT RECOMMENDED: the evidence does not support a block.',
  review_required: 'REVIEW REQUIRED: a block may be justified, but something is unknown or risky and a person must decide.',
  acceptable: 'ACCEPTABLE FOR APPROVAL: narrow, evidenced, and no known dependency. Approval is still explicit and time-limited.',
}
export type ImpactLevel = 'low' | 'medium' | 'high' | 'unknown'

export interface Candidate { target: string; direction: 'inbound' | 'outbound' | 'both'; ports?: number[]; protocol?: string; ttl_hours: number; reason?: string; attest_not_shared?: { by: string; note: string } | null }
export interface TargetInfo { text: string; kind: 'ip' | 'cidr'; family: 4 | 6; prefix: number; size: number; first_ip: string }

export interface IocFact { id: number; type: string; normalized: string; effective_status: string; review_status: string; expires_at: number | null; last_seen_in_source_at: number; first_imported_at: number; sources: string[] }
export interface Facts {
  target: TargetInfo; candidate: Candidate
  iocs: IocFact[]; range_fully_listed: boolean | null
  local: { findings: number; exact_indicator: number; max_severity: string | null; latest: number | null; hosts: string[]; window_days: number }
  never_block: { name: string; cidr: string; reason: string }[]; detection_allowlist: { rule_id: string; entity: string; reason: string }[]
  own: { name: string; kind: 'host' | 'shared' }[]
  protected: { configured: boolean; services: number; payment_endpoint: boolean }
  traffic: { available: boolean; error?: string; window_days: number; inbound_allowed: number; inbound_denied: number; inbound_days: number; days_before_first_finding: number | null; protected_allowed: number; protected_total: number; share: number | null; outbound_allowed: number; internal_callers: { ip: string; sessions: number; ports: number[] }[]; ports: number[] }
  ownership: Ownership
  health: { targets: number; critical: number }
  existing: { id: string; status: string; target: string }[]
  enforcement: { enabled: boolean; mode: string }
  now: number
}
export interface Assessment {
  verdict: Verdict; verdict_text: string; factors: Factor[]; impact: { level: ImpactLevel; summary: string; numbers: Record<string, unknown> }
  summary: string; blockers: string[]; needs_review: string[]; unknown: string[]; rollback: RollbackPlan; assessed_at: number; target: TargetInfo
}
export interface RollbackPlan { ready: boolean; expires_in_hours: number; steps: string[]; checks: string[] }

const f = (id: string, label: string, status: FactorStatus, detail: string, blocking = false): Factor => ({ id, label, status, blocking, detail })

export function describeTarget(raw: string): TargetInfo | { error: string } {
  const t = raw.trim()
  if (t.includes('/')) {
    const c = parseCidr(t.replace(/\[\.\]/g, '.'))
    if (!c.ok) return { error: `"${t.slice(0, 60)}" is not a valid address or network` }
    const max = c.cidr.family === 4 ? 32 : 128
    if (c.cidr.prefix === max) return describeTarget(c.cidr.base)
    return { text: `${c.cidr.base}/${c.cidr.prefix}`, kind: 'cidr', family: c.cidr.family, prefix: c.cidr.prefix, size: cidrSize(c.cidr), first_ip: c.cidr.base }
  }
  const ip = normalizeIp(t.replace(/\[\.\]/g, '.'))
  if (!ip) return { error: `"${t.slice(0, 60)}" is not a valid address or network` }
  return { text: ip, kind: 'ip', family: ip.includes(':') ? 6 : 4, prefix: ip.includes(':') ? 128 : 32, size: 1, first_ip: ip }
}

/** Every address of a small network, for the "fully listed" test. Refuses anything larger than 16 addresses. */
export function addressesOf(c: Cidr): string[] | null {
  if (c.family !== 4 || 2 ** (32 - c.prefix) > 16) return null
  const base = c.base.split('.').map(Number).reduce((a, o) => a * 256 + o, 0)
  return Array.from({ length: 2 ** (32 - c.prefix) }, (_, i) => { const n = base + i; return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.') })
}

export function judge(x: Facts, cfg: Pick<TiConfig, 'minBlockHours' | 'maxBlockHours' | 'evidenceMaxAgeDays' | 'legitSessionsWarn' | 'enforcementEnabled'>): Assessment {
  const fs: Factor[] = []
  const t = x.target
  // 1. scope ---------------------------------------------------------------------------------------------------------------------------------
  if (t.kind === 'ip') fs.push(f('scope', 'Rule scope', 'pass', `A single address (${t.text}). Narrowest possible.`))
  else if (t.family === 4 && t.prefix >= 28 && x.range_fully_listed) fs.push(f('scope', 'Rule scope', 'warn', `${t.text} (${t.size} addresses): every address in it is individually listed by an active indicator. Prefer one rule per address.`))
  else if (t.family === 4 && t.prefix >= 28) fs.push(f('scope', 'Rule scope', 'fail', `${t.text} covers ${t.size} addresses and not all of them are listed by an active indicator. A range is only allowed when every address in it is listed.`, true))
  else fs.push(f('scope', 'Rule scope', 'fail', `${t.text} covers ${t.size.toLocaleString('en-US')} addresses. Blocking a network is never allowed from one event or one list entry: block the specific address instead.`, true))
  // 2. shared infrastructure ------------------------------------------------------------------------------------------------------------------
  const o = x.ownership, attest = x.candidate.attest_not_shared
  if (o.shared === 'yes' && (o.kind === 'cdn' || o.kind === 'proxy')) fs.push(f('shared_infrastructure', 'Shared infrastructure', 'fail', `${o.detail} A CDN or reverse proxy fronts many sites and users: blocking it can take websites down, and its ownership says nothing about this traffic.`, true))
  else if (o.shared === 'yes') fs.push(f('shared_infrastructure', 'Shared infrastructure', 'warn', `${o.detail} Cloud and hosting addresses are shared by many tenants and by legitimate services: ownership is NOT evidence of malice. Only the specific address, with its own evidence, can be considered.`))
  else if (attest) fs.push(f('shared_infrastructure', 'Shared infrastructure', 'pass', `${o.detail} ${attest.by} attested that the address is not shared infrastructure: "${attest.note.slice(0, 200)}". This is a person's statement, recorded on the request.`))
  else fs.push(f('shared_infrastructure', 'Shared infrastructure', 'unknown', o.detail))
  // 3. threat evidence ------------------------------------------------------------------------------------------------------------------------
  const strong = x.local.exact_indicator > 0 || (x.local.max_severity && sevRank(x.local.max_severity) >= sevRank('high'))
  if (x.local.findings > 0 && strong) fs.push(f('threat_evidence', 'Observed threat evidence', 'pass', `${x.local.findings} finding(s) in the last ${x.local.window_days} days involve this address (strongest: ${x.local.max_severity}; ${x.local.exact_indicator} exact indicator match(es)); hosts: ${x.local.hosts.slice(0, 5).join(', ') || 'n/a'}.`))
  else if (x.local.findings > 0) fs.push(f('threat_evidence', 'Observed threat evidence', 'warn', `${x.local.findings} finding(s), but only low or informational (strongest: ${x.local.max_severity}). A block needs stronger evidence.`))
  else if (x.iocs.length) fs.push(f('threat_evidence', 'Observed threat evidence', 'warn', `The address is listed by an indicator but was never observed in this network's traffic in the last ${x.local.window_days} days. A pre-emptive block of a listed address is optional, not urgent.`))
  else fs.push(f('threat_evidence', 'Observed threat evidence', 'fail', `No finding and no indicator involves this address in the last ${x.local.window_days} days. There is no basis for a block.`, true))
  // 4. indicator freshness --------------------------------------------------------------------------------------------------------------------
  if (!x.iocs.length) fs.push(f('indicator_freshness', 'Indicator freshness', 'unknown', 'No imported indicator covers this address; the block would rest on observed behaviour alone.'))
  else {
    const live = x.iocs.filter((i) => i.effective_status === 'active')
    if (!live.length) fs.push(f('indicator_freshness', 'Indicator freshness', 'fail', `Every covering indicator is ${[...new Set(x.iocs.map((i) => i.effective_status))].join('/')} (expired, revoked or marked false positive): it no longer supports a block.`, !x.local.exact_indicator))
    else {
      const i = live[0], ageD = Math.floor((x.now - i.last_seen_in_source_at) / 86400), left = i.expires_at ? Math.floor((i.expires_at - x.now) / 86400) : null
      const pending = live.every((y) => y.review_status === 'pending')
      fs.push(f('indicator_freshness', 'Indicator freshness', pending || ageD > 60 || (left != null && left < 7) ? 'warn' : 'pass', `Listed by ${i.sources.join(', ')}; last present in a source ${ageD} day(s) ago; ${left == null ? 'no expiry' : `expires in ${left} day(s)`}; analyst review: ${i.review_status.replace('_', ' ')}${pending ? ' (nobody has reviewed it yet)' : ''}.`))
    }
  }
  // 5. allow-lists -----------------------------------------------------------------------------------------------------------------------------
  if (x.never_block.length) fs.push(f('allowlist', 'Allow-lists', 'fail', `On the never-block list: ${x.never_block.map((a) => `${a.name} (${a.cidr})${a.reason ? `: ${a.reason}` : ''}`).slice(0, 3).join('; ')}.`, true))
  else if (x.detection_allowlist.length) fs.push(f('allowlist', 'Allow-lists', 'warn', `A detection allow-list entry already treats this address as expected: ${x.detection_allowlist.slice(0, 2).map((a) => `${a.rule_id} ${a.entity} (${a.reason})`).join('; ')}. Resolve the contradiction first.`))
  else fs.push(f('allowlist', 'Allow-lists', 'pass', 'Not on any never-block or detection allow-list.'))
  // 6. own infrastructure ------------------------------------------------------------------------------------------------------------------------
  fs.push(x.own.length ? f('own_infrastructure', 'Own infrastructure', 'fail', `This address belongs to inventoried server(s): ${x.own.map((s) => `${s.name} (${s.kind === 'shared' ? 'shared load balancer / proxy address' : 'host'})`).join(', ')}. Blocking it would cut off our own service.`, true) : f('own_infrastructure', 'Own infrastructure', 'pass', 'Not an address in the server inventory.'))
  // 7. dependencies -----------------------------------------------------------------------------------------------------------------------------
  const tr = x.traffic
  let impact: Assessment['impact']
  if (x.protected.payment_endpoint) fs.push(f('dependencies', 'Known application dependencies', 'fail', 'This address is inside a payment endpoint configured for the payment_endpoint_access rule. Blocking it would break a known dependency.', true))
  else if (!x.protected.configured) fs.push(f('dependencies', 'Known application dependencies', 'unknown', 'No protected services are configured and the server inventory has no production or critical servers, so application dependencies are UNKNOWN. Add them on the Block Safety page.'))
  else if (!tr.available) fs.push(f('dependencies', 'Known application dependencies', 'unknown', `Traffic history could not be read (${tr.error ?? 'unavailable'}), so dependencies are UNKNOWN.`))
  else if (tr.internal_callers.length) fs.push(f('dependencies', 'Known application dependencies', 'warn', `${tr.internal_callers.length} internal host(s) opened allowed sessions TO this address in the last ${tr.window_days} days (${tr.internal_callers.slice(0, 3).map((c) => `${c.ip}:${c.ports.slice(0, 2).join('/')}`).join(', ')}): an outbound dependency may exist. Check with the owners before blocking outbound.`))
  else fs.push(f('dependencies', 'Known application dependencies', 'pass', `No internal host contacted this address in the last ${tr.window_days} days, and it is not a configured payment endpoint. (Absence of traffic is not proof of absence of a dependency.)`))
  // 8. website impact ----------------------------------------------------------------------------------------------------------------------------
  if (!x.protected.configured) impact = { level: 'unknown', summary: 'UNKNOWN: no protected services are configured, so reliance of the website on this address cannot be assessed.', numbers: {} }
  else if (!tr.available) impact = { level: 'unknown', summary: `UNKNOWN: traffic history could not be read (${tr.error ?? 'unavailable'}).`, numbers: {} }
  else {
    const established = tr.days_before_first_finding != null && tr.days_before_first_finding >= 3
    const high = (tr.share != null && tr.share >= 0.05) || established
    const medium = tr.protected_allowed >= cfg.legitSessionsWarn
    const level: ImpactLevel = high ? 'high' : medium ? 'medium' : 'low'
    const numbers = { allowed_sessions_to_protected_services: tr.protected_allowed, share_of_protected_service_sessions: tr.share == null ? null : Math.round(tr.share * 10000) / 100, active_days_before_first_finding: tr.days_before_first_finding, denied_inbound_sessions: tr.inbound_denied, window_days: tr.window_days, internal_hosts_calling_it: tr.internal_callers.length }
    impact = { level, numbers, summary: level === 'high'
      ? `HIGH: this address sent ${tr.protected_allowed} allowed session(s) to protected services${tr.share != null ? ` (${(tr.share * 100).toFixed(1)}% of their traffic)` : ''}${established ? ` and was already active on ${tr.days_before_first_finding} earlier day(s) before any finding: it may include legitimate use` : ''}. Blocking may affect the website.`
      : level === 'medium' ? `MEDIUM: ${tr.protected_allowed} allowed session(s) to protected services in ${tr.window_days} days; check who uses this address before blocking.`
      : `LOW: ${tr.protected_allowed} allowed session(s) to protected services in ${tr.window_days} days, ${tr.inbound_denied} already refused. No sign the website relies on it (this is not a guarantee).` }
  }
  fs.push(f('website_impact', 'Potential impact on website traffic', impact.level === 'high' ? 'fail' : impact.level === 'medium' || impact.level === 'unknown' ? (impact.level === 'unknown' ? 'unknown' : 'warn') : 'pass', impact.summary, impact.level === 'high' && !x.local.exact_indicator && !strong))
  // 9. duplicates ----------------------------------------------------------------------------------------------------------------------------------
  fs.push(x.existing.length ? f('existing_requests', 'Existing requests', 'warn', `${x.existing.length} open block request(s) already cover this target: ${x.existing.map((e) => `${e.id} (${e.status})`).join(', ')}.`) : f('existing_requests', 'Existing requests', 'pass', 'No open block request covers this target.'))
  // 10. expiry, rollback, health checks ----------------------------------------------------------------------------------------------------------------
  const ttl = x.candidate.ttl_hours
  const ttlOk = Number.isFinite(ttl) && ttl >= cfg.minBlockHours && ttl <= cfg.maxBlockHours
  const rollback = rollbackPlan(x)
  const rbStatus: FactorStatus = !ttlOk ? 'fail' : x.health.targets === 0 ? 'warn' : 'pass'
  fs.push(f('rollback_readiness', 'Expiry and rollback readiness', rbStatus, !ttlOk ? `The rule must expire in ${cfg.minBlockHours} to ${cfg.maxBlockHours} hours (asked for ${Number.isFinite(ttl) ? ttl : 'none'}).` : `Expires in ${ttl} h; rollback steps are prepared${x.health.targets ? `; ${x.health.targets} website health check(s) are configured (${x.health.critical} critical)` : '; NO website health checks are configured, so a failure after the change would not be detected automatically'}.`, !ttlOk))
  fs.push(f('enforcement_mode', 'Enforcement mode', cfg.enforcementEnabled ? 'pass' : 'warn', cfg.enforcementEnabled ? `Enforcement workflow is enabled (${x.enforcement.mode}): changes still need explicit approval and are applied by a person.` : 'Alert-only mode: this assessment is a recommendation. Approving and applying are disabled until an administrator enables the workflow.'))

  // verdict ----------------------------------------------------------------------------------------------------------------------------------------
  const blockers = fs.filter((y) => y.blocking && y.status === 'fail').map((y) => `${y.label}: ${y.detail}`)
  const warns = fs.filter((y) => y.status === 'warn' && y.id !== 'enforcement_mode').map((y) => `${y.label}: ${y.detail}`)
  const unknown = fs.filter((y) => y.status === 'unknown').map((y) => `${y.label}: ${y.detail}`)
  const evidenceFail = fs.find((y) => y.id === 'threat_evidence')!
  let verdict: Verdict
  if (blockers.length) verdict = 'prohibited'
  else if (evidenceFail.status === 'warn' && !x.local.findings && x.iocs.length) verdict = 'not_recommended'
  else if (evidenceFail.status === 'warn' && x.local.findings && !strong) verdict = 'not_recommended'
  else if (fs.some((y) => y.status === 'fail')) verdict = 'review_required'
  else if (warns.length || unknown.length) verdict = 'review_required'
  else verdict = 'acceptable'
  const summary = verdict === 'prohibited' ? `Do not block ${t.text}: ${blockers[0]}` : verdict === 'not_recommended' ? `A block of ${t.text} is not supported by the evidence.` : verdict === 'acceptable' ? `${t.text} is a narrow, evidenced target with no known dependency.` : `A block of ${t.text} needs review: ${[...warns, ...unknown].length} point(s) are risky or unknown.`
  return { verdict, verdict_text: VERDICT_TEXT[verdict], factors: fs, impact, summary, blockers, needs_review: warns, unknown, rollback, assessed_at: x.now, target: t }
}

export function rollbackPlan(x: Pick<Facts, 'target' | 'candidate' | 'health'>): RollbackPlan {
  const t = x.target.text, ttl = x.candidate.ttl_hours
  return {
    ready: Number.isFinite(ttl) && x.health.targets > 0, expires_in_hours: ttl,
    steps: [`Remove the firewall rule / address object that denies ${t} (${x.candidate.direction}${x.candidate.ports?.length ? `, ports ${x.candidate.ports.join(',')}` : ''}). Commit the removal.`, 'Confirm in the firewall traffic log that sessions with this address are allowed (or logged as before) again.', 'Re-run the website health checks and record the result on the request.', 'Record the rollback on the request with who did it and why.'],
    checks: ['The rule carries an expiry; if it is still present after expiry, remove it and record that it overstayed.', 'A rule that was approved but never applied must be cancelled, not left as a draft.'],
  }
}

// ---------------------------------------------------------------- facts
const IP_RE = /^[0-9a-f:.]+$/
export async function collectFacts(c: Candidate, cfg: TiConfig = tiConfig(), at = now()): Promise<Facts> {
  const tg = describeTarget(c.target)
  if ('error' in tg) throw new Error(tg.error)
  const parsedCidr = tg.kind === 'cidr' ? (parseCidr(tg.text) as { ok: true; cidr: Cidr }).cidr : null
  const members = parsedCidr ? addressesOf(parsedCidr) : [tg.first_ip]
  // indicators covering the target: exact address, or a network that contains it
  const iocRows = await all<any>(`SELECT i.id, i.type, i.normalized, i.status, i.review_status, i.expires_at, i.last_seen_in_source_at, i.first_imported_at, COALESCE((SELECT array_agg(DISTINCT s.source_id) FROM ti_ioc_sources s WHERE s.ioc_id = i.id), '{}') AS sources
    FROM ti_iocs i WHERE i.type IN ('ip','cidr') AND i.normalized = ANY(?)`, `{${[...(members ?? []), tg.text].join(',')}}`)
  const cidrIocs = await all<any>(`SELECT i.id, i.type, i.normalized, i.status, i.review_status, i.expires_at, i.last_seen_in_source_at, i.first_imported_at, COALESCE((SELECT array_agg(DISTINCT s.source_id) FROM ti_ioc_sources s WHERE s.ioc_id = i.id), '{}') AS sources FROM ti_iocs i WHERE i.type = 'cidr'`)
  const covering = [...iocRows, ...cidrIocs.filter((r: any) => { const p = parseCidr(r.normalized); return p.ok && cidrContainsIp(p.cidr, tg.first_ip) && !iocRows.some((q: any) => q.id === r.id) })]
  const eff = (r: any) => (r.status === 'revoked' ? 'revoked' : r.status === 'expired' || (r.expires_at != null && r.expires_at <= at) ? 'expired' : r.review_status === 'false_positive' ? 'false_positive' : 'active')
  const iocs: IocFact[] = covering.map((r: any) => ({ id: r.id, type: r.type, normalized: r.normalized, effective_status: eff(r), review_status: r.review_status, expires_at: r.expires_at, last_seen_in_source_at: r.last_seen_in_source_at, first_imported_at: r.first_imported_at, sources: r.sources }))
  const activeIps = new Set(iocRows.filter((r: any) => eff(r) === 'active' && r.type === 'ip').map((r: any) => r.normalized))
  const fully = tg.kind === 'cidr' ? (members ? members.every((m) => activeIps.has(m)) : false) : null
  // local findings about the address as a peer, inside the evidence window
  const since = at - cfg.evidenceMaxAgeDays * 86400
  const peerCond = tg.kind === 'ip' ? 'peer_ip = ?' : 'peer_ip = ANY(?)'
  const fRows = await all<any>(`SELECT severity, confidence, host_ip, last_seen, first_seen FROM ti_detections WHERE ${peerCond} AND last_seen >= ? AND status <> 'false_positive' AND severity <> 'informational'`, tg.kind === 'ip' ? tg.text : `{${(members ?? [tg.first_ip]).join(',')}}`, since)
  const maxSev = fRows.reduce((m: string | null, r: any) => (!m || sevRank(r.severity) > sevRank(m) ? r.severity : m), null as string | null)
  // lists
  const protRows = await all<any>("SELECT kind, name, cidr, ports, reason FROM ti_protected WHERE NOT deleted AND (expires_at IS NULL OR expires_at > ?)", at)
  const overlaps = (cidrText: string) => { const p = parseCidr(cidrText); if (!p.ok) return false; return cidrContainsIp(p.cidr, tg.first_ip) || (parsedCidr ? cidrContainsIp(parsedCidr, p.cidr.base) : false) }
  const neverBlock = protRows.filter((r: any) => r.kind === 'never_block' && overlaps(r.cidr)).map((r: any) => ({ name: r.name, cidr: r.cidr, reason: r.reason }))
  const al = await all<any>("SELECT rule_id, entity_type, entity, reason FROM detection_allowlist WHERE NOT deleted AND expires_at > ? AND entity_type IN ('src','cidr')", at).catch(() => [])
  const allow = al.filter((r: any) => (r.entity_type === 'src' ? r.entity === tg.first_ip : overlaps(r.entity))).map((r: any) => ({ rule_id: r.rule_id, entity: r.entity, reason: r.reason }))
  const ix = await loadIndex()
  const own: Facts['own'] = []
  for (const m of members ?? [tg.first_ip]) for (const e of ix.byIp.get(m) ?? []) own.push({ name: e.asset.name, kind: e.kind })
  void resolveTarget
  const services = protRows.filter((r: any) => r.kind === 'protected_service')
  const invProtected = [...ix.byIp.entries()].filter(([, l]) => l.some((e) => e.asset.environment === 'production' || e.asset.criticality === 'critical' || e.asset.criticality === 'high')).map(([ip]) => ip)
  // payment endpoints configured for the payment rule count as a known dependency
  const pe = await get<any>("SELECT params FROM ti_rule_settings WHERE rule = 'payment_endpoint_access'")
  const peList: string[] = pe?.params?.payment_endpoints ?? []
  const paymentHit = peList.some((cidr) => overlaps(cidr))
  // traffic: what this address did to protected services, and whether our hosts call it
  const traffic = await trafficFacts(tg, members ?? [tg.first_ip], invProtected, services, cfg, at, fRows.length ? Math.min(...fRows.map((r: any) => r.first_seen)) : null, new Set<string>(fRows.map((r: any) => r.host_ip).filter(Boolean)))
  const ownership = await ownershipOf({ kind: tg.kind, text: tg.text, cidr: parsedCidr ?? undefined }, (members ?? [tg.first_ip]).slice(0, 16))
  const hc = await get<any>('SELECT count(*) FILTER (WHERE enabled) AS n, count(*) FILTER (WHERE enabled AND critical) AS crit FROM ti_health_targets')
  const ex = await all<any>("SELECT id, status, target FROM ti_block_requests WHERE status IN ('draft','pending_approval','approved','applied','verified','unhealthy') ORDER BY requested_at DESC LIMIT 20")
  const existing = ex.filter((r: any) => overlaps(r.target)).map((r: any) => ({ id: r.id, status: r.status, target: r.target }))
  return {
    target: tg, candidate: c, iocs, range_fully_listed: fully,
    local: { findings: fRows.length, exact_indicator: fRows.filter((r: any) => r.confidence === 'exact_indicator').length, max_severity: maxSev, latest: fRows.length ? Math.max(...fRows.map((r: any) => r.last_seen)) : null, hosts: [...new Set<string>(fRows.map((r: any) => r.host_ip).filter(Boolean))], window_days: cfg.evidenceMaxAgeDays },
    never_block: neverBlock, detection_allowlist: allow, own, protected: { configured: services.length > 0 || invProtected.length > 0, services: services.length + invProtected.length, payment_endpoint: paymentHit },
    traffic, ownership, health: { targets: num(hc?.n), critical: num(hc?.crit) }, existing, enforcement: { enabled: cfg.enforcementEnabled, mode: 'manual change (the platform never writes to the firewall)' }, now: at,
  }
}

/** `victims`: internal hosts that this module already has findings against for this address. They are the reason for the block, not a dependency on it. */
async function trafficFacts(tg: TargetInfo, members: string[], invProtected: string[], services: any[], cfg: TiConfig, at: number, firstFinding: number | null, victims: Set<string>): Promise<Facts['traffic']> {
  const days = 7, from = at - days * 86400
  const empty = { available: false, window_days: days, inbound_allowed: 0, inbound_denied: 0, inbound_days: 0, days_before_first_finding: null, protected_allowed: 0, protected_total: 0, share: null, outbound_allowed: 0, internal_callers: [] as any[], ports: [] as number[] }
  try {
    const small = members.length <= 16 && members.every((m) => IP_RE.test(m))
    const srcMatch = tg.kind === 'ip' || small ? `src_ip IN ${ipList(members)}` : inCidrs('src_ip', [tg.text])
    const dstMatch = tg.kind === 'ip' || small ? `dst_ip IN ${ipList(members)}` : inCidrs('dst_ip', [tg.text])
    const dir = directionSql()
    const protectedIps = [...new Set([...invProtected, ...services.map((s: any) => s.cidr).filter((c: string) => !c.includes('/') || /\/32$/.test(c)).map((c: string) => c.replace(/\/32$/, ''))])].filter((i) => IP_RE.test(i)).slice(0, 500)
    const protectedCidrs = services.map((s: any) => s.cidr).filter((c: string) => c.includes('/') && !/\/32$/.test(c))
    const prot = [protectedIps.length ? `${SERVER_ASSET} IN ${ipList(protectedIps)}` : '', protectedCidrs.length ? inCidrs(SERVER_ASSET, protectedCidrs) : ''].filter(Boolean).join(' OR ') || '0'
    const a = await query<any>(`SELECT countIf((${dir}) = 'inbound' AND action = 'allow' AND ${srcMatch}) AS in_allowed, countIf((${dir}) = 'inbound' AND action != 'allow' AND ${srcMatch}) AS in_denied,
        uniqExactIf(toDate(event_time, 'UTC'), (${dir}) = 'inbound' AND action = 'allow' AND ${srcMatch}) AS in_days, countIf((${dir}) = 'inbound' AND action = 'allow' AND ${srcMatch} AND (${prot})) AS prot_allowed,
        groupUniqArrayIf(8)(dst_port, ${srcMatch} AND action = 'allow') AS ports, countIf((${dir}) = 'outbound' AND action = 'allow' AND ${dstMatch}) AS out_allowed
      FROM ${TRAFFIC} WHERE event_time >= toDateTime({f:UInt32}, 'UTC') AND event_time < toDateTime({t:UInt32}, 'UTC') AND (${srcMatch} OR ${dstMatch})`, { f: from, t: at + 1 }, { heavy: true })
    const r = a.rows[0] ?? {}
    let total: number | null = null
    if (prot !== '0') { const b = await query<any>(`SELECT count() AS n FROM ${TRAFFIC} WHERE event_time >= toDateTime({f:UInt32}, 'UTC') AND event_time < toDateTime({t:UInt32}, 'UTC') AND (${dir}) = 'inbound' AND action = 'allow' AND (${prot})`, { f: from, t: at + 1 }, { heavy: true }); total = num(b.rows[0]?.n) }
    const callers = await query<any>(`SELECT src_ip, count() AS n, groupUniqArray(4)(dst_port) AS ports FROM ${TRAFFIC} WHERE event_time >= toDateTime({f:UInt32}, 'UTC') AND event_time < toDateTime({t:UInt32}, 'UTC') AND (${dir}) = 'outbound' AND action = 'allow' AND ${dstMatch} GROUP BY src_ip ORDER BY n DESC LIMIT 10`, { f: from, t: at + 1 }, { heavy: true })
    // days the address was already active BEFORE the first finding: an established relationship suggests legitimate use behind a shared address
    let before: number | null = null
    if (firstFinding) { const e = await query<any>(`SELECT uniqExact(toDate(event_time, 'UTC')) AS d FROM ${TRAFFIC} WHERE event_time >= toDateTime({f:UInt32}, 'UTC') AND event_time < toDateTime({t:UInt32}, 'UTC') AND (${dir}) = 'inbound' AND action = 'allow' AND ${srcMatch}`, { f: from, t: firstFinding }, { heavy: true }); before = num(e.rows[0]?.d) }
    const pa = num(r.prot_allowed)
    void cfg
    return { available: true, window_days: days, inbound_allowed: num(r.in_allowed), inbound_denied: num(r.in_denied), inbound_days: num(r.in_days), days_before_first_finding: before, protected_allowed: pa, protected_total: total ?? 0, share: total ? pa / total : null, outbound_allowed: num(r.out_allowed),
      internal_callers: callers.rows.filter((x: any) => !victims.has(x.src_ip)).map((x: any) => ({ ip: x.src_ip, sessions: num(x.n), ports: (x.ports ?? []).map(Number) })), ports: (r.ports ?? []).map(Number) }
  } catch (e) { return { ...empty, error: (e as Error).message.slice(0, 200) } }
}

/** Assessment for a candidate: gathers the facts and judges them. */
export async function assessBlock(c: Candidate, cfg: TiConfig = tiConfig()): Promise<Assessment> { return judge(await collectFacts(c, cfg), cfg) }
