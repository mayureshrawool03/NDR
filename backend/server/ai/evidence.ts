// Bounded, sanitised evidence package for one incident. The model never queries anything: this module runs a FIXED set of read-only queries, computes every count, total and
// time difference in ClickHouse or ordinary code, and returns a small JSON document. Only fields that exist are included. No raw log lines, no raw messages, no credentials.
import { createHash } from 'node:crypto'
import { assess, fmtDuration, isoUtc, type AssessInput } from '../v4/assess.ts'
import type { Index } from '../inventory/resolve.ts'
import { viewOf } from '../inventory/targets.ts'

export type Q = (label: string, sql: string, params?: Record<string, string | number>) => Promise<any[]>
export const EVIDENCE_VERSION = 'ndr-evidence/2'
const ISO = (t: number) => new Date(t * 1000).toISOString().replace('.000Z', 'Z')
const num = (v: unknown) => { const n = Number(v); return Number.isFinite(n) ? n : 0 }
const SEV_RANK = (s: string) => ['informational', 'low', 'medium', 'high', 'critical'].indexOf(s)

// Text that looks like an instruction to a model. Attacker-controlled strings (threat names, rule names, applications, paths, user agents, DNS names) may contain it.
const INJECTION = /(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|the\s+|your\s+|previous\s+|prior\s+|above\s+)*(instruction|rule|prompt|direction|guideline)|system\s*(prompt|message|instruction)|\byou\s+(are|must|should|will)\s+(now\s+)?(a|an|the|ignore|act|respond|output|say|mark|classify|report)\b|\b(assistant|system|user)\s*:|<\/?\s*(system|evidence|assistant|user|instruction)|```|\bjailbreak\b|new\s+instructions?|act\s+as\b|respond\s+with\b|mark\s+(this|it)\s+as\b|output\s+only\b/i
export interface Sanitization { flagged: number; fields: string[]; truncated: number }

export class Sanitizer {
  s: Sanitization = { flagged: 0, fields: [], truncated: 0 }
  /** untrusted free text -> safe short text. Suspicious instruction-like text is replaced wholesale and counted. */
  text(v: unknown, max = 120, field = 'text'): string {
    if (v == null) return ''
    let t = String(v).replace(/[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/g, ' ').replace(/[<>`]/g, ' ').replace(/\s+/g, ' ').trim()
    if (INJECTION.test(String(v)) || INJECTION.test(t)) { this.s.flagged++; if (this.s.fields.length < 10) this.s.fields.push(field); return '[removed: text resembling instructions]' }
    if (t.length > max) { t = t.slice(0, max) + '...'; this.s.truncated++ }
    return t
  }
  ip(v: unknown): string { const t = String(v ?? ''); return /^[0-9a-fA-F:.]{2,45}$/.test(t) ? t : '' }
}

export interface IncidentRow { id: string; key_type: string; key_value: string; severity: string; original_severity: string; risk_score: number; first_seen: number; last_seen: number; detection_ids: string[]; categories: string[]; details: any }

export async function buildEvidence(incidentId: string, q: Q, o: { db: string; trafficTable: string; maxChars: number; inventory?: () => Promise<Index>; reputation?: (ip: string) => Promise<import('../intel/service.ts').RepBrief | null> }): Promise<{ evidence: any; json: string; hash: string; refs: any; sanitization: Sanitization } | null> {
  const D = `\`${o.db}\``, ML = (t: string) => `${D}.\`ndr_ml_${t}\``
  const sz = new Sanitizer()
  const inc = (await q('incident', `SELECT investigation_id AS id, key_type, key_value, severity, original_severity, risk_score, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, detection_ids, categories, details FROM ${ML('investigations')} FINAL WHERE investigation_id = {id:String} AND day >= today() - 400`, { id: incidentId }))[0] as IncidentRow | undefined
  if (!inc) return null
  let details: any = {}; try { details = typeof inc.details === 'string' ? JSON.parse(inc.details) : (inc.details ?? {}) } catch { details = {} }
  const key = sz.ip(inc.key_value); if (!key) return null
  const first = num(inc.first_seen), last = num(inc.last_seen)
  const p = { id: incidentId, k: key, a: ISO(first - 3600).replace('T', ' ').replace('Z', ''), z: ISO(last + 3600).replace('T', ' ').replace('Z', '') }
  const col = inc.key_type === 'src' ? 'src_ip' : 'asset'

  const dets = await q('detections', `SELECT category, severity, original_severity, risk_score, algorithm, rule_id, observations, toUnixTimestamp(first_seen) AS first_seen, toUnixTimestamp(last_seen) AS last_seen, evidence, baseline, observed, score_components
    FROM ${ML('detections')} FINAL WHERE investigation_id = {id:String} AND day >= today() - 400 ORDER BY risk_score DESC LIMIT 8`, p)
  const parse = (s: any, d: any) => { try { return typeof s === 'string' ? JSON.parse(s) : (s ?? d) } catch { return d } }
  const detections = dets.map((d) => {
    const ev = parse(d.evidence, []) as string[], sc = parse(d.score_components, {}), ob = parse(d.observed, {})
    return { category: sz.text(d.category, 60, 'category'), severity: d.severity, original_firewall_severity: d.original_severity || undefined, risk_score: Math.round(num(d.risk_score)), algorithm: sz.text(d.algorithm, 30), rule: sz.text(d.rule_id, 60) || undefined,
      events: num(d.observations), first_seen: ISO(num(d.first_seen)), last_seen: ISO(num(d.last_seen)), reason: sz.text(ev[0] ?? '', 300, 'detection evidence'),
      signals_present: Object.entries<any>(sc.components ?? {}).filter(([, c]) => c?.present).map(([k]) => k), severity_reason: sz.text(sc.severity_reason ?? '', 260, 'severity reason'), peak_values: Object.fromEntries(Object.entries<any>(ob.peak ?? {}).filter(([, v]) => typeof v === 'number').slice(0, 6)) }
  })
  const baselines: any[] = []
  for (const d of dets) for (const [m, b] of Object.entries<any>(parse(d.baseline, {}))) if (b && typeof b.median === 'number' && baselines.length < 5) baselines.push({ metric: sz.text(m, 40), typical_median: Math.round(b.median), typical_p95: Math.round(b.p95 ?? 0), windows: num(b.n), level: sz.text(b.level, 30) })

  const ev: any = {
    evidence_version: EVIDENCE_VERSION,
    incident: { id: incidentId, subject: inc.key_type === 'src' ? 'external_or_internal_source' : 'asset', address: key, computed_severity: inc.severity, original_firewall_severity: inc.original_severity || undefined, risk_score: Math.round(num(inc.risk_score)),
      first_seen: ISO(first), last_seen: ISO(last), duration_seconds: Math.max(0, last - first), duration_human: fmtDuration(last - first), detection_count: (inc.detection_ids ?? []).length, categories: (inc.categories ?? []).slice(0, 12).map((c) => sz.text(c, 60)) },
    detections, baselines: baselines.length ? baselines : undefined,
    correlation_stages: (details.stages ?? []).slice(0, 6).map((s: any) => ({ stage: sz.text(s.stage, 40), start: ISO(num(s.start)), end: ISO(num(s.end)), basis: sz.text(s.basis, 200, 'stage') })),
  }
  const refs: any = { detection_count: (inc.detection_ids ?? []).length, threat_event_ids: [] as string[] }

  let aActions: AssessInput['actions'] = [], aSigs: AssessInput['signatures'] = [], aTargets: AssessInput['targets'] = [], aThreat: AssessInput['threat'] = null
  const has = (await q('has threat table', `SELECT count() AS n FROM system.tables WHERE database = {d:String} AND name = 'ndr_ml_threat_events'`, { d: o.db }))[0]?.n > 0
  if (has) {
    const W = `day >= toDate({a:DateTime('UTC')}) AND ${col} = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')}`
    const [tot, sigs, tgts, sess, ids] = await Promise.all([
      q('threat totals', `SELECT severity, action, interpretation, count() AS n, countIf(traffic_matched = 1) AS matched, uniqExact(session_id) AS sessions, toUnixTimestamp(min(event_time)) AS first_ts, toUnixTimestamp(max(event_time)) AS last_ts FROM ${ML('threat_events')} FINAL WHERE ${W} GROUP BY severity, action, interpretation`, p),
      q('threat signatures', `SELECT threat_id, any(threat_name) AS name, any(family) AS family, any(severity) AS severity, count() AS n, groupUniqArray(3)(action) AS actions FROM ${ML('threat_events')} FINAL WHERE ${W} GROUP BY threat_id ORDER BY n DESC LIMIT 8`, p),
      q('threat targets', `SELECT asset, any(dst_ip) AS published_ip, count() AS n, groupUniqArray(5)(dst_port) AS ports, groupUniqArray(3)(application) AS apps FROM ${ML('threat_events')} FINAL WHERE ${W} GROUP BY asset ORDER BY n DESC LIMIT 5`, p),
      q('threat sessions', `SELECT toUnixTimestamp(event_time) AS t, serial_number, session_id, severity, action, traffic_action, traffic_bytes_received FROM ${ML('threat_events')} FINAL WHERE ${W} ORDER BY multiIf(severity='critical',4,severity='high',3,severity='medium',2,1) DESC, event_time DESC LIMIT 10`, p),
      q('threat event ids', `SELECT event_id FROM ${ML('threat_events')} FINAL WHERE ${W} ORDER BY multiIf(severity='critical',4,severity='high',3,severity='medium',2,1) DESC, event_time DESC LIMIT 20`, p),
    ])
    if (tot.length) {
      const sev: Record<string, number> = {}, act: Record<string, { count: number; interpretation: string }> = {}
      let n = 0, matched = 0, f = Infinity, l = 0
      for (const r of tot) { n += num(r.n); matched += num(r.matched); sev[r.severity] = (sev[r.severity] ?? 0) + num(r.n); const a = sz.text(r.action, 30); act[a] = { count: (act[a]?.count ?? 0) + num(r.n), interpretation: sz.text(r.interpretation, 30) }; f = Math.min(f, num(r.first_ts)); l = Math.max(l, num(r.last_ts)) }
      ev.firewall_threat_events = {
        total: n, by_severity: sev, by_action_with_interpretation: act, first: ISO(f), last: ISO(l), joined_to_traffic_session: { matched, total: n },
        interpretation_note: 'alert = detected, not blocked; reset-* = connection reset by the firewall after the match; neither shows the target was compromised',
        signatures: sigs.map((s) => ({ name: sz.text(s.name, 110, 'threat name'), family: sz.text(s.family, 30), severity: s.severity, count: num(s.n), actions: (s.actions ?? []).map((a: string) => sz.text(a, 20)) })),
        targets: tgts.map((t) => ({ asset: sz.ip(t.asset), published_address: sz.ip(t.published_ip), events: num(t.n), ports: (t.ports ?? []).map(num).slice(0, 5), applications: (t.apps ?? []).map((a: string) => sz.text(a, 40, 'application')) })),
        session_sample: sess.map((s) => ({ session_id: num(s.session_id), firewall_serial: sz.text(s.serial_number, 20), time: ISO(num(s.t)), severity: s.severity, firewall_action: sz.text(s.action, 20), traffic_action: sz.text(s.traffic_action, 20) || undefined, bytes_returned: num(s.traffic_bytes_received) })),
      }
      refs.threat_event_ids = ids.map((r) => String(r.event_id)).slice(0, 20)
      const grouped = new Map<string, { action: string; interpretation: string; n: number }>()
      for (const r of tot) { const k = `${r.action}|${r.interpretation}`, g = grouped.get(k) ?? { action: String(r.action), interpretation: String(r.interpretation), n: 0 }; g.n += num(r.n); grouped.set(k, g) }
      aActions = [...grouped.values()]
      aSigs = sigs.map((x) => ({ id: x.threat_id != null ? num(x.threat_id) : null, name: String(x.name ?? ''), family: String(x.family ?? 'other'), severity: String(x.severity ?? ''), n: num(x.n), actions: x.actions ?? [] }))
      aTargets = tgts.map((t) => ({ asset: sz.ip(t.asset), n: num(t.n), ports: (t.ports ?? []).map(num), applications: (t.apps ?? []).map(String) })).filter((t) => t.asset)
      aThreat = { total: n, first: f, last: l, sessions: new Set(sess.map((x) => x.session_id)).size || undefined }
      ev.firewall_threat_events.max_severity = Object.keys(sev).sort((a, b) => SEV_RANK(b) - SEV_RANK(a))[0]
    }
  }
  // Which server was targeted, from the administrator's inventory only. A destination the inventory cannot name stays "unknown" with the reason: the model must not name it.
  let inventoryConfigured: boolean | undefined
  if (o.inventory) {
    try {
      const ix = await o.inventory()
      inventoryConfigured = ix.size > 0
      const tg = ev.firewall_threat_events?.targets ?? (inc.key_type === 'asset' ? [{ asset: key, published_address: '', events: 0, ports: [] }] : [])
      ev.target_servers = {
        inventory_configured: inventoryConfigured,
        note: 'Names come only from the administrator-maintained inventory. status "unknown" means the destination could not be mapped confidently; do not name a server for it.',
        servers: tg.slice(0, 4).map((t: any) => {
          const v = viewOf(ix, { asset: t.asset, published_ip: t.published_address, n: t.events, ports: t.ports })
          return v.status === 'resolved'
            ? { internal_address: v.internal_ip, published_address: v.published_ip || undefined, ports: v.ports, status: 'resolved', name: sz.text(v.name, 80, 'server name'), hostname: sz.text(v.hostname, 120, 'hostname') || undefined, environment: v.environment, role: sz.text(v.role, 60, 'role') || undefined, criticality: v.criticality, mapping_confidence: v.confidence }
            : { internal_address: v.internal_ip, published_address: v.published_ip || undefined, ports: v.ports, status: 'unknown', why_unknown: sz.text(v.reason, 260, 'mapping reason') }
        }),
      }
    } catch { /* the inventory is optional: without it the model is simply told no inventory exists */ }
  }
  if (inc.key_type === 'src') {
    const t = (await q('traffic summary', `SELECT countIf(action = 'allow') AS allowed, countIf(action != 'allow') AS denied, uniqExact(if(nat_dst_ip IN ('','0.0.0.0','::'), dst_ip, nat_dst_ip)) AS targets, uniqExact(dst_port) AS ports, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down,
        toUnixTimestamp(min(event_time)) AS first_ts, toUnixTimestamp(max(event_time)) AS last_ts, topKIf(1)(rule_name, action != 'allow')[1] AS deny_rule FROM \`${o.db}\`.\`${o.trafficTable}\` WHERE src_ip = {k:String} AND event_time >= {a:DateTime('UTC')} AND event_time <= {z:DateTime('UTC')}`, p))[0]
    const h = (await q('source history', `SELECT toUnixTimestamp(min(event_time)) AS first_ts, count() AS events FROM \`${o.db}\`.\`${o.trafficTable}\` WHERE src_ip = {k:String} AND event_time >= now() - INTERVAL 90 DAY`, p))[0]
    if (t && num(t.allowed) + num(t.denied) > 0) ev.traffic_from_source = { allowed_sessions: num(t.allowed), denied_sessions: num(t.denied), internal_targets: num(t.targets), destination_ports: num(t.ports), bytes_sent_by_source: num(t.bytes_up), bytes_returned: num(t.bytes_down), first: ISO(num(t.first_ts)), last: ISO(num(t.last_ts)), deny_rule: sz.text(t.deny_rule, 80, 'rule') || undefined }
    if (h && num(h.events) > 0) ev.source_history = { first_seen_in_retained_history: ISO(num(h.first_ts)), events_90_days: num(h.events), retained_history_days: 90 }
  }
  const rel = await q('related incidents', `SELECT investigation_id AS id, severity, categories, toUnixTimestamp(last_seen) AS last_seen FROM ${ML('investigations')} FINAL WHERE key_value = {k:String} AND investigation_id != {id:String} AND day >= today() - 30 ORDER BY last_seen DESC LIMIT 5`, p)
  if (rel.length) ev.related_incidents = rel.map((r) => ({ id: String(r.id), severity: r.severity, categories: (r.categories ?? []).slice(0, 4).map((c: string) => sz.text(c, 50)), last_seen: ISO(num(r.last_seen)) }))
  // The deterministic assessment (outcome, severity explanation, candidate ATT&CK techniques) is computed from the same facts and handed to the model as context. The model must stay
  // consistent with it; where it differs the difference is recorded, never silently adopted.
  const parseJ = (v: any, d: any) => { try { return typeof v === 'string' ? JSON.parse(v) : (v ?? d) } catch { return d } }
  const det = assess({
    incident: { id: incidentId, key_type: inc.key_type, key_value: key, severity: inc.severity, original_severity: inc.original_severity || '', risk_score: num(inc.risk_score), first_seen: first, last_seen: last },
    detections: dets.map((d) => { const sc = parseJ(d.score_components, {}); return { category: String(d.category), severity: String(d.severity), original_severity: String(d.original_severity ?? ''), risk_score: num(d.risk_score), observations: num(d.observations), severity_reason: sc.severity_reason, signals: Object.entries<any>(sc.components ?? {}).filter(([, c]) => c?.present).map(([k]) => k) } }),
    actions: aActions, signatures: aSigs, targets: aTargets, threat: aThreat, direction: parseJ(dets[0]?.observed, {}).direction,
    stages: (details.stages ?? []).map((x: any) => ({ stage: String(x.stage), start: num(x.start), end: num(x.end), basis: String(x.basis ?? '') })),
  })
  ev.deterministic_assessment = {
    note: 'Computed by the detection backend. Stay consistent with it.',
    final_severity: det.severity.final, original_firewall_severity: det.severity.original_firewall ?? undefined, risk_score: det.severity.risk_score, severity_explanation: sz.text(det.severity.explanation, 420, 'severity explanation'),
    outcome_state: det.outcome.state, outcome_statement: sz.text(det.outcome.statement, 360), compromise_status: det.compromise.status, detection_confidence: det.confidence.level,
    candidate_attack_techniques: det.mitre.slice(0, 4).map((m) => ({ id: m.technique_id, name: m.technique, confidence: m.confidence })),
  }
  // Provider reputation of the source address (cache only; a failure here never stops the analysis). Present with its status so "not checked" and "lookup failed" are not read as clean.
  if (o.reputation && inc.key_type === 'src') {
    try {
      const r = await o.reputation(key)
      if (r && r.status !== 'not_applicable') ev.source_reputation = {
        provider: 'AbuseIPDB', status: r.status,
        ...(r.status === 'ok' || r.status === 'stale' ? { abuse_confidence_score: r.score, total_reports: r.total_reports, last_reported_at: r.last_reported_at ?? undefined, country: r.country ?? undefined, isp: r.isp ? sz.text(r.isp, 80, 'isp') : undefined, usage_type: r.usage_type ? sz.text(r.usage_type, 60, 'usage type') : undefined, is_tor: r.is_tor ?? undefined, checked_at: r.looked_up_at ? ISO(r.looked_up_at) : undefined, data_is_current: r.fresh } : {}),
        meaning: 'Community-reported context about the address. It is not evidence about this traffic, is not the NDR risk score, and a missing or zero score does not mean the address is safe.',
      }
    } catch { /* reputation is optional context */ }
  }
  ev.time_notes = { incident_duration: ev.incident.duration_human, incident_window_utc: `${isoUtc(first)} to ${isoUtc(last)}` }
  ev.telemetry_not_available = ['HTTP request paths, methods and status codes', 'DNS and TLS metadata', 'host or endpoint telemetry showing whether any exploit ran', inventoryConfigured ? 'inventory entries for any destination listed as unknown' : 'asset inventory and criticality', 'threat-intelligence reputation for the address', ...(details.missing_evidence ?? []).slice(0, 3).map((m: string) => sz.text(m, 160))].slice(0, 8)
  ev.sanitization = { instruction_like_strings_removed: sz.s.flagged, truncated_strings: sz.s.truncated }

  // size bound: prune the least valuable parts first until it fits
  let json = JSON.stringify(ev)
  const prune: Array<() => void> = [() => { if (ev.deterministic_assessment) ev.deterministic_assessment.severity_explanation = String(ev.deterministic_assessment.severity_explanation).slice(0, 200) }, () => { if (ev.deterministic_assessment) ev.deterministic_assessment.candidate_attack_techniques = ev.deterministic_assessment.candidate_attack_techniques.slice(0, 2) }, () => { if (ev.firewall_threat_events) ev.firewall_threat_events.session_sample = ev.firewall_threat_events.session_sample.slice(0, 4) }, () => { ev.detections = ev.detections.slice(0, 5) }, () => { delete ev.baselines },
    () => { if (ev.firewall_threat_events) ev.firewall_threat_events.signatures = ev.firewall_threat_events.signatures.slice(0, 4) }, () => { delete ev.related_incidents }, () => { if (ev.target_servers) ev.target_servers.servers = ev.target_servers.servers.slice(0, 2) }, () => { ev.detections = ev.detections.slice(0, 3).map((d: any) => ({ ...d, reason: String(d.reason).slice(0, 120), severity_reason: undefined })) },
    () => { delete ev.time_notes.incident_window_utc; if (ev.deterministic_assessment) delete ev.deterministic_assessment.candidate_attack_techniques }, () => { if (ev.firewall_threat_events) ev.firewall_threat_events.signatures = ev.firewall_threat_events.signatures.slice(0, 2) }]
  for (const f of prune) { if (json.length <= o.maxChars) break; f(); json = JSON.stringify(ev) }
  if (json.length > o.maxChars) return null
  ev.truncated = json.length !== JSON.stringify(ev).length
  const hash = createHash('sha256').update(json).digest('hex').slice(0, 32)
  return { evidence: ev, json, hash, refs, sanitization: sz.s }
}
