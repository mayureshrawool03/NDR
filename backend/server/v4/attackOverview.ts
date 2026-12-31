// Live security overview built from the alert store (PostgreSQL), not from ClickHouse, so it is fast and bounded: at most 2000 alerts whose activity overlaps the window. Every figure
// is a count of stored alerts / incidents; "blocked" and "allowed" are the firewall outcome recorded on each incident, not a statement that an attack failed or succeeded.
import { all } from '../auth/db.ts'
import { CRIT_RANK } from '../inventory/resolve.ts'
import { Trace } from './common.ts'
import { scopeOf, type H } from './explore.ts'

const LEVELS = ['critical', 'high', 'medium', 'low', 'informational']
const rank = (s: string) => LEVELS.length - 1 - Math.max(0, LEVELS.indexOf(s))

export const attackOverview: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const sc = scopeOf(b), from = Math.floor(sc.from), to = Math.ceil(sc.to)
  const rows = await all<any>(`SELECT id, severity, risk, status, src_ip, category, first_seen, last_seen, delivery_failed, first_notified_at,
      summary->'risk'->>'routing_severity' AS routing, summary->'risk'->>'score' AS calc, summary->'brief'->>'outcome_state' AS outcome, summary->'targets_resolved' AS targets
    FROM ml_alerts WHERE NOT suppressed AND last_seen >= ? AND first_seen <= ? ORDER BY last_seen DESC LIMIT 2000`, from, to)
  const level: Record<string, number> = Object.fromEntries(LEVELS.map((l) => [l, 0]))
  const detection: Record<string, number> = Object.fromEntries(LEVELS.map((l) => [l, 0]))
  const outcomes: Record<string, number> = { blocked_or_reset: 0, attempt_observed: 0, possible_exploitation: 0, inconclusive: 0, unknown: 0 }
  const sources = new Map<string, { ip: string; incidents: number; max_risk: number; servers: Set<string>; last_seen: number; level: string }>()
  const servers = new Map<string, { name: string | null; address: string; environment: string | null; criticality: string | null; incidents: number; sources: Set<string>; level: string; last_seen: number }>()
  const cats = new Map<string, number>()
  let unmapped = 0, unmappedAlerts = 0, failed = 0, open = 0
  for (const a of rows) {
    const lv = LEVELS.includes(a.routing) && rank(a.routing) > rank(a.severity) ? a.routing : a.severity
    level[lv] = (level[lv] ?? 0) + 1; detection[a.severity] = (detection[a.severity] ?? 0) + 1
    outcomes[a.outcome && a.outcome in outcomes ? a.outcome : 'unknown']++
    cats.set(a.category, (cats.get(a.category) ?? 0) + 1)
    if (a.delivery_failed) failed++
    if (['new', 'acknowledged', 'investigating'].includes(a.status)) open++
    const targets: any[] = Array.isArray(a.targets) ? a.targets : []
    const names = new Set<string>()
    let anyUnknown = false
    for (const t of targets) {
      const key = t.status === 'resolved' ? `s:${t.name}` : `a:${t.internal_ip}`
      names.add(key)
      if (t.status !== 'resolved') { unmapped++; anyUnknown = true }
      const cur = servers.get(key) ?? { name: t.status === 'resolved' ? t.name : null, address: t.internal_ip, environment: t.environment ?? null, criticality: t.criticality ?? null, incidents: 0, sources: new Set<string>(), level: 'informational', last_seen: 0 }
      cur.incidents++; if (a.src_ip) cur.sources.add(a.src_ip); if (rank(lv) > rank(cur.level)) cur.level = lv; cur.last_seen = Math.max(cur.last_seen, Number(a.last_seen)); servers.set(key, cur)
    }
    if (anyUnknown) unmappedAlerts++
    if (a.src_ip) {
      const s = sources.get(a.src_ip) ?? { ip: a.src_ip, incidents: 0, max_risk: 0, servers: new Set<string>(), last_seen: 0, level: 'informational' }
      s.incidents++; s.max_risk = Math.max(s.max_risk, Number(a.calc ?? a.risk) || 0); names.forEach((n) => s.servers.add(n)); s.last_seen = Math.max(s.last_seen, Number(a.last_seen)); if (rank(lv) > rank(s.level)) s.level = lv; sources.set(a.src_ip, s)
    }
  }
  return tr.reply({
    window: { from, to }, incidents: rows.length, open, truncated: rows.length >= 2000,
    by_level: level, by_detection_severity: detection, outcomes, unique_sources: sources.size, affected_servers: [...servers.values()].filter((s) => s.name).length, unmapped_target_entries: unmapped, incidents_with_unmapped_targets: unmappedAlerts, delivery_failed: failed,
    top_sources: [...sources.values()].sort((a, b) => rank(b.level) - rank(a.level) || b.max_risk - a.max_risk).slice(0, 10).map((s) => ({ ...s, servers: [...s.servers].length })),
    top_servers: [...servers.values()].sort((a, b) => (CRIT_RANK[b.criticality ?? 'unknown'] ?? 0) - (CRIT_RANK[a.criticality ?? 'unknown'] ?? 0) || rank(b.level) - rank(a.level) || b.incidents - a.incidents).slice(0, 10).map((s) => ({ ...s, sources: s.sources.size })),
    categories: [...cats].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([category, n]) => ({ category, n })),
    note: 'Counts of stored incidents in the window. Level is the notification priority (never below the detection severity). Blocked and allowed are the firewall outcome recorded on each incident: neither shows that an attack failed or succeeded.',
  })
}
