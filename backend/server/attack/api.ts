// ATT&CK live panel feed: recent firewall threat events, each with its mapping computed at read time (nothing is stored or altered).
import { Trace, num } from '../v4/common.ts'
import { scopeOf, type H } from '../v4/explore.ts'
import { TABLE, clamp, compile, sel } from '../v4/model.ts'
import { CATALOG_INFO, TACTICS } from './catalog.ts'
import { MAPPER_VERSION, clean, mapEvent, type EventAttack } from './map.ts'

const COLS = ['event_time', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'application', 'action', 'severity', 'threat_name', 'threat_id', 'threat_category', 'direction',
  'url_or_filename', 'src_zone', 'dst_zone', 'rule', 'session_id', 'sequence_number', 'serial_number', 'repeat_count']
const CONFIDENCE = ['high', 'medium', 'low']

export interface AttackRow extends Record<string, unknown> { attack: EventAttack; ingest_ms: number }

export const attackEvents: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const limit = clamp(b.limit, 1, 500, 100)
  const c = compile('threat', s)
  if (c.impossible) return tr.reply({ applicable: false, rows: [], stats: { rows: 0, mapped: 0, unmapped: 0, unmapped_by_category: [] }, catalog: CATALOG_INFO, mapper_version: MAPPER_VERSION })
  const select = [...COLS.map((x) => sel(x, 'threat')), 'toUnixTimestamp64Milli(ingest_time) AS ingest_ms']
  const r = await tr.q('attack events', `SELECT ${select.join(', ')} FROM ${TABLE.threat} ${c.where} ORDER BY event_time DESC, sequence_number DESC LIMIT ${limit + 1}`, c.params)
  const hasMore = r.rows.length > limit

  // the same event can arrive twice (redelivery); identity is the one the event drawer uses
  const seen = new Set<string>()
  const rows: AttackRow[] = []
  let dup = 0
  for (const x of r.rows.slice(0, limit)) {
    const key = `${x.serial_number}|${x.session_id}|${x.sequence_number}|${x.event_time}`
    if (seen.has(key)) { dup++; continue }
    seen.add(key)
    rows.push({
      ...x,
      // values come from logs: bounded and stripped of control characters before they reach the browser
      threat_name: clean(x.threat_name, 200), url_or_filename: clean(x.url_or_filename, 200), threat_category: clean(x.threat_category, 60), application: clean(x.application, 60), rule: clean(x.rule, 80),
      attack: mapEvent(x), ingest_ms: num(x.ingest_ms),
    })
  }

  // optional post-filters; they apply to the rows scanned above, so `scanned` is reported
  const tactic = typeof b.tactic === 'string' && TACTICS[b.tactic] ? b.tactic : null
  const conf = typeof b.confidence === 'string' && CONFIDENCE.includes(b.confidence) ? b.confidence : null
  const onlyUnmapped = b.unmapped === true
  const shown = rows.filter((x) => {
    const a = x.attack
    if (onlyUnmapped) return a.status === 'unmapped'
    if (tactic && !(a.status === 'mapped' && a.mappings.some((m) => m.tactic_id === tactic))) return false
    if (conf && !(a.status === 'mapped' && a.mappings[0].confidence === conf)) return false
    return true
  })

  const byCat = new Map<string, number>()
  let mapped = 0
  for (const x of rows) {
    if (x.attack.status === 'mapped') mapped++
    else { const k = String(x.threat_category || '(empty)'); byCat.set(k, (byCat.get(k) ?? 0) + 1) }
  }
  return tr.reply({
    applicable: true, rows: shown, hasMore, duplicates_removed: dup,
    stats: { rows: rows.length, mapped, unmapped: rows.length - mapped, unmapped_by_category: [...byCat].sort((a, z) => z[1] - a[1]).slice(0, 10).map(([category, n]) => ({ category, n })) },
    catalog: CATALOG_INFO, mapper_version: MAPPER_VERSION,
    note: 'Mappings are derived when the page loads from the firewall signature category and name. Each is an attempted technique: the logs do not show that a technique was carried out.',
  })
}
