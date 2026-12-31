// Country statistics, country-to-country flows and the GeoIP coverage figure. Country comes from the firewall's own src/dst location fields.
import { Trace, SEV_COLS, num } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { classifyLocation, hasLocationIndex, setLocationIndex } from './geo.ts'
import { DENIED, T_ENFORCED, TABLE, compile, type Kind } from './model.ts'
import { query } from '../ch.ts'

let lastIndex = 0
/** Distinct raw location strings (last 14 days, both tables), used to turn a country key back into the strings stored in ClickHouse. */
export async function ensureLocationIndex() {
  if (hasLocationIndex() && Date.now() - lastIndex < 600_000) return
  lastIndex = Date.now() // set first so concurrent callers do not stampede
  try {
    const r = await query<{ loc: string }>(`
      SELECT DISTINCT loc FROM (
        SELECT src_location AS loc FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 14 DAY GROUP BY loc
        UNION ALL SELECT dst_location FROM ${TABLE.traffic} WHERE event_time >= now() - INTERVAL 14 DAY GROUP BY dst_location
        UNION ALL SELECT src_location FROM ${TABLE.threat} WHERE event_time >= now() - INTERVAL 30 DAY GROUP BY src_location
        UNION ALL SELECT dst_location FROM ${TABLE.threat} WHERE event_time >= now() - INTERVAL 30 DAY GROUP BY dst_location) LIMIT 5000`)
    setLocationIndex(r.rows.map((x) => x.loc))
  } catch (e) {
    lastIndex = 0
    console.warn('location index refresh failed:', (e as Error).message)
  }
}

interface Agg { events: number; bytes: number; denied: number; threats: number; critical: number; high: number; medium: number; low: number; informational: number }
const zero = (): Agg => ({ events: 0, bytes: 0, denied: 0, threats: 0, critical: 0, high: 0, medium: 0, low: 0, informational: 0 })

export const countries: H = async (b, ctx) => {
  await ensureLocationIndex()
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const tc = compile('traffic', s), hc = compile('threat', s)
  const side = (kind: Kind, c: ReturnType<typeof compile>, col: string) => c.impossible ? null : tr.q(`${kind} by ${col}`,
    kind === 'traffic'
      ? `SELECT ${col} AS loc, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied FROM ${TABLE.traffic} ${c.where} GROUP BY loc`
      : `SELECT ${col} AS loc, count() AS events, ${SEV_COLS}, countIf(${T_ENFORCED}) AS enforced FROM ${TABLE.threat} ${c.where} GROUP BY loc`, c.params)
  const [ts, td, hs, hd] = await Promise.all([side('traffic', tc, 'src_location'), side('traffic', tc, 'dst_location'), side('threat', hc, 'src_location'), side('threat', hc, 'dst_location')])

  type Row = { key: string; name: string; kind: string; lonlat: [number, number] | null; as_src: Agg; as_dst: Agg }
  const m = new Map<string, Row>()
  const row = (raw: string): Row => {
    const l = classifyLocation(raw)
    let r = m.get(l.key)
    if (!r) m.set(l.key, (r = { key: l.key, name: l.name, kind: l.kind, lonlat: l.lonlat, as_src: zero(), as_dst: zero() }))
    return r
  }
  const feed = (res: typeof ts, role: 'as_src' | 'as_dst', threat: boolean) => {
    for (const x of res?.rows ?? []) {
      const a = row(x.loc)[role]
      if (threat) { a.threats += num(x.events); for (const k of ['critical', 'high', 'medium', 'low', 'informational'] as const) a[k] += num(x[k]) }
      else { a.events += num(x.events); a.bytes += num(x.bytes); a.denied += num(x.denied) }
    }
  }
  feed(ts, 'as_src', false); feed(td, 'as_dst', false); feed(hs, 'as_src', true); feed(hd, 'as_dst', true)

  // coverage = share of events (each event counts once per side) whose location resolves to a real country
  const cov = { country: 0, internal: 0, placeholder: 0, territory: 0, unknown: 0 }
  for (const r of m.values()) {
    const ev = r.as_src.events + r.as_dst.events + r.as_src.threats + r.as_dst.threats
    cov[r.kind as keyof typeof cov] = (cov[r.kind as keyof typeof cov] ?? 0) + ev
  }
  const total = Object.values(cov).reduce((a, v) => a + v, 0)
  const rows = [...m.values()].map((r) => ({
    ...r,
    events: r.as_src.events + r.as_dst.events, bytes: r.as_src.bytes + r.as_dst.bytes, denied: r.as_src.denied + r.as_dst.denied,
    threats: r.as_src.threats + r.as_dst.threats,
  })).sort((a, z) => z.events + z.threats - (a.events + a.threats))
  return tr.reply({
    rows,
    coverage: { ...cov, total, resolved_pct: total ? (cov.country / total) * 100 : null, note: 'Each event is counted once for its source location and once for its destination location.' },
    source: 'Firewall-recorded src_location / dst_location (PAN-OS GeoIP at log time). City, region and ASN are not recorded.',
  })
}

export const flows: H = async (b, ctx) => {
  await ensureLocationIndex()
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const tc = compile('traffic', s), hc = compile('threat', s)
  const [t, h] = await Promise.all([
    tc.impossible ? null : tr.q('traffic country flows', `SELECT src_location AS src, dst_location AS dst, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied FROM ${TABLE.traffic} ${tc.where} GROUP BY src, dst ORDER BY events DESC LIMIT 1500`, tc.params),
    hc.impossible ? null : tr.q('threat country flows', `SELECT src_location AS src, dst_location AS dst, count() AS events FROM ${TABLE.threat} ${hc.where} GROUP BY src, dst ORDER BY events DESC LIMIT 500`, hc.params),
  ])
  const m = new Map<string, any>()
  const add = (rows: any[], threat: boolean) => {
    for (const r of rows) {
      const a = classifyLocation(r.src), d = classifyLocation(r.dst)
      const k = `${a.key}\u0000${d.key}`
      const cur = m.get(k) ?? { src: a.key, src_name: a.name, src_kind: a.kind, src_lonlat: a.lonlat, dst: d.key, dst_name: d.name, dst_kind: d.kind, dst_lonlat: d.lonlat, events: 0, bytes: 0, denied: 0, threats: 0 }
      if (threat) cur.threats += num(r.events)
      else { cur.events += num(r.events); cur.bytes += num(r.bytes); cur.denied += num(r.denied) }
      m.set(k, cur)
    }
  }
  add(t?.rows ?? [], false); add(h?.rows ?? [], true)
  const all = [...m.values()]
  const limit = Math.min(200, Math.max(5, Number(b.limit) || 60))
  const rows = all.sort((x, y) => y.events + y.threats * 50 - (x.events + x.threats * 50)).slice(0, limit)
  return tr.reply({ rows, drawable: rows.filter((r) => r.src_lonlat && r.dst_lonlat && r.src !== r.dst).length })
}
