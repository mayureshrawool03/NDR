// Proves the API reports what ClickHouse holds. Runs the real route handlers and, independently, raw SQL for the same window, then compares.
//   cd backend && set -a && . ./.env && set +a && node scripts/validate-against-clickhouse.ts [ISO end time, default: 1 hour ago]
// The window is an explicit absolute one, which the API never rewrites, so every figure must match exactly (distinct counts are approximate by design
// and are compared against uniqExact with a stated tolerance). Exit code 1 on any mismatch.
import { routes } from '../server/routes.ts'
import { config, T } from '../server/config.ts'
import { TH } from '../server/ndr.ts'

const ctx = { user: 'validator', permissions: new Set<string>() }
const end = process.argv[2] ? Date.parse(process.argv[2]) : Date.now() - 3600_000
const to = Math.floor(end / 60000) * 60, from = to - 86400   // minute-aligned: alert generation floors its window to 1 min (see quantise in soc.ts)
const scope = { from, to }
const win = `event_time >= fromUnixTimestamp(${from}) AND event_time < fromUnixTimestamp(${to})`

async function direct(sql: string): Promise<Record<string, any>[]> {
  const res = await fetch(`${config.chUrl}/?database=${encodeURIComponent(config.database)}&default_format=JSON&output_format_json_quote_64bit_integers=0`, {
    method: 'POST', body: sql, headers: { 'X-ClickHouse-User': config.chUser, 'X-ClickHouse-Key': config.chPassword },
  })
  const t = await res.text()
  if (!res.ok) throw new Error(t.slice(0, 300))
  return JSON.parse(t).data
}
let bad = 0
const row = (label: string, api: unknown, ch: unknown, tol = 0) => {
  const a = Number(api), c = Number(ch)
  const diff = c === 0 ? Math.abs(a) : Math.abs(a - c) / Math.abs(c)
  const ok = diff <= tol
  if (!ok) bad++
  console.log(`${ok ? 'OK  ' : 'FAIL'} ${label.padEnd(34)} api=${String(api).padStart(16)}  clickhouse=${String(ch).padStart(16)}${tol ? `  (rel diff ${(diff * 100).toFixed(3)}%, tolerance ${(tol * 100).toFixed(1)}%)` : ''}`)
}

console.log(`Window ${new Date(from * 1000).toISOString()} → ${new Date(to * 1000).toISOString()}  (table ${config.database}.${config.table})\n`)
const k: any = (await routes['POST /api/kpis']({ scope, compare: false }, ctx)).data
const [d] = await direct(`SELECT count() AS events, sum(bytes) AS bytes, sum(packets) AS packets, sum(bytes_sent) AS bytes_sent, sum(bytes_received) AS bytes_received,
  countIf(action = 'allow') AS allowed, countIf(action IN ('deny','drop') OR startsWith(action,'reset') OR startsWith(action,'drop')) AS denied, countIf(app_risk >= 4) AS high_risk,
  uniqExact(src_ip) AS src_ips, uniqExact(dst_ip) AS dst_ips, uniqExactIf(application, application != '') AS apps FROM ${T} WHERE ${win}`)
row('KPI network events', k.current.events, d.events)
row('KPI total bytes', k.current.bytes, d.bytes)
row('KPI total packets', k.current.packets, d.packets)
row('KPI bytes sent', k.current.bytes_sent, d.bytes_sent)
row('KPI bytes received', k.current.bytes_received, d.bytes_received)
row('KPI allowed events', k.current.allowed_events, d.allowed)
row('KPI blocked events', k.current.denied_events, d.denied)
row('KPI high-risk events', k.current.high_risk_events, d.high_risk)
row('KPI unique source IPs (approx)', k.current.src_ips, d.src_ips, 0.02)
row('KPI unique destination IPs (approx)', k.current.dst_ips, d.dst_ips, 0.02)
row('KPI unique applications (approx)', k.current.apps_total, d.apps, 0.02)

const ts: any = (await routes['POST /api/timeseries']({ scope }, ctx)).data
const sum = (key: string) => ts.points.reduce((s: number, p: any) => s + Number(p[key] ?? 0), 0)
row('Time series Σ events', sum('events'), d.events)
row('Time series Σ bytes', sum('bytes'), d.bytes)
row('Time series Σ allowed', sum('allowed'), d.allowed)
row('Time series Σ blocked', sum('denied'), d.denied)

for (const [dim, col] of [['src_ip', 'src_ip'], ['dst_ip', 'dst_ip'], ['application', 'application']] as const) {
  const top: any[] = (await routes['POST /api/top']({ scope, dim, metric: 'bytes', limit: 5 }, ctx)).data as any[]
  const dr = await direct(`SELECT ${col} AS key, sum(bytes) AS bytes, count() AS events FROM ${T} WHERE ${win} AND ${col} != '' GROUP BY key ORDER BY bytes DESC, events DESC LIMIT 5`)
  row(`Top ${dim} #1 key matches`, top[0].key === dr[0].key ? 1 : 0, 1)
  row(`Top ${dim} #1 bytes`, top[0].bytes, dr[0].bytes)
  row(`Top ${dim} #1 events`, top[0].events, dr[0].events)
}

// firewall threat events -> alerts
const thr: any = (await routes['POST /api/ndr/threat-events']({ scope, limit: 500 }, ctx)).data
const [t] = await direct(`SELECT count() AS n FROM ${TH} WHERE ${win}`)
row('threat_logs events (Σ by severity)', thr.bySeverity.reduce((s: number, x: any) => s + Number(x.events), 0), t.n)
const al: any = (await routes['POST /api/alerts/list']({ scope, pageSize: 500, filters: {} }, ctx)).data
const [g] = await direct(`SELECT count() AS n FROM (SELECT 1 FROM ${TH} WHERE ${win} GROUP BY threat_id, threat_category, severity, src_ip, dst_ip, dst_port)`)
const panAlerts = al.data.filter((a: any) => a.provenance === 'telemetry').length
row('firewall-threat alerts', panAlerts, g.n)
console.log(bad ? `\n${bad} MISMATCH(ES)` : '\nAll figures match ClickHouse.')
process.exit(bad ? 1 : 0)
