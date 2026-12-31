// Derived detections: computed on the fly from traffic_logs telemetry. There is no threat table.
// Every detection is labelled "Derived Detection" in the UI and documents the fields + thresholds it uses.
import type { Scope } from '../shared/filters.ts'
import { query } from './ch.ts'
import { T } from './config.ts'
import { DENIED, EXTERNAL_DST, HIGH_RISK, SESSION_KEY, TUNNELED, UNSANCT_SAAS, compileScope } from './sql.ts'
import type { QueryMeta } from '../shared/types.ts'

type Sev = 'critical' | 'high' | 'medium' | 'low'
export interface DetColumn { key: string; label: string; kind?: 'text' | 'bytes' | 'number' | 'time' | 'duration' | 'risk' }

export interface Detection {
  id: string
  title: string
  severity: Sev
  description: string
  fields: string[]
  thresholds: Record<string, string | number>
  columns: DetColumn[]
  /** column -> filter field used when the analyst clicks the cell */
  pivots: Record<string, string>
  minRangeSec?: number
  limitations?: string
  run: (scope: Scope) => Promise<{ rows: any[]; meta: QueryMeta }>
}

const SESS = `uniqCombined(${SESSION_KEY})`
const GiB = 1024 ** 3
const COMMON_PORTS = `(20,21,22,23,25,53,67,68,80,110,123,135,137,138,139,143,161,162,389,443,445,465,514,587,636,993,995,1433,1521,3306,3389,5432,8080,8443)`

async function grouped(scope: Scope, extra: string[], sql: (where: string) => string) {
  const c = compileScope(scope, extra)
  const r = await query(sql(c.where), c.params, { heavy: true })
  return { rows: r.rows, meta: r.meta }
}

export const DETECTIONS: Detection[] = [
  {
    id: 'port_scan',
    title: 'Port scanning',
    severity: 'high',
    description: 'A source contacting many distinct destination ports. Possible reconnaissance.',
    fields: ['src_ip', 'dst_ip', 'dst_port', 'action'],
    thresholds: { 'distinct dst_port >=': 50 },
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'ports', label: 'Distinct ports', kind: 'number' },
      { key: 'dsts', label: 'Distinct dest IPs', kind: 'number' }, { key: 'events', label: 'Events', kind: 'number' },
      { key: 'denied', label: 'Denied', kind: 'number' },
    ],
    pivots: { src_ip: 'src_ip' },
    run: (s) => grouped(s, [`src_ip != ''`], (w) => `SELECT src_ip, uniqCombined(dst_port) AS ports, uniqCombined(dst_ip) AS dsts, count() AS events, countIf(${DENIED}) AS denied, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip HAVING ports >= 50 ORDER BY ports DESC LIMIT 25`),
  },
  {
    id: 'repeated_denied',
    title: 'Repeated denied connections',
    severity: 'medium',
    description: 'The same source repeatedly blocked while trying the same destination and port.',
    fields: ['src_ip', 'dst_ip', 'dst_port', 'application', 'action'],
    thresholds: { 'blocked events >=': 20 },
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'dst_ip', label: 'Destination IP' }, { key: 'dst_port', label: 'Port' },
      { key: 'application', label: 'Application' }, { key: 'denied', label: 'Blocked', kind: 'number' }, { key: 'last_seen', label: 'Last seen', kind: 'time' },
    ],
    pivots: { src_ip: 'src_ip', dst_ip: 'dst_ip', dst_port: 'dst_port', application: 'application' },
    run: (s) => grouped(s, [DENIED], (w) => `SELECT src_ip, dst_ip, dst_port, application, count() AS denied, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip, dst_ip, dst_port, application HAVING denied >= 20 ORDER BY denied DESC LIMIT 25`),
  },
  {
    id: 'high_risk_app',
    title: 'High-risk application',
    severity: 'high',
    description: 'Hosts using applications the firewall rates app_risk >= 4.',
    fields: ['app_risk', 'application', 'src_ip', 'src_user'],
    thresholds: { 'app_risk >=': 4 },
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'src_user', label: 'User' }, { key: 'application', label: 'Application' },
      { key: 'risk', label: 'Risk', kind: 'risk' }, { key: 'sessions', label: 'Sessions', kind: 'number' }, { key: 'bytes', label: 'Bytes', kind: 'bytes' },
    ],
    pivots: { src_ip: 'src_ip', src_user: 'src_user', application: 'application' },
    run: (s) => grouped(s, [HIGH_RISK], (w) => `SELECT src_ip, src_user, application, max(app_risk) AS risk, ${SESS} AS sessions, sum(bytes) AS bytes, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip, src_user, application ORDER BY risk DESC, sum(bytes) DESC LIMIT 25`),
  },
  {
    id: 'unsanctioned_saas',
    title: 'Unsanctioned SaaS',
    severity: 'medium',
    description: 'SaaS applications (app_is_saas = 1) that are not sanctioned (app_sanctioned = 0).',
    fields: ['app_is_saas', 'app_sanctioned', 'application', 'src_ip', 'src_user'],
    thresholds: {},
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'src_user', label: 'User' }, { key: 'application', label: 'Application' },
      { key: 'sessions', label: 'Sessions', kind: 'number' }, { key: 'bytes', label: 'Bytes', kind: 'bytes' },
    ],
    pivots: { src_ip: 'src_ip', src_user: 'src_user', application: 'application' },
    run: (s) => grouped(s, [UNSANCT_SAAS], (w) => `SELECT src_ip, src_user, application, ${SESS} AS sessions, sum(bytes) AS bytes, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip, src_user, application ORDER BY sum(bytes) DESC LIMIT 25`),
  },
  {
    id: 'large_outbound',
    title: 'Large outbound transfer',
    severity: 'high',
    description: 'Large volume sent from an internal host to an external destination.',
    fields: ['bytes_sent', 'src_ip', 'dst_ip', 'dst_ip (external, derived)'],
    thresholds: { 'bytes_sent >= (GiB)': 1 },
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'dst_ip', label: 'Destination IP' }, { key: 'dst_location', label: 'Location' },
      { key: 'application', label: 'Application' }, { key: 'sent', label: 'Bytes sent', kind: 'bytes' }, { key: 'sessions', label: 'Sessions', kind: 'number' },
    ],
    pivots: { src_ip: 'src_ip', dst_ip: 'dst_ip', application: 'application' },
    run: (s) => grouped(s, [EXTERNAL_DST], (w) => `SELECT src_ip, dst_ip, any(dst_location) AS dst_location, topK(1)(application)[1] AS application, sum(bytes_sent) AS sent, ${SESS} AS sessions, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip, dst_ip HAVING sent >= ${GiB} ORDER BY sent DESC LIMIT 25`),
  },
  {
    id: 'rare_destination',
    title: 'Rare destination',
    severity: 'low',
    description: 'External destinations contacted by a single internal host and only a few sessions in the selected window.',
    fields: ['dst_ip (external, derived)', 'src_ip'],
    thresholds: { 'distinct sources <=': 1, 'sessions <=': 5 },
    limitations: 'Rarity is relative to the selected time range only; no long-term baseline exists in this table.',
    columns: [
      { key: 'dst_ip', label: 'Destination IP' }, { key: 'dst_location', label: 'Location' }, { key: 'src_ip', label: 'Source IP' },
      { key: 'application', label: 'Application' }, { key: 'sessions', label: 'Sessions', kind: 'number' }, { key: 'bytes', label: 'Bytes', kind: 'bytes' },
    ],
    pivots: { src_ip: 'src_ip', dst_ip: 'dst_ip', application: 'application' },
    run: (s) => grouped(s, [EXTERNAL_DST, `dst_ip != ''`], (w) => `SELECT dst_ip, any(dst_location) AS dst_location, any(src_ip) AS src_ip, topK(1)(application)[1] AS application, ${SESS} AS sessions, sum(bytes) AS bytes, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY dst_ip HAVING uniqCombined(src_ip) <= 1 AND sessions <= 5 ORDER BY sum(bytes) DESC LIMIT 25`),
  },
  {
    id: 'unusual_port',
    title: 'Unusual port',
    severity: 'low',
    description: 'High, non-standard destination ports used by very few hosts to external destinations.',
    fields: ['dst_port', 'src_ip', 'dst_ip (external, derived)'],
    thresholds: { 'dst_port >=': 1024, 'distinct sources <=': 2, 'events >=': 5 },
    columns: [
      { key: 'dst_port', label: 'Port', kind: 'text' }, { key: 'hosts', label: 'Hosts', kind: 'number' }, { key: 'src_ip', label: 'Example source' },
      { key: 'application', label: 'Application' }, { key: 'events', label: 'Events', kind: 'number' }, { key: 'bytes', label: 'Bytes', kind: 'bytes' },
    ],
    pivots: { dst_port: 'dst_port', src_ip: 'src_ip', application: 'application' },
    run: (s) => grouped(s, [`dst_port >= 1024`, `dst_port NOT IN ${COMMON_PORTS}`, EXTERNAL_DST], (w) => `SELECT dst_port, uniqCombined(src_ip) AS hosts, any(src_ip) AS src_ip, topK(1)(application)[1] AS application, count() AS events, sum(bytes) AS bytes, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY dst_port HAVING hosts <= 2 AND events >= 5 ORDER BY sum(bytes) DESC LIMIT 25`),
  },
  {
    id: 'tunneling',
    title: 'Tunneling',
    severity: 'medium',
    description: 'Traffic the firewall flags as tunneled (tunneled_app set).',
    fields: ['tunneled_app', 'application', 'src_ip', 'dst_ip'],
    thresholds: {},
    limitations: 'Relies on the firewall populating tunneled_app; no protocol-level tunnel inspection is done here.',
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'tunneled_app', label: 'Tunneled app' }, { key: 'application', label: 'Outer application' },
      { key: 'sessions', label: 'Sessions', kind: 'number' }, { key: 'bytes', label: 'Bytes', kind: 'bytes' },
    ],
    pivots: { src_ip: 'src_ip', tunneled_app: 'tunneled_app', application: 'application' },
    run: (s) => grouped(s, [TUNNELED], (w) => `SELECT src_ip, tunneled_app, application, ${SESS} AS sessions, sum(bytes) AS bytes, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip, tunneled_app, application ORDER BY sum(bytes) DESC LIMIT 25`),
  },
  {
    id: 'high_frequency',
    title: 'High-frequency connections',
    severity: 'medium',
    description: 'One source repeatedly opening sessions to the same destination and port. Possible beaconing or brute force.',
    fields: ['src_ip', 'dst_ip', 'dst_port', 'session_id'],
    thresholds: { 'sessions >=': 500 },
    limitations: 'Counts frequency only; interval regularity (true beaconing) is not analysed.',
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'dst_ip', label: 'Destination IP' }, { key: 'dst_port', label: 'Port' },
      { key: 'application', label: 'Application' }, { key: 'sessions', label: 'Sessions', kind: 'number' }, { key: 'bytes', label: 'Bytes', kind: 'bytes' },
    ],
    pivots: { src_ip: 'src_ip', dst_ip: 'dst_ip', dst_port: 'dst_port', application: 'application' },
    run: (s) => grouped(s, [`dst_ip != ''`], (w) => `SELECT src_ip, dst_ip, dst_port, topK(1)(application)[1] AS application, ${SESS} AS sessions, sum(bytes) AS bytes, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip, dst_ip, dst_port HAVING sessions >= 500 ORDER BY sessions DESC LIMIT 25`),
  },
  {
    id: 'long_lived',
    title: 'Long-lived sessions',
    severity: 'low',
    description: 'Sessions that lasted at least 4 hours (elapsed_sec on end events).',
    fields: ['elapsed_sec', 'log_subtype', 'src_ip', 'dst_ip'],
    thresholds: { 'elapsed_sec >=': 14400 },
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'dst_ip', label: 'Destination IP' }, { key: 'dst_port', label: 'Port' },
      { key: 'application', label: 'Application' }, { key: 'elapsed', label: 'Duration', kind: 'duration' }, { key: 'bytes', label: 'Bytes', kind: 'bytes' },
    ],
    pivots: { src_ip: 'src_ip', dst_ip: 'dst_ip', dst_port: 'dst_port', application: 'application' },
    run: (s) => grouped(s, [`log_subtype != 'start'`, `elapsed_sec >= 14400`], (w) => `SELECT src_ip, dst_ip, dst_port, application, max(elapsed_sec) AS elapsed, sum(bytes) AS bytes, toUnixTimestamp(max(event_time)) AS last_seen
      FROM ${T} ${w} GROUP BY src_ip, dst_ip, dst_port, application ORDER BY elapsed DESC LIMIT 25`),
  },
  {
    id: 'abnormal_traffic',
    title: 'Abnormal traffic volume',
    severity: 'medium',
    description: 'A host whose peak hourly volume is more than 3 standard deviations above its own mean for the selected range.',
    fields: ['bytes', 'src_ip', 'event_time'],
    thresholds: { 'peak > mean + k*sd, k': 3, 'min peak (MiB)': 100, 'min hourly buckets': 6 },
    minRangeSec: 6 * 3600,
    limitations: 'Baseline is the selected range itself (>= 6 hourly buckets). It is not a learned long-term baseline.',
    columns: [
      { key: 'src_ip', label: 'Source IP' }, { key: 'peak', label: 'Peak hour', kind: 'bytes' }, { key: 'mean', label: 'Mean / hour', kind: 'bytes' },
      { key: 'sd', label: 'Std dev', kind: 'bytes' }, { key: 'hours', label: 'Hours', kind: 'number' },
    ],
    pivots: { src_ip: 'src_ip' },
    run: (s) => grouped(s, [`src_ip != ''`], (w) => `SELECT src_ip, max(hb) AS peak, avg(hb) AS mean, stddevPop(hb) AS sd, count() AS hours, toUnixTimestamp(max(lt)) AS last_seen FROM (
        SELECT src_ip, toStartOfHour(event_time) AS h, sum(bytes) AS hb, max(event_time) AS lt FROM ${T} ${w} GROUP BY src_ip, h)
      GROUP BY src_ip HAVING hours >= 6 AND peak > mean + 3 * sd AND peak >= ${100 * 1024 ** 2} ORDER BY peak DESC LIMIT 25`),
  },
]

export interface DetectionResult {
  id: string
  title: string
  severity: Sev
  status: 'ok' | 'error' | 'insufficient'
  rows: any[]
  error?: string
  note?: string
  meta?: QueryMeta
}

export async function runDetections(scope: Scope, only?: string[]): Promise<DetectionResult[]> {
  const list = DETECTIONS.filter((d) => !only?.length || only.includes(d.id))
  const settled = await Promise.allSettled(
    list.map(async (d): Promise<DetectionResult> => {
      if (d.minRangeSec && scope.to - scope.from < d.minRangeSec) {
        return { id: d.id, title: d.title, severity: d.severity, status: 'insufficient', rows: [], note: `Insufficient telemetry: needs a time range of at least ${d.minRangeSec / 3600}h.` }
      }
      const r = await d.run(scope)
      return { id: d.id, title: d.title, severity: d.severity, status: 'ok', rows: r.rows, meta: r.meta }
    }),
  )
  return settled.map((s, i) =>
    s.status === 'fulfilled'
      ? s.value
      : { id: list[i].id, title: list[i].title, severity: list[i].severity, status: 'error' as const, rows: [], error: (s.reason as Error).message },
  )
}
