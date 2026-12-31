// "AWS addresses": every source and destination IP seen in the selected network events, checked against the official AWS public ranges.
// It is context for analyst review. It never allowlists, blocks, suppresses or re-scores anything, and an AWS match is labelled "AWS address",
// never "malicious" or "legitimate". Private, reserved and invalid addresses are counted and listed separately from public AWS matches.
// Each event row carries the latest event's time, direction, protocol and port, plus the NDR alert (if any) that explains why it was flagged.
// TLS SNI is not collected by the firewall log feed, so it is always reported as not available; the hostname comes from alert context only.
import { ApiError, query } from '../ch.ts'
import { all, now as pgNow, run } from '../auth/db.ts'
import { audit } from '../auth/audit.ts'
import { hit } from '../auth/rateLimit.ts'
import { maskSecrets } from '../notify/policy.ts'
import { Trace, num, record } from '../v4/common.ts'
import type { H } from '../v4/explore.ts'
import { build, scopeOf, type Download } from '../v4/flows.ts'
import { csvCell } from '../v4/flowDnsPanel.ts'
import { DEFAULT_POLICY, directionSql } from '../v4/direction.ts'
import { PRIVATE_NETS, SPECIAL_NETS } from '../v4/flowReport.ts'
import { TABLE, clamp } from '../v4/model.ts'
import { awsFeed, type AwsFeedStore, type FeedStatus } from './feed.ts'
import { LABELS, lookupIp, type AwsLookup, type AwsStatus, type FeedState } from './ranges.ts'

type Body = Record<string, any>
/** Most addresses (by events) held per role. Beyond this the panel says the list is incomplete. */
export const MAX_ADDRESSES = clamp(process.env.NDR_AWS_MAX_ADDRESSES, 1_000, 50_000, 10_000)
export const MAX_LOOKUP_INPUTS = 500
export const SNI_NOTE = 'TLS SNI is not collected by the current firewall log feed, so it cannot be shown. The hostname, when present, comes from an NDR alert that recorded one.'
export const GUIDANCE = 'AWS ownership is context for review, not a verdict. AWS hosts benign and abusive services alike. Weigh it with the behaviour in the alert and the expected business purpose of the traffic. Nothing is allowlisted, blocked or suppressed because of it.'

export type Role = 'source' | 'destination'
export interface Agg {
  ip: string; role: Role; events: number; peers: number; first_seen: number; last_seen: number
  last_protocol: string; last_port: number; last_direction: string; protocols: string[]; ports: number[]; directions: string[]
}
export interface AlertCtx { id: string; category: string; severity: string; status: string; why: string; hostname: string | null; first_seen: number; last_seen: number }
export interface AwsRow extends Agg { aws: AwsLookup; alerts: AlertCtx[]; hostname: string | null; sni: null; reason: string; alert_context: 'shown' | 'hidden' }

// ---------- SQL ----------
const pretty = (s: string) => s.replace(/_/g, ' ')
const anyIn = (c: string, nets: string[]) => `(${nets.map((n) => `isIPAddressInRange(${c}, '${n}')`).join(' OR ')})`
const validIp = (c: string) => `(toIPv4OrNull(${c}) IS NOT NULL OR toIPv6OrNull(${c}) IS NOT NULL)`
export const COND = {
  invalid: (c: string) => `NOT ${validIp(c)}`,
  private: (c: string) => `(${validIp(c)} AND ${anyIn(c, PRIVATE_NETS)})`,
  reserved: (c: string) => `(${validIp(c)} AND NOT ${anyIn(c, PRIVATE_NETS)} AND ${anyIn(c, SPECIAL_NETS)})`,
  public: (c: string) => `(${validIp(c)} AND NOT ${anyIn(c, [...PRIVATE_NETS, ...SPECIAL_NETS])})`,
}
export type Mode = 'public' | 'private' | 'reserved' | 'invalid'
const COLS: Record<Role, { col: string; peer: string }> = { source: { col: 'src_ip', peer: 'dst_ip' }, destination: { col: 'dst_ip', peer: 'src_ip' } }

// Query results are shared for 5 minutes (the page asks for 5-minute windows), so paging, filtering and several analysts reuse one scan instead of repeating it.
const MEMO_MS = 300_000
const memo = new Map<string, { at: number; v: Promise<unknown> }>()
export function remember<T>(key: string, make: () => Promise<T>): Promise<T> {
  const t = Date.now()
  for (const [k, e] of memo) if (t - e.at > MEMO_MS || memo.size > 8) memo.delete(k)
  let e = memo.get(key)
  if (!e) { e = { at: t, v: make() }; memo.set(key, e); e.v.catch(() => memo.delete(key)) }
  return e.v as Promise<T>
}

/**
 * Group by address FIRST, then classify the distinct addresses. The CIDR tests are expensive and there are far fewer distinct addresses than events
 * (tens of millions of rows, thousands of IPs), so testing after the GROUP BY is several times faster than testing every row.
 */
export function addressSql(b: Body, role: Role, mode: Mode): { sql: string; params: Record<string, string | number>; impossible: boolean } {
  const x = build(b)
  const { col, peer } = COLS[role], dir = directionSql(DEFAULT_POLICY)
  const sql = `
    SELECT ip, events, peers, first_seen, last_seen, last_protocol, last_port, last_direction, protocols, ports, directions FROM (
      SELECT ${col} AS ip, count() AS events, uniqExact(${peer}) AS peers, toUnixTimestamp(min(event_time)) AS first_seen, toUnixTimestamp(max(event_time)) AS last_seen,
        argMax(protocol, event_time) AS last_protocol, argMax(dst_port, event_time) AS last_port, argMax(${dir}, event_time) AS last_direction,
        topK(5)(protocol) AS protocols, topK(5)(dst_port) AS ports, topK(4)(${dir}) AS directions
      FROM ${TABLE.traffic} ${x.where} GROUP BY ${col}
    ) WHERE ${COND[mode]('ip')} ORDER BY events DESC, ip LIMIT ${MAX_ADDRESSES + 1}`
  return { sql, params: x.params, impossible: x.impossible }
}

async function addresses(tr: Trace | null, b: Body, role: Role, mode: Mode): Promise<{ rows: Agg[]; truncated: boolean }> {
  const { sql, params, impossible } = addressSql(b, role, mode)
  if (impossible) return { rows: [], truncated: false }
  const r = await remember(JSON.stringify([sql, params]), async () => (tr ? await tr.q(`${role} addresses (${mode})`, sql, params, { heavy: true }) : await query(sql, params, { heavy: true })).rows)
  return {
    truncated: r.length > MAX_ADDRESSES,
    rows: r.slice(0, MAX_ADDRESSES).map((d: any) => ({
      ip: String(d.ip), role, events: num(d.events), peers: num(d.peers), first_seen: num(d.first_seen), last_seen: num(d.last_seen),
      last_protocol: String(d.last_protocol ?? ''), last_port: num(d.last_port), last_direction: String(d.last_direction ?? 'unknown'),
      protocols: (d.protocols ?? []).map(String), ports: (d.ports ?? []).map(num), directions: (d.directions ?? []).map(String),
    })),
  }
}

export interface ClassCounts { public: number; private: number; reserved: number; invalid: number; events: number }
/** Exact distinct-address counts per class for one role, computed in ClickHouse, so private and invalid addresses are reported even when they are not listed. */
export function classSql(b: Body, role: Role): { sql: string; params: Record<string, string | number>; impossible: boolean } {
  const x = build(b), c = COLS[role].col
  const sql = `SELECT countIf(${COND.public('ip')}) AS pub, countIf(${COND.private('ip')}) AS priv, countIf(${COND.reserved('ip')}) AS resv, countIf(${COND.invalid('ip')}) AS inv, sum(n) AS events
    FROM (SELECT ${c} AS ip, count() AS n FROM ${TABLE.traffic} ${x.where} GROUP BY ${c})`
  return { sql, params: x.params, impossible: x.impossible }
}
async function classCounts(tr: Trace | null, b: Body, role: Role): Promise<ClassCounts> {
  const { sql, params, impossible } = classSql(b, role)
  if (impossible) return { public: 0, private: 0, reserved: 0, invalid: 0, events: 0 }
  const r = await remember(JSON.stringify([sql, params]), async () => (tr ? await tr.q(`${role} address classes`, sql, params, { heavy: true }) : await query(sql, params, { heavy: true })).rows)
  const d: any = r[0] ?? {}
  return { public: num(d.pub), private: num(d.priv), reserved: num(d.resv), invalid: num(d.inv), events: num(d.events) }
}

// ---------- alert context (why NDR flagged it) ----------
export async function alertContext(ips: Iterable<string>, from: number, to: number): Promise<Map<string, AlertCtx[]>> {
  const out = new Map<string, AlertCtx[]>(), want = new Set(ips)
  if (!want.size) return out
  try {
    // alerts are few compared with addresses, so they are read by time window and matched here instead of sending a huge IP list to the database
    const rows = await all<any>(
      `SELECT id, category, severity, status, src_ip, dst_ip, last_seen, first_seen, summary->'evidence'->>0 AS why, NULLIF(summary->>'hostname', '') AS hostname
       FROM ml_alerts WHERE last_seen >= ? AND first_seen <= ? AND (COALESCE(src_ip, '') <> '' OR COALESCE(dst_ip, '') <> '') ORDER BY risk DESC, last_seen DESC LIMIT 20000`, from, to)
    for (const r of rows) {
      const ips = [...new Set([r.src_ip, r.dst_ip])].filter((ip) => ip && want.has(ip))
      if (!ips.length) continue
      const a: AlertCtx = { id: String(r.id), category: String(r.category), severity: String(r.severity), status: String(r.status), why: maskSecrets(String(r.why ?? '')).slice(0, 300), hostname: r.hostname ? String(r.hostname).slice(0, 253) : null, first_seen: num(r.first_seen), last_seen: num(r.last_seen) }
      for (const ip of ips) { const l = out.get(ip) ?? []; if (l.length < 5) l.push(a); out.set(ip, l) }
    }
  } catch (e) { console.warn('aws panel: alert context unavailable:', (e as Error).message) }
  return out
}

export function reasonOf(alerts: AlertCtx[], shown: boolean): string {
  if (!shown) return 'Alert context is hidden: your role does not include alert access.'
  if (!alerts.length) return 'No NDR alert references this address in the selected time range. It is listed because it appears in network events.'
  const a = alerts[0]
  const more = alerts.length > 1 ? ` (+${alerts.length - 1} more alert${alerts.length === 2 ? '' : 's'})` : ''
  return `${pretty(a.category)} alert (${a.severity}, ${pretty(a.status)})${a.why ? `: ${a.why}` : ''}${more}`
}

// ---------- join ----------
export interface JoinOpts { state: FeedState; at: number; alerts: Map<string, AlertCtx[]>; alertsShown: boolean }
/** The one place addresses are joined with AWS lookup and alert context, so the panel and its CSV cannot disagree. */
export function joinRows(agg: Agg[], o: JoinOpts): AwsRow[] {
  const cache = new Map<string, AwsLookup>()
  return agg.map((a) => {
    let aws = cache.get(a.ip)
    if (!aws) cache.set(a.ip, (aws = lookupIp(a.ip, o.state, o.at)))
    const alerts = o.alerts.get(a.ip) ?? []
    return { ...a, aws, alerts, hostname: alerts.find((x) => x.hostname)?.hostname ?? null, sni: null, reason: reasonOf(alerts, o.alertsShown), alert_context: o.alertsShown ? 'shown' : 'hidden' }
  })
}

// ---------- search, filter, sort ----------
export interface View { q?: string; status?: string; role?: string; service?: string; region?: string; direction?: string; flag?: string; sort?: { field?: string; dir?: string } }
/** Default list = AWS matches. `all_public` = every public address checked, including "not found" and "feed unavailable". */
export const STATUS_VIEWS = ['aws', 'not_in_aws', 'all_public', 'private', 'reserved', 'invalid'] as const
export const modeFor = (status: unknown): Mode => (status === 'private' ? 'private' : status === 'reserved' ? 'reserved' : status === 'invalid' ? 'invalid' : 'public')
const ipKey = (ip: string) => (ip.includes(':') ? `6${ip}` : `4${ip.split('.').map((x) => x.padStart(3, '0')).join('.')}`)

export function applyView(rows: AwsRow[], v: View): AwsRow[] {
  const q = String(v.q ?? '').trim().slice(0, 253).toLowerCase()
  const status = STATUS_VIEWS.includes(v.status as any) ? String(v.status) : 'aws'
  const ok = (s: AwsStatus) => (status === 'all_public' ? s === 'aws' || s === 'not_in_aws' || s === 'feed_unavailable' : s === status)
  const hay = (r: AwsRow) => [r.ip, r.aws.range, ...r.aws.services, r.aws.region, r.aws.network_border_group, r.hostname, ...r.alerts.map((a) => `${a.category} ${a.why}`), r.last_protocol, String(r.last_port)].filter(Boolean).join('\n').toLowerCase()
  const out = rows.filter((r) => ok(r.aws.status) && (!v.role || r.role === v.role) && (!v.service || r.aws.services.includes(v.service)) && (!v.region || r.aws.region === v.region)
    && (!v.direction || r.directions.includes(v.direction)) && (!v.flag || (v.flag === 'alerted' ? r.alerts.length > 0 : v.flag === 'unalerted' ? r.alerts.length === 0 : true)) && (!q || hay(r).includes(q)))
  const field = String(v.sort?.field ?? 'events'), dir = v.sort?.dir === 'asc' ? 1 : -1
  const key: (r: AwsRow) => string | number =
    field === 'ip' ? (r) => ipKey(r.ip) : field === 'role' ? (r) => r.role : field === 'service' ? (r) => r.aws.service ?? '' : field === 'region' ? (r) => r.aws.region ?? '' : field === 'range' ? (r) => r.aws.range ?? ''
      : field === 'alerts' ? (r) => r.alerts.length : field === 'last_seen' ? (r) => r.last_seen : (r) => r.events
  return out.sort((a, b) => {
    const x = key(a), y = key(b)
    return Number(x === '') - Number(y === '') || (x < y ? -dir : x > y ? dir : 0) || b.events - a.events || (ipKey(a.ip) < ipKey(b.ip) ? -1 : ipKey(a.ip) > ipKey(b.ip) ? 1 : a.role < b.role ? -1 : 1)
  })
}

// ---------- lookup log (feed version + lookup time for every result served) ----------
export const AWS_SCHEMA = `
CREATE TABLE IF NOT EXISTS aws_feed_versions (
  create_date TEXT PRIMARY KEY, sync_token TEXT NOT NULL, create_epoch BIGINT NOT NULL, v4_prefixes INTEGER NOT NULL, v6_prefixes INTEGER NOT NULL, first_loaded_at BIGINT NOT NULL, detail TEXT
);
CREATE TABLE IF NOT EXISTS aws_lookup_log (
  id BIGSERIAL PRIMARY KEY, looked_up_at BIGINT NOT NULL, ip TEXT NOT NULL, status TEXT NOT NULL, matched_range TEXT, service TEXT, region TEXT, network_border_group TEXT,
  feed_create_date TEXT, feed_sync_token TEXT, feed_stale BOOLEAN NOT NULL DEFAULT FALSE, context TEXT NOT NULL, requested_by TEXT
);
CREATE INDEX IF NOT EXISTS aws_lookup_log_time ON aws_lookup_log (looked_up_at);
CREATE INDEX IF NOT EXISTS aws_lookup_log_ip ON aws_lookup_log (ip, looked_up_at DESC);
`
export const LOG_RETENTION_DAYS = clamp(process.env.NDR_AWS_LOOKUP_LOG_DAYS, 7, 3650, 90)
export type LogContext = 'panel' | 'export' | 'lookup' | 'alert' | 'traffic'
export type LogSink = (rows: AwsLookup[], context: LogContext, user: string) => Promise<void>

export const pgLogSink: LogSink = async (rows, context, user) => {
  for (let i = 0; i < rows.length; i += 2000) {
    const c = rows.slice(i, i + 2000)
    await run(
      `INSERT INTO aws_lookup_log (looked_up_at, ip, status, matched_range, service, region, network_border_group, feed_create_date, feed_sync_token, feed_stale, context, requested_by)
       SELECT * FROM unnest(?::bigint[], ?::text[], ?::text[], ?::text[], ?::text[], ?::text[], ?::text[], ?::text[], ?::text[], ?::boolean[], ?::text[], ?::text[])`,
      c.map((r) => r.looked_up_at), c.map((r) => r.ip ?? r.input), c.map((r) => r.status), c.map((r) => r.range), c.map((r) => r.service), c.map((r) => r.region), c.map((r) => r.network_border_group),
      c.map((r) => r.feed?.create_date ?? null), c.map((r) => r.feed?.sync_token ?? null), c.map((r) => r.feed_stale), c.map(() => context), c.map(() => user))
  }
}
let sink: LogSink = pgLogSink
export const setLogSinkForTests = (s: LogSink | null) => { sink = s ?? pgLogSink }
/** Logging is evidence, not a gate: a database error is reported and never blocks the answer. */
export async function logLookups(rows: AwsLookup[], context: LogContext, user: string) {
  try { await sink(rows, context, user) } catch (e) { console.warn('aws lookup log failed:', (e as Error).message) }
}
/** Registers each newly loaded feed version and trims old log rows. Called on feed updates. */
export async function recordFeedVersion(f: AwsFeedStore, detail: string) {
  const s = f.status()
  try {
    if (s.create_date) await run('INSERT INTO aws_feed_versions (create_date, sync_token, create_epoch, v4_prefixes, v6_prefixes, first_loaded_at, detail) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (create_date) DO NOTHING', s.create_date, s.sync_token, s.create_epoch, s.v4_prefixes, s.v6_prefixes, pgNow(), detail.slice(0, 500))
    await run('DELETE FROM aws_lookup_log WHERE looked_up_at < ?', pgNow() - LOG_RETENTION_DAYS * 86_400)
  } catch (e) { console.warn('aws feed version log failed:', (e as Error).message) }
}

// ---------- handlers ----------
const nowSec = () => Math.floor(Date.now() / 1000)
const feedView = (s: FeedStatus) => ({ ...s, label: s.state === 'ok' ? 'Current' : s.state === 'stale' ? 'Stale: could not be refreshed recently' : s.state === 'disabled' ? 'Disabled (NDR_AWS_RANGES=off)' : 'Unavailable: no feed loaded' })

export const awsStatus: H = async () => ({ data: { feed: feedView(awsFeed().status()), guidance: GUIDANCE, sni_note: SNI_NOTE }, meta: { queries: [], sql_visible: false } })

/** Check specific addresses (an analyst pasting IPs, or another page asking about one). Invalid input is answered per item, never as a whole-request error. */
export const awsLookup: H = async (b, ctx) => {
  const list = Array.isArray(b.ips) ? b.ips : typeof b.ip === 'string' ? [b.ip] : null
  if (!list || !list.length) throw new ApiError('bad_request', 'ips (a list of addresses) is required', 400)
  if (list.length > MAX_LOOKUP_INPUTS) throw new ApiError('bad_request', `At most ${MAX_LOOKUP_INPUTS} addresses per request`, 400)
  const f = awsFeed(), at = nowSec(), st = f.state()
  const results = list.map((ip: unknown) => lookupIp(ip, st, at))
  await logLookups(results, 'lookup', ctx.user)
  return { data: { results, feed: feedView(f.status()), guidance: GUIDANCE }, meta: { queries: [], sql_visible: false } }
}

const viewOf = (b: Body): View => ({ q: b.q, status: b.status, role: b.role, service: b.service, region: b.region, direction: b.direction, flag: b.flag, sort: b.sort })

/** Kill switch: NDR_AWS_PANEL=off turns the panel, its export and lookups off without touching alerts or the rest of NDR. */
const panelOn = () => (process.env.NDR_AWS_PANEL ?? 'on').trim().toLowerCase() !== 'off'
const off = () => new ApiError('internal', 'The AWS address panel is turned off on this server (NDR_AWS_PANEL=off).', 503)
/**
 * Panel builds run one at a time (each runs heavy ClickHouse queries and holds rows in memory, and the rest of NDR shares the same small query pool).
 * A request that arrives meanwhile WAITS its turn instead of failing: by then the first build's query results are cached, so it returns immediately.
 * Only a long queue is refused, so a stuck ClickHouse cannot pile up connections.
 */
export function makeGate(maxWaiting: number) {
  let tail: Promise<unknown> = Promise.resolve(), waiting = 0
  return async function run<T>(fn: () => Promise<T>): Promise<T> {
    if (waiting >= maxWaiting) throw new ApiError('rate_limited', 'Too many AWS address checks are queued. Try again in a few seconds.', 429)
    waiting++
    const mine = tail.then(fn, fn)
    tail = mine.catch(() => undefined)
    try { return await mine } finally { waiting-- }
  }
}
const gate = makeGate(8)

async function collect(tr: Trace | null, b: Body, canAlerts: boolean) {
  if (!panelOn()) throw off()
  return gate(() => collectNow(tr, b, canAlerts))
}

async function collectNow(tr: Trace | null, b: Body, canAlerts: boolean) {
  const s = scopeOf(b), status = STATUS_VIEWS.includes(b.status) ? String(b.status) : 'aws', mode = modeFor(status)
  const f = awsFeed(), state = f.state(), at = nowSec()
  // one query at a time: this uses a single slot of the shared heavy-query pool instead of all of it, so the dashboard and other pages keep working
  const src = await addresses(tr, b, 'source', mode), dst = await addresses(tr, b, 'destination', mode)
  const cs = await classCounts(tr, b, 'source'), cd = await classCounts(tr, b, 'destination')
  const agg = [...src.rows, ...dst.rows]
  // alert context only for addresses that will be listed: AWS matches (or the non-public / invalid views, which are small)
  const listed = agg.filter((a) => mode !== 'public' || lookupIp(a.ip, state, at).status === 'aws' || status !== 'aws').map((a) => a.ip)
  const alerts = canAlerts ? await alertContext(listed, s.from, s.to) : new Map<string, AlertCtx[]>()
  const rows = joinRows(agg, { state, at, alerts, alertsShown: canAlerts })
  const all = rows.filter((r) => r.aws.status === 'aws')
  return { rows, truncated: src.truncated || dst.truncated, counts: { source: cs, destination: cd }, feed: f.status(), at, awsAll: all, mode, status }
}

export const awsPanel: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const pageSize = clamp(b.pageSize, 10, 100, 25), page = clamp(b.page, 0, 10_000, 0)
  const c = await collect(tr, b, ctx.permissions.has('alerts.view'))
  const matched = applyView(c.rows, viewOf(b))
  const shown = matched.slice(page * pageSize, (page + 1) * pageSize)
  void logLookups(shown.map((r) => r.aws), 'panel', ctx.user)
  const distinct = (rs: AwsRow[]) => new Set(rs.map((r) => r.ip)).size
  const pub = c.rows.filter((r) => ['aws', 'not_in_aws', 'feed_unavailable'].includes(r.aws.status))
  const sum = (k: keyof ClassCounts) => c.counts.source[k] + c.counts.destination[k] // an address that is both source and destination is counted once per role
  return tr.reply({
    rows: shown, matched: matched.length, page, pageSize, truncated: c.truncated, max_addresses: MAX_ADDRESSES,
    // exact classes come from ClickHouse; `aws` and `not_in_aws` are known only for the public addresses that were fetched (all of them unless truncated)
    summary: {
      aws_addresses: c.mode === 'public' ? distinct(c.awsAll) : null,
      public_addresses_checked: c.mode === 'public' ? distinct(pub) : null,
      by_role: { source: c.counts.source, destination: c.counts.destination },
      private: sum('private'), reserved: sum('reserved'), invalid: sum('invalid'),
      aws_events: c.awsAll.reduce((n, r) => n + r.events, 0),
    },
    feed: feedView(c.feed), looked_up_at: c.at, guidance: GUIDANCE, sni_note: SNI_NOTE, alerts_hidden: !ctx.permissions.has('alerts.view'),
  })
}

// ---------- CSV ----------
const iso = (sec: number | null) => (sec ? new Date(sec * 1000).toISOString().slice(0, 19) + 'Z' : '')
export const CSV_HEAD = ['IP', 'Role', 'AWS Result', 'AWS Range', 'AWS Service', 'All AWS Services', 'Region', 'Network Border Group', 'IP Family',
  'Latest Event (UTC)', 'First Seen (UTC)', 'Direction (latest)', 'Directions', 'Protocol (latest)', 'Port (latest)', 'Protocols', 'Ports', 'Events', 'Peers',
  'Hostname (from alerts)', 'TLS SNI', 'Why NDR Flagged It', 'Alert IDs', 'Feed createDate', 'Feed syncToken', 'Feed Stale', 'Lookup Time (UTC)', 'Note']
export function toCsv(rows: AwsRow[]): string {
  const lines = rows.map((r) => [r.ip, r.role, r.aws.label, r.aws.range ?? '', r.aws.service ?? '', r.aws.services.join(';'), r.aws.region ?? '', r.aws.network_border_group ?? '', r.aws.family ? `IPv${r.aws.family}${r.aws.ipv4_mapped ? ' (mapped)' : ''}` : '',
    iso(r.last_seen), iso(r.first_seen), r.last_direction, r.directions.join(';'), r.last_protocol, r.last_port || '', r.protocols.join(';'), r.ports.join(';'), r.events, r.peers,
    r.hostname ?? '', 'Not available (not collected)', r.reason, r.alerts.map((a) => a.id).join(';'), r.aws.feed?.create_date ?? 'No feed', r.aws.feed?.sync_token ?? '', r.aws.feed_stale ? 'Yes' : 'No', iso(r.aws.looked_up_at), GUIDANCE].map(csvCell).join(','))
  return [CSV_HEAD.map(csvCell).join(','), ...lines].join('\n') + '\n'
}

export async function awsExport(b: Body, user: string, canAlerts = false): Promise<Download> {
  const g = hit(`v4xf:${user}`, 10, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many exports. Try again in ${g.retryAfter} s.`, 429)
  const t0 = Date.now(), route = 'POST /api/v4/flows/export (aws)'
  try {
    const s = scopeOf(b)
    const c = await collect(null, b, canAlerts)
    if (c.truncated) throw new ApiError('bad_request', `This selection has more than ${MAX_ADDRESSES.toLocaleString('en-US')} addresses in one role. Narrow the time range or filters.`, 413)
    const matched = applyView(c.rows, viewOf(b))
    await logLookups(matched.map((r) => r.aws), 'export', user)
    audit({ type: 'DATA_EXPORTED', loginId: user, meta: { kind: 'aws_addresses_csv', from: s.from, to: s.to, rows: matched.length, feed_create_date: c.feed.create_date, feed_state: c.feed.state } }).catch((e) => console.warn('audit failed:', (e as Error).message))
    record(route, Date.now() - t0, undefined, user)
    const stamp = new Date(s.from * 1000).toISOString().slice(0, 10) + '_' + new Date(s.to * 1000).toISOString().slice(0, 10)
    return { type: 'text/csv; charset=utf-8', filename: `aws-addresses_${stamp}.csv`, buffer: Buffer.from(toCsv(matched), 'utf8') }
  } catch (e) {
    record(route, Date.now() - t0, { kind: e instanceof ApiError ? e.kind : 'internal', message: (e as Error).message }, user)
    throw e
  }
}

/** Analyst-triggered refresh (settings.edit). At most one network fetch a minute, whoever asks. */
export const awsRefresh: H = async (_b, ctx) => {
  const g = hit('aws-refresh', 1, 60)
  if (!g.ok) throw new ApiError('rate_limited', `The feed was refreshed moments ago. Try again in ${g.retryAfter} s.`, 429)
  const s = await awsFeed().refresh()
  audit({ type: 'AWS_RANGES_REFRESHED', loginId: ctx.user, status: s.last_error ? 'failure' : 'success', meta: { feed_create_date: s.create_date, feed_state: s.state, error: s.last_error } }).catch((e) => console.warn('audit failed:', (e as Error).message))
  return { data: { feed: feedView(s) }, meta: { queries: [], sql_visible: false } }
}
export { LABELS }
