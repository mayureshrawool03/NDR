// Compares NDR v4 API figures with equivalent direct ClickHouse queries over a fixed (past) window, and probes security behaviour.
//   NDR_BASE=http://localhost:8788 NDR_LOGIN=<id> NDR_PASSWORD=<pw> CH_URL=... CH_USER=... CH_PASSWORD=... node scripts/validate-v4.mjs
// Read-only: it only issues SELECTs and authenticated POSTs of read endpoints.
const BASE = process.env.NDR_BASE ?? 'http://localhost:8788'
const CH = (process.env.CH_URL ?? 'http://localhost:8123').replace(/\/$/, '')
const results = []
const check = (name, ok, detail = '') => { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ' + detail : ''}`) }

async function ch(sql) {
  const r = await fetch(`${CH}/?default_format=JSON&output_format_json_quote_64bit_integers=0`, { method: 'POST', body: sql, headers: { 'X-ClickHouse-User': process.env.CH_USER ?? 'default', 'X-ClickHouse-Key': process.env.CH_PASSWORD ?? '' } })
  const t = await r.text(); if (!r.ok) throw new Error(t.slice(0, 200)); return JSON.parse(t).data
}
const H = { 'Content-Type': 'application/json', Origin: BASE }
let cookie = '', csrf = ''
async function login() {
  const r = await fetch(`${BASE}/api/auth/login`, { method: 'POST', headers: H, body: JSON.stringify({ login_id: process.env.NDR_LOGIN, password: process.env.NDR_PASSWORD }) })
  const j = await r.json(); if (!r.ok) throw new Error('login failed: ' + JSON.stringify(j))
  cookie = r.headers.getSetCookie().map((c) => c.split(';')[0]).join('; '); csrf = j.data.csrf_token
}
const api = async (path, body, opts = {}) => {
  const r = await fetch(BASE + path, { method: body === undefined ? 'GET' : 'POST', headers: { ...H, ...(opts.anon ? {} : { Cookie: cookie, 'X-CSRF-Token': csrf }), ...(opts.headers ?? {}) }, body: body === undefined ? undefined : JSON.stringify(body) })
  const t = await r.text(); let j; try { j = JSON.parse(t) } catch { j = t }
  return { status: r.status, body: j }
}

await login()
// fixed window: the hour that ended 2 hours ago, so ingestion lag cannot change the answer
const to = Math.floor(Date.now() / 1000 / 3600) * 3600 - 7200, from = to - 3600
const win = `event_time >= toDateTime(${from}, 'UTC') AND event_time < toDateTime(${to}, 'UTC')`
const DENIED = `(action IN ('deny','drop') OR startsWith(action,'reset') OR startsWith(action,'drop') OR startsWith(action,'block'))`
console.log(`Window ${new Date(from * 1000).toISOString()} → ${new Date(to * 1000).toISOString()}\n`)

const ov = (await api('/api/v4/overview', { compare: false, scope: { from, to } })).body.data.current
const [t] = await ch(`SELECT count() n, countIf(action='allow') a, countIf(${DENIED}) d, sum(bytes) b, uniqExact(src_ip) s, uniqExact(dst_ip) ds FROM \`network-logs\`.traffic_logs WHERE ${win}`)
check('traffic events', ov.traffic.events === t.n, `${ov.traffic.events} vs ${t.n}`)
check('allowed', ov.traffic.allowed === t.a, `${ov.traffic.allowed} vs ${t.a}`)
check('denied', ov.traffic.denied === t.d, `${ov.traffic.denied} vs ${t.d}`)
check('bytes', ov.traffic.bytes === t.b, `${ov.traffic.bytes} vs ${t.b}`)
check('unique src IPs', ov.traffic.src_ips === t.s, `${ov.traffic.src_ips} vs ${t.s}`)
check('unique dst IPs', ov.traffic.dst_ips === t.ds, `${ov.traffic.dst_ips} vs ${t.ds}`)
const [h] = await ch(`SELECT count() n, countIf(severity='critical') c, countIf(severity='high') h FROM \`network-logs\`.threat_logs WHERE ${win}`)
check('threat events / critical / high', ov.threat.events === h.n && ov.threat.critical === h.c && ov.threat.high === h.h, `${ov.threat.events}/${ov.threat.critical}/${ov.threat.high} vs ${h.n}/${h.c}/${h.h}`)

// time series sums equal the totals
const ts = (await api('/api/v4/timeseries', { kind: 'traffic', scope: { from, to } })).body.data.points
check('time series sums to total events', ts.reduce((a, p) => a + p.events, 0) === t.n)

// filtered count + pagination
const ev = (await api('/api/v4/events', { kind: 'traffic', pageSize: 50, withCount: true, scope: { from, to, filters: { outcome: 'denied', dst_port: 53 } } })).body.data
const [fc] = await ch(`SELECT count() n FROM \`network-logs\`.traffic_logs WHERE ${win} AND ${DENIED} AND dst_port = 53`)
check('filtered count (denied, port 53)', ev.total === fc.n, `${ev.total} vs ${fc.n}`)
const p0 = (await api('/api/v4/events', { kind: 'traffic', page: 0, pageSize: 50, scope: { from, to } })).body.data.rows
const p1 = (await api('/api/v4/events', { kind: 'traffic', page: 1, pageSize: 50, scope: { from, to } })).body.data.rows
const ids = new Set([...p0, ...p1].map((r) => `${r.sequence_number}|${r.serial_number}`))
check('pagination: two pages, 100 distinct rows', p0.length === 50 && p1.length === 50 && ids.size === 100)
const asc = (await api('/api/v4/events', { kind: 'traffic', pageSize: 5, sort: { field: 'bytes', dir: 'desc' }, scope: { from, to } })).body.data.rows.map((r) => r.bytes)
check('server-side sort by bytes desc', asc.every((v, i) => i === 0 || asc[i - 1] >= v), asc.join(','))

// top-N
const top = (await api('/api/v4/top', { kind: 'traffic', dim: 'dst_port', metric: 'events', limit: 3, scope: { from, to } })).body.data.rows
const dtop = await ch(`SELECT dst_port k, count() n FROM \`network-logs\`.traffic_logs WHERE ${win} GROUP BY k ORDER BY n DESC LIMIT 3`)
check('top destination ports', JSON.stringify(top.map((r) => [r.key, r.events])) === JSON.stringify(dtop.map((r) => [String(r.k), r.n])))

// time-zone interpretation: the API speaks UTC epoch seconds, the table stores DateTime('UTC')
const [mm] = await ch(`SELECT toUnixTimestamp(min(event_time)) a, toUnixTimestamp(max(event_time)) b FROM \`network-logs\`.traffic_logs WHERE ${win}`)
check('time zone: rows fall inside the requested epoch window', mm.a >= from && mm.b < to)

// ---- security probes ----
const anon = await api('/api/v4/overview', { scope: { from, to } }, { anon: true })
check('unauthenticated request is rejected (401)', anon.status === 401)
const nocsrf = await fetch(`${BASE}/api/v4/overview`, { method: 'POST', headers: { ...H, Cookie: cookie }, body: JSON.stringify({ scope: { from, to } }) })
check('missing CSRF token is rejected (403)', nocsrf.status === 403)
const xo = await fetch(`${BASE}/api/v4/overview`, { method: 'POST', headers: { ...H, Origin: 'https://evil.example', Cookie: cookie, 'X-CSRF-Token': csrf }, body: JSON.stringify({ scope: { from, to } }) })
check('cross-origin request is rejected (403)', xo.status === 403)
for (const [name, body] of [
  ['SQL in a value', { kind: 'traffic', scope: { from, to, filters: { src_ip: "1.1.1.1' OR 1=1 --" } } }],
  ['SQL in a field name', { kind: 'traffic', scope: { from, to, tree: { type: 'cond', field: 'src_ip; DROP TABLE x', op: '=', value: '1' } } }],
  ['SQL in an operator', { kind: 'traffic', scope: { from, to, tree: { type: 'cond', field: 'src_ip', op: '= 1 OR 1=1 --', value: '1' } } }],
  ['SQL in sort field', { kind: 'traffic', sort: { field: 'event_time; SELECT 1' }, scope: { from, to } }],
  ['SQL in dimension', { kind: 'traffic', dim: 'src_ip FROM system.users --', scope: { from, to } }],
]) {
  const path = name.includes('dimension') ? '/api/v4/top' : '/api/v4/events'
  const r = await api(path, body)
  check(`injection rejected: ${name}`, r.status === 400 && !/DB::Exception|Code: \d+/.test(JSON.stringify(r.body)), `status ${r.status}`)
}
const big = await api('/api/v4/events', { kind: 'traffic', scope: { from: from - 40 * 86400, to } })
check('time range over 31 days is rejected', big.status === 400)
const off = await api('/api/v4/events', { kind: 'traffic', page: 500, pageSize: 100, scope: { from, to } })
check('deep paging (offset > 10,000) is rejected', off.status === 400)
const empty = (await api('/api/v4/events', { kind: 'traffic', scope: { from, to, filters: { src_ip: '203.0.113.250' } } })).body.data
check('empty result is a normal empty page', empty.rows.length === 0 && empty.hasMore === false)
const na = (await api('/api/v4/events', { kind: 'traffic', scope: { from, to, filters: { severity: ['critical'] } } })).body.data
check('severity filter on traffic is reported as not applicable', na.applicable === false)
const priv = await api('/api/v4/ip', { ip: '10.0.0.1', scope: { from, to } })
check('private IP is classified internal, with no geolocation claim', priv.body.data.classification.internal === true && priv.body.data.location.city === null && priv.body.data.reputation.configured === false)
const bad = await api('/api/v4/ip', { ip: "1.1.1.1'; --", scope: { from, to } })
check('malformed IP rejected', bad.status === 400)

const failed = results.filter((x) => !x).length
console.log(`\n${results.length - failed}/${results.length} checks passed`)
process.exit(failed ? 1 : 0)
