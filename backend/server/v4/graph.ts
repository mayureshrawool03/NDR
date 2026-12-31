// Connection Explorer. Two views, both built only from fields that appear together in the same log line:
//   flow      - layered Sankey: which values of dimension A co-occur with which values of dimension B (and C)
//   neighbors - one-level expansion around a node (IP, port, application, rule, country, threat signature)
// An edge means "these two values were logged together". It says nothing about cause or intent.
import { ApiError } from '../ch.ts'
import { Trace, num } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { ensureLocationIndex } from './geoApi.ts'
import { classifyLocation, rawFor } from './geo.ts'
import { DENIED, FIELD, T_ENFORCED, TABLE, clamp, colOf, compile, kindsOf, q, type Kind } from './model.ts'

const FLOW_DIMS = ['src_country', 'src_zone', 'src_ip', 'firewall', 'rule', 'action', 'protocol', 'application', 'dst_port', 'dst_ip', 'dst_zone', 'dst_country', 'threat_category', 'severity', 'threat_name', 'app_category']

export const graphFlow: H = async (b, ctx) => {
  await ensureLocationIndex()
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const kind = kindsOf(b.kind)[0]
  const dims: string[] = (Array.isArray(b.dims) ? b.dims : []).map(String)
  if (dims.length < 2 || dims.length > 4) throw new ApiError('bad_request', 'Pick 2 to 4 dimensions', 400)
  if (new Set(dims).size !== dims.length) throw new ApiError('bad_request', 'Dimensions must be different', 400)
  for (const d of dims) if (!FLOW_DIMS.includes(d) || !colOf(d, kind)) throw new ApiError('bad_request', `"${d}" is not available for ${kind} logs`, 400)
  const limit = clamp(b.limit, 20, 400, 150)
  const c = compile(kind, s)
  if (c.impossible) return tr.reply({ dims, rows: [], applicable: false })
  const cols = dims.map((d, i) => { const col = colOf(d, kind)!; return FIELD[d].type === 'int' ? `toString(${q(col)}) AS d${i}` : `${q(col)} AS d${i}` })
  const metric = kind === 'traffic' ? (b.metric === 'bytes' ? 'sum(bytes)' : 'count()') : 'count()'
  const r = await tr.q(`flow ${dims.join(' > ')}`, `
    SELECT ${cols.join(', ')}, count() AS events${kind === 'traffic' ? ', sum(bytes) AS bytes, countIf(' + DENIED + ') AS denied' : ', countIf(' + T_ENFORCED + ') AS enforced'}
    FROM ${TABLE[kind]} ${c.where} GROUP BY ${dims.map((_, i) => `d${i}`).join(', ')} ORDER BY ${metric} DESC LIMIT ${limit}`, c.params)
  // merge raw location variants into one country before the browser builds links
  const isCountry = dims.map((d) => d === 'src_country' || d === 'dst_country')
  const merged = new Map<string, any>()
  for (const row of r.rows) {
    const keys = dims.map((_, i) => (isCountry[i] ? classifyLocation(row[`d${i}`]).name : String(row[`d${i}`] || '(empty)')))
    const k = keys.join('\u0000')
    const cur = merged.get(k)
    if (cur) { cur.events += num(row.events); cur.bytes += num(row.bytes); cur.denied += num(row.denied); cur.enforced += num(row.enforced) }
    else merged.set(k, { keys, events: num(row.events), bytes: num(row.bytes), denied: num(row.denied), enforced: num(row.enforced) })
  }
  return tr.reply({ dims, kind, rows: [...merged.values()], applicable: true, truncated: r.rows.length >= limit })
}

// ---------------------------------------------------------------- neighbours
type NodeType = 'ip' | 'port' | 'application' | 'rule' | 'country' | 'threat'
type P = { str: (x: string) => string }
interface Spec { rel: string; kind: Kind; cond: (p: P) => string; group: string; groupType: NodeType; direction: 'out' | 'in' }

function specsFor(type: NodeType, raws: string[], v: string): Spec[] {
  const eq = (col: string) => (p: P) => `${col} = ${p.str(v)}`
  const port = (p: P) => `dst_port = toUInt64OrZero(${p.str(v)})`
  const either = (p: P) => { const x = p.str(v); return `(src_ip = ${x} OR dst_ip = ${x})` }
  const inList = (col: string) => (p: P) => `${col} IN (${(raws.length ? raws : [v]).slice(0, 200).map((r) => p.str(r)).join(',')})`
  switch (type) {
    case 'ip': return [
      { rel: 'connects to', kind: 'traffic', cond: eq('src_ip'), group: 'dst_ip', groupType: 'ip', direction: 'out' },
      { rel: 'receives from', kind: 'traffic', cond: eq('dst_ip'), group: 'src_ip', groupType: 'ip', direction: 'in' },
      { rel: 'on port', kind: 'traffic', cond: either, group: 'toString(dst_port)', groupType: 'port', direction: 'out' },
      { rel: 'application', kind: 'traffic', cond: either, group: 'application', groupType: 'application', direction: 'out' },
      { rel: 'matched rule', kind: 'traffic', cond: either, group: 'rule_name', groupType: 'rule', direction: 'out' },
      { rel: 'threat as source', kind: 'threat', cond: eq('src_ip'), group: 'threat_name', groupType: 'threat', direction: 'out' },
      { rel: 'threat as target', kind: 'threat', cond: eq('dst_ip'), group: 'threat_name', groupType: 'threat', direction: 'in' },
    ]
    case 'port': return [
      { rel: 'from', kind: 'traffic', cond: port, group: 'src_ip', groupType: 'ip', direction: 'in' },
      { rel: 'to', kind: 'traffic', cond: port, group: 'dst_ip', groupType: 'ip', direction: 'out' },
      { rel: 'application', kind: 'traffic', cond: port, group: 'application', groupType: 'application', direction: 'out' },
      { rel: 'threat', kind: 'threat', cond: port, group: 'threat_name', groupType: 'threat', direction: 'out' },
    ]
    case 'application': return [
      { rel: 'used by', kind: 'traffic', cond: eq('application'), group: 'src_ip', groupType: 'ip', direction: 'in' },
      { rel: 'reaches', kind: 'traffic', cond: eq('application'), group: 'dst_ip', groupType: 'ip', direction: 'out' },
      { rel: 'on port', kind: 'traffic', cond: eq('application'), group: 'toString(dst_port)', groupType: 'port', direction: 'out' },
      { rel: 'matched rule', kind: 'traffic', cond: eq('application'), group: 'rule_name', groupType: 'rule', direction: 'out' },
    ]
    case 'rule': return [
      { rel: 'sources', kind: 'traffic', cond: eq('rule_name'), group: 'src_ip', groupType: 'ip', direction: 'in' },
      { rel: 'destinations', kind: 'traffic', cond: eq('rule_name'), group: 'dst_ip', groupType: 'ip', direction: 'out' },
      { rel: 'application', kind: 'traffic', cond: eq('rule_name'), group: 'application', groupType: 'application', direction: 'out' },
      { rel: 'threat', kind: 'threat', cond: eq('rule_name'), group: 'threat_name', groupType: 'threat', direction: 'out' },
    ]
    case 'country': return [
      { rel: 'source addresses', kind: 'traffic', cond: inList('src_location'), group: 'src_ip', groupType: 'ip', direction: 'in' },
      { rel: 'destination addresses', kind: 'traffic', cond: inList('dst_location'), group: 'dst_ip', groupType: 'ip', direction: 'out' },
      { rel: 'threat', kind: 'threat', cond: inList('src_location'), group: 'threat_name', groupType: 'threat', direction: 'out' },
    ]
    case 'threat': return [
      { rel: 'from', kind: 'threat', cond: eq('threat_name'), group: 'src_ip', groupType: 'ip', direction: 'in' },
      { rel: 'against', kind: 'threat', cond: eq('threat_name'), group: 'dst_ip', groupType: 'ip', direction: 'out' },
      { rel: 'on port', kind: 'threat', cond: eq('threat_name'), group: 'toString(dst_port)', groupType: 'port', direction: 'out' },
    ]
  }
}

export const graphNeighbors: H = async (b, ctx) => {
  await ensureLocationIndex()
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const type = String(b.node?.type) as NodeType
  const value = String(b.node?.value ?? '').slice(0, 200)
  if (!['ip', 'port', 'application', 'rule', 'country', 'threat'].includes(type) || !value) throw new ApiError('bad_request', 'node.type and node.value are required', 400)
  const per = clamp(b.limit, 3, 25, 10)
  const specs = specsFor(type, type === 'country' ? rawFor(value) : [], value)
  const jobs = await Promise.all(specs.map(async (spec, i) => {
    // the page's own filters apply too, so the graph stays consistent with the list the analyst came from
    const c = compile(spec.kind, s, [], `s${i}_`)
    const where = `${c.where} AND ${spec.cond(c.p)} AND ${spec.group} != ''`
    const sql = spec.kind === 'traffic'
      ? `SELECT ${spec.group} AS key, count() AS events, sum(bytes) AS bytes, countIf(${DENIED}) AS denied FROM ${TABLE.traffic} ${where} GROUP BY key ORDER BY events DESC LIMIT ${per}`
      : `SELECT ${spec.group} AS key, count() AS events, 0 AS bytes, 0 AS denied FROM ${TABLE.threat} ${where} GROUP BY key ORDER BY events DESC LIMIT ${per}`
    const r = await tr.q(`neighbors: ${spec.rel}`, sql, c.params)
    return { spec, rows: r.rows }
  }))
  const id = (t: string, v: string) => `${t}:${v}`
  const center = id(type, value)
  const nodes = new Map<string, { id: string; type: string; value: string; label: string }>([[center, { id: center, type, value, label: value }]])
  const edges: { source: string; target: string; rel: string; events: number; bytes: number; denied: number; kind: Kind }[] = []
  for (const { spec, rows } of jobs) {
    for (const r of rows) {
      const key = String(r.key)
      const nid = id(spec.groupType, key)
      if (!nodes.has(nid)) nodes.set(nid, { id: nid, type: spec.groupType, value: key, label: key })
      edges.push({ source: spec.direction === 'out' ? center : nid, target: spec.direction === 'out' ? nid : center, rel: spec.rel, events: num(r.events), bytes: num(r.bytes), denied: num(r.denied), kind: spec.kind })
    }
  }
  return tr.reply({ center, nodes: [...nodes.values()], edges })
}
