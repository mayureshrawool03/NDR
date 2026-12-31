// Threat Hunting: structured AND/OR queries over both log types. The browser never sends SQL. It sends a tree of
// {field, operator, value} nodes; fields and operators are whitelisted and values are bound parameters.
import { audit } from '../auth/audit.ts'
import { ApiError } from '../ch.ts'
import { Trace, num } from './common.ts'
import { events, scopeOf, type H } from './explore.ts'
import { FIELDS, FIELD, OPERATORS, kindsOf, type TreeNode } from './model.ts'

const countNodes = (n?: TreeNode): number => (!n ? 0 : 1 + (n.children ?? []).reduce((a, c) => a + countNodes(c), 0))
const fieldsUsed = (n: TreeNode | undefined, acc = new Set<string>()): Set<string> => { if (n?.field) acc.add(n.field); for (const c of n?.children ?? []) fieldsUsed(c, acc); return acc }

export const hunt: H = async (b, ctx) => {
  const s = scopeOf(b)
  const kinds = kindsOf(b.kinds ?? b.kind)
  const t0 = Date.now()
  const nodes = countNodes(s.tree)
  const tr = new Trace(ctx)
  const settled = await Promise.allSettled(kinds.map((kind) => events({ ...b, kind, withCount: true }, ctx).then((r) => ({ kind, r }))))
  const results: Record<string, unknown> = {}
  const queries = []
  let failed = 0
  for (let i = 0; i < settled.length; i++) {
    const kind = kinds[i], x = settled[i]
    if (x.status === 'fulfilled') { results[kind] = x.value.r.data; queries.push(...x.value.r.meta.queries) }
    else { failed++; const e = x.reason as ApiError; results[kind] = { error: { kind: e.kind ?? 'internal', message: e.message }, rows: [], total: 0 } }
  }
  if (failed === kinds.length) {
    const first = (settled[0] as PromiseRejectedResult).reason
    throw first instanceof ApiError ? first : new ApiError('internal', String(first?.message ?? first), 500)
  }
  const ms = Date.now() - t0
  // Searches are sensitive: record who ran what shape of query (fields and time range, never the values) in the audit trail.
  audit({ type: 'HUNT_EXECUTED', loginId: ctx.user, meta: { kinds: kinds.join(','), from: s.from, to: s.to, nodes, fields: [...fieldsUsed(s.tree)].slice(0, 12).join(','), ms } }).catch((e) => console.warn('audit failed:', (e as Error).message))
  tr.queries.push(...queries)
  return tr.reply({ results, duration_ms: ms, kinds, nodes, total: Object.values(results).reduce<number>((a, r: any) => a + num(r?.total), 0) })
}

/** Field catalogue for the query builder: what can be filtered in each log type, and which operators exist. */
export const huntFields: H = async (_b, ctx) => {
  const tr = new Trace(ctx)
  return tr.reply({
    operators: OPERATORS,
    fields: FIELDS.filter((f) => f.id !== 'raw_message').map((f) => ({ id: f.id, label: f.label, group: f.group, type: f.type, traffic: !!f.traffic, threat: !!f.threat })),
    notes: ['A condition on a field that a log type does not have never matches in that log type.', 'Regex uses RE2 syntax (max 300 chars). Lists accept up to 500 values. Queries are limited to 6 nesting levels and 60 nodes.'],
  })
}
void FIELD
