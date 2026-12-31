import { useMemo, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { Download, Play, Plus, Trash2 } from 'lucide-react'
import { Async, Empty, ErrorBox, PageHead, Panel, Segmented, Tabs, Tag } from '@/ui'
import { useApi, useGet } from '@/lib/queries'
import { downloadCsv, post, type Reply } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useScope } from '@/lib/scope'
import { fmtFull, fmtInt } from '@/lib/format'
import { ColumnMenu, EventTable, threatLinkParams, useColumnPrefs, useOpenEvent, type EventsReply, type Kind, type Row } from './events'
import { SavedSearches } from './saved'

interface FieldInfo { id: string; label: string; group: string; type: string; traffic: boolean; threat: boolean }
interface Catalog { operators: string[]; fields: FieldInfo[]; notes: string[] }
interface Cond { id: string; type: 'cond'; field: string; op: string; value: string }
interface Group { id: string; type: 'group'; op2: 'AND' | 'OR'; not?: boolean; children: Node[] }
type Node = Cond | Group
let nid = 0
const mkCond = (field = 'src_ip', op = '=', value = ''): Cond => ({ id: `n${++nid}`, type: 'cond', field, op, value })
const mkGroup = (children: Node[] = [], op2: 'AND' | 'OR' = 'AND'): Group => ({ id: `n${++nid}`, type: 'group', op2, children })
const OP_LABEL: Record<string, string> = { '=': 'equals', '!=': 'not equals', '>': '>', '>=': '≥', '<': '<', '<=': '≤', in: 'is one of', not_in: 'is not one of', contains: 'contains', not_contains: 'does not contain', starts: 'starts with', regex: 'matches regex', exists: 'is present', not_exists: 'is empty' }

function strip(n: Node): any {
  if (n.type === 'cond') {
    const list = n.op === 'in' || n.op === 'not_in'
    return { type: 'cond', field: n.field, op: n.op, value: list ? n.value.split(/[,\n]/).map((x) => x.trim()).filter(Boolean) : n.value }
  }
  return { type: 'group', op2: n.op2, not: n.not || undefined, children: n.children.map(strip) }
}
const reid = (n: any): Node => (n.type === 'cond' ? { ...mkCond(n.field, n.op, Array.isArray(n.value) ? n.value.join(', ') : String(n.value ?? '')) } : { ...mkGroup((n.children ?? []).map(reid), n.op2), not: n.not })
const countConds = (n: Node): number => (n.type === 'cond' ? 1 : n.children.reduce((a, c) => a + countConds(c), 0))

const TEMPLATES: { id: string; label: string; ask?: string; build: (v: string) => { kinds: 'traffic' | 'threat' | 'both'; tree: Group } }[] = [
  { id: 'ip', label: 'All traffic and threats for an IP', ask: 'IP address or CIDR', build: (v) => ({ kinds: 'both', tree: mkGroup([mkGroup([mkCond('src_ip', '=', v), mkCond('dst_ip', '=', v)], 'OR')]) }) },
  { id: 'dstthreat', label: 'Threats against a destination', ask: 'Destination IP', build: (v) => ({ kinds: 'threat', tree: mkGroup([mkCond('dst_ip', '=', v)]) }) },
  { id: 'country', label: 'Traffic from a country', ask: 'Location text (e.g. Russian)', build: (v) => ({ kinds: 'both', tree: mkGroup([mkCond('src_country', 'contains', v)]) }) },
  { id: 'denied', label: 'Repeated denied connections from a source', ask: 'Source IP', build: (v) => ({ kinds: 'traffic', tree: mkGroup([mkCond('src_ip', '=', v), mkCond('action', '!=', 'allow')]) }) },
  { id: 'bulk', label: 'Large transfers to external destinations', ask: 'Minimum bytes (e.g. 100000000)', build: (v) => ({ kinds: 'traffic', tree: mkGroup([mkCond('bytes', '>=', v || '100000000'), mkCond('dst_zone', '=', 'WAN')]) }) },
  { id: 'sig', label: 'All events for a threat signature', ask: 'Threat ID', build: (v) => ({ kinds: 'threat', tree: mkGroup([mkCond('threat_id', '=', v)]) }) },
]

export default function Hunt() {
  const s = useScope(); const { can } = useAuth(); const nav = useNavigate(); const open = useOpenEvent(); const [sp] = useSearchParams()
  const cat = useGet<Catalog>('/api/v4/hunt/fields', { stale: 600_000 })
  const initIp = sp.get('ip')
  const [kinds, setKinds] = useState<'both' | 'traffic' | 'threat'>(initIp ? 'both' : 'both')
  const [tree, setTree] = useState<Group>(() => (initIp ? mkGroup([mkGroup([mkCond('src_ip', '=', initIp), mkCond('dst_ip', '=', initIp)], 'OR')]) : mkGroup([mkCond('src_ip', '=', '')])))
  const [res, setRes] = useState<{ results: Record<string, (EventsReply & { error?: { kind: string; message: string } }) | undefined>; duration_ms: number; nodes: number; queries: Reply<unknown>['meta'] } | null>(null)
  const [pages, setPages] = useState<Record<string, number>>({ traffic: 0, threat: 0 })
  const [tab, setTab] = useState<Kind>('traffic'); const [pageSize] = useState(50)
  const [tcols, setTcols, resetT] = useColumnPrefs('traffic'); const [hcols, setHcols, resetH] = useColumnPrefs('threat')
  const [sqlOpen, setSqlOpen] = useState(false)
  const fields = cat.data?.data.fields ?? []

  const execute = useMutation({
    mutationFn: async (a: { kinds: ('traffic' | 'threat')[]; pages: Record<string, number> }) => {
      const scope = { from: s.from, to: s.to, tree: strip(tree) }
      const out: any = { results: {}, duration_ms: 0, queries: { queries: [], sql_visible: false } }
      for (const k of a.kinds) {
        const r = await post<Reply<any>>('/api/v4/hunt', { kinds: [k], scope, page: a.pages[k] ?? 0, pageSize, sort: { field: 'event_time', dir: 'desc' } })
        out.results[k] = r.data.results[k]; out.duration_ms += r.data.duration_ms; out.nodes = r.data.nodes
        out.queries.queries.push(...r.meta.queries); out.queries.sql_visible = r.meta.sql_visible
      }
      return out
    },
    onSuccess: (o, a) => setRes((cur) => ({ ...(cur ?? { results: {} }), ...o, results: { ...(cur?.results ?? {}), ...o.results } })),
  })
  const run = (p = { traffic: 0, threat: 0 }) => { setPages(p); const ks: ('traffic' | 'threat')[] = kinds === 'both' ? ['traffic', 'threat'] : [kinds]; setTab(ks[0]); execute.mutate({ kinds: ks, pages: p }) }
  const loadPage = (k: Kind, p: number) => { const np = { ...pages, [k]: p }; setPages(np); execute.mutate({ kinds: [k], pages: np }) }
  const conds = countConds(tree)
  const [tpl, setTpl] = useState(''); const [tplVal, setTplVal] = useState('')
  const applyTpl = () => { const t = TEMPLATES.find((x) => x.id === tpl); if (!t) return; const b = t.build(tplVal.trim()); setKinds(b.kinds); setTree(b.tree) }
  const [exportErr, setExportErr] = useState<string | null>(null)

  return (
    <div className="page">
      <PageHead title="Threat Hunting" sub="Build a query over traffic and threat logs. The browser sends a structured filter, never SQL; field names and operators are validated by the server and values are bound parameters. Filters in the scope bar are not applied here; the time range is." actions={<>
        <SavedSearches page="hunt" tree={strip(tree)} kinds={kinds} onLoad={(sv: any) => { if (sv.tree) { setTree(reid(sv.tree) as Group); setKinds((sv.kinds as typeof kinds) ?? 'both') } }} />
        <button className="btn primary" onClick={() => run()} disabled={execute.isPending || !conds}><Play size={14} />{execute.isPending ? 'Running…' : 'Run query'}</button></>} />
      <div className="grid g-side" style={{ marginBottom: 12 }}>
        <Panel title="Query" sub={<>Time range: {fmtFull(s.from)} → {fmtFull(s.to)} · {conds} condition{conds === 1 ? '' : 's'}</>} actions={<Segmented value={kinds} onChange={setKinds} items={[{ id: 'both', label: 'Traffic + threat' }, { id: 'traffic', label: 'Traffic' }, { id: 'threat', label: 'Threat' }]} />}>
          <Async q={cat as any} rows={3} what="the field list">{() => <GroupEditor g={tree} fields={fields} kinds={kinds} root onChange={setTree} onRemove={() => undefined} />}</Async>
          {cat.data && <div className="dim" style={{ marginTop: 8, fontSize: 11.5 }}>{cat.data.data.notes.join(' ')}</div>}
        </Panel>
        <Panel title="Investigation pivots" sub="Fill the builder from a template, then adjust">
          <div className="stack" style={{ gap: 8 }}>
            <select className="select" value={tpl} onChange={(e) => { setTpl(e.target.value); setTplVal('') }} aria-label="Pivot template"><option value="">Choose a pivot…</option>{TEMPLATES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}</select>
            {tpl && <input className="input" placeholder={TEMPLATES.find((t) => t.id === tpl)?.ask} value={tplVal} onChange={(e) => setTplVal(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && applyTpl()} />}
            <button className="btn" disabled={!tpl || (!tplVal.trim() && tpl !== 'bulk')} onClick={applyTpl}>Fill query builder</button>
            <div className="dim" style={{ fontSize: 11.5 }}>Limits: 31-day range, 6 nesting levels, 60 nodes, 10,000 rows of paging. Every hunt is recorded in the audit log (fields and time range, not values).</div>
          </div>
        </Panel>
      </div>

      {execute.isError && <Panel><ErrorBox error={execute.error} what="the query" onRetry={() => run(pages as any)} /></Panel>}
      {!res && !execute.isPending && !execute.isError && <Panel><Empty title="No query has been run" hint="Adjust the conditions above and choose Run query." /></Panel>}
      {execute.isPending && !res && <Panel><div className="skel" style={{ height: 90 }} /></Panel>}
      {res && (
        <Panel title="Results" sub={<><b>{fmtInt(Object.values(res.results).reduce((a, r) => a + (r?.total ?? 0), 0))}</b> matches{Object.values(res.results).some((r) => r?.totalCapped) ? ' (capped)' : ''} · executed in <b>{res.duration_ms} ms</b></>} flush
          actions={<>{res.queries.sql_visible && <button className="btn sm ghost" onClick={() => setSqlOpen((o) => !o)}>{sqlOpen ? 'Hide' : 'Show'} SQL</button>}{can('evidence.export') && <ExportHunt tree={tree} kind={tab} from={s.from} to={s.to} err={setExportErr} />}<ColumnMenu kind={tab} ids={tab === 'traffic' ? tcols : hcols} onChange={tab === 'traffic' ? setTcols : setHcols} onReset={tab === 'traffic' ? resetT : resetH} /></>}>
          {exportErr && <div className="note warn" style={{ margin: 8 }}>{exportErr}</div>}
          {sqlOpen && <div className="stack" style={{ padding: 12 }}>{res.queries.queries.map((q, i) => <div key={i}><div className="dim" style={{ fontSize: 11 }}>{q.label} · {q.ms} ms</div>{q.sql && <div className="sqlbox">{q.sql}</div>}</div>)}</div>}
          <div style={{ padding: '0 12px' }}><Tabs value={tab} onChange={setTab} items={(['traffic', 'threat'] as Kind[]).filter((k) => res.results[k]).map((k) => ({ id: k, label: k === 'traffic' ? 'Traffic' : 'Threat', count: res.results[k]?.error ? 'error' : `${res.results[k]?.totalCapped ? '≥' : ''}${fmtInt(res.results[k]?.total)}` }))} /></div>
          {(() => { const r = res.results[tab]; if (!r) return null
            if (r.error) return <ErrorBox error={r.error} what={`${tab} results`} />
            if (!r.applicable) return <div style={{ padding: 12 }} className="note">Your conditions require fields this log type does not have, so it cannot match anything.</div>
            return <EventTable kind={tab} rows={r.rows} sort={{ field: 'event_time', dir: 'desc' }} onSort={() => undefined} page={pages[tab] ?? 0} pageSize={pageSize} hasMore={r.hasMore} total={r.total} capped={r.totalCapped} onPage={(p) => loadPage(tab, p)} busy={execute.isPending} colIds={tab === 'traffic' ? tcols : hcols}
              onRow={(row: Row) => (tab === 'threat' ? nav(`/threats/detail?${new URLSearchParams(threatLinkParams(row))}`) : open('traffic', row))} maxHeight={520} empty={<Empty title="No matching events" hint="Loosen a condition or widen the time range." />} /> })()}
        </Panel>
      )}
      {void useApi}{void Tag}{void useRef}{void useMemo}
    </div>
  )
}

function ExportHunt({ tree, kind, from, to, err }: { tree: Group; kind: Kind; from: number; to: number; err: (m: string | null) => void }) {
  const [busy, setBusy] = useState(false)
  return <button className="btn sm" disabled={busy} title="Exports the current query (up to 10,000 rows). Exports are logged." onClick={async () => { setBusy(true); err(null); try { await downloadCsv('/api/v4/export', { kind, scope: { from, to, tree: strip(tree) }, max: 10_000 }, `hunt-${kind}.csv`) } catch (e) { err((e as Error).message) } finally { setBusy(false) } }}><Download size={13} />CSV</button>
}

function GroupEditor({ g, fields, kinds, root, onChange, onRemove }: { g: Group; fields: FieldInfo[]; kinds: string; root?: boolean; onChange: (g: Group) => void; onRemove: () => void }) {
  const set = (i: number, n: Node) => onChange({ ...g, children: g.children.map((c, j) => (j === i ? n : c)) })
  const del = (i: number) => onChange({ ...g, children: g.children.filter((_, j) => j !== i) })
  return (
    <div className="qb-group">
      <div className="row wrap" style={{ gap: 6 }}>
        <Segmented value={g.op2} onChange={(v) => onChange({ ...g, op2: v })} items={[{ id: 'AND', label: 'AND', title: 'All conditions must match' }, { id: 'OR', label: 'OR', title: 'Any condition may match' }]} />
        <label className="row" style={{ gap: 4 }}><input type="checkbox" checked={!!g.not} onChange={(e) => onChange({ ...g, not: e.target.checked })} />NOT</label>
        <div className="grow" />
        <button className="btn sm" onClick={() => onChange({ ...g, children: [...g.children, mkCond()] })}><Plus size={12} />Condition</button>
        <button className="btn sm" onClick={() => onChange({ ...g, children: [...g.children, mkGroup([mkCond()])] })}><Plus size={12} />Group</button>
        {!root && <button className="btn sm ghost icon" onClick={onRemove} aria-label="Remove group"><Trash2 size={13} /></button>}
      </div>
      {g.children.map((c, i) => c.type === 'group'
        ? <GroupEditor key={c.id} g={c} fields={fields} kinds={kinds} onChange={(n) => set(i, n)} onRemove={() => del(i)} />
        : <CondEditor key={c.id} c={c} fields={fields} kinds={kinds} onChange={(n) => set(i, n)} onRemove={() => del(i)} />)}
      {!g.children.length && <div className="dim">Empty group: add a condition.</div>}
    </div>
  )
}

function CondEditor({ c, fields, kinds, onChange, onRemove }: { c: Cond; fields: FieldInfo[]; kinds: string; onChange: (c: Cond) => void; onRemove: () => void }) {
  const f = fields.find((x) => x.id === c.field)
  const groups = useMemo(() => { const m = new Map<string, FieldInfo[]>(); for (const x of fields) { const a = m.get(x.group) ?? []; a.push(x); m.set(x.group, a) } return [...m] }, [fields])
  const noVal = c.op === 'exists' || c.op === 'not_exists'
  const only = f && ((kinds === 'traffic' && !f.traffic) || (kinds === 'threat' && !f.threat))
  const numeric = f && (f.type === 'int' || f.type === 'time')
  const ops = Object.keys(OP_LABEL).filter((o) => numeric || !['>', '>=', '<', '<='].includes(o))
  return (
    <div className="row wrap" style={{ gap: 6 }}>
      <select className="select" value={c.field} onChange={(e) => onChange({ ...c, field: e.target.value })} aria-label="Field" style={{ minWidth: 170 }}>{groups.map(([g, fs]) => <optgroup key={g} label={g}>{fs.map((x) => <option key={x.id} value={x.id}>{x.label}{x.traffic && x.threat ? '' : x.traffic ? ' (traffic only)' : ' (threat only)'}</option>)}</optgroup>)}</select>
      <select className="select" value={c.op} onChange={(e) => onChange({ ...c, op: e.target.value })} aria-label="Operator">{ops.map((o) => <option key={o} value={o}>{OP_LABEL[o]}</option>)}</select>
      {!noVal && <input className="input grow" style={{ minWidth: 160 }} value={c.value} placeholder={c.op === 'in' || c.op === 'not_in' ? 'value1, value2, …' : f?.type === 'ip' ? 'IP, CIDR (10.0.0.0/8) or prefix*' : f?.type === 'time' ? 'epoch seconds' : 'value'} onChange={(e) => onChange({ ...c, value: e.target.value })} aria-label="Value" />}
      {only && <span className="dim" title="This condition cannot match in the selected log type">⚠ n/a in {kinds}</span>}
      <button className="btn sm ghost icon" onClick={onRemove} aria-label="Remove condition"><Trash2 size={13} /></button>
    </div>
  )
}
