import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async, Empty, ErrorBox, PageHead, Panel, Segmented, Tabs, Tag } from '@/ui'
import { RelGraph, Sankey, type GEdge, type GNode } from '@/charts'
import { useScoped } from '@/lib/queries'
import { post, type Reply } from '@/lib/api'
import { useGo, useScope } from '@/lib/scope'
import { fmtBytes, fmtInt } from '@/lib/format'

const DIMS: { id: string; label: string; traffic: boolean; threat: boolean; filter?: string }[] = [
  { id: 'src_country', label: 'Source country', traffic: true, threat: true, filter: 'scc' }, { id: 'src_zone', label: 'Source zone', traffic: true, threat: true, filter: 'zone' }, { id: 'src_ip', label: 'Source IP', traffic: true, threat: true, filter: 'src' },
  { id: 'firewall', label: 'Firewall', traffic: true, threat: true, filter: 'fw' }, { id: 'rule', label: 'Rule', traffic: true, threat: true, filter: 'rule' }, { id: 'action', label: 'Action', traffic: true, threat: true, filter: 'act' },
  { id: 'protocol', label: 'Protocol', traffic: true, threat: true, filter: 'proto' }, { id: 'application', label: 'Application', traffic: true, threat: true, filter: 'app' }, { id: 'dst_port', label: 'Destination port', traffic: true, threat: true, filter: 'dport' },
  { id: 'dst_ip', label: 'Destination IP', traffic: true, threat: true, filter: 'dst' }, { id: 'dst_zone', label: 'Destination zone', traffic: true, threat: true, filter: 'zone' }, { id: 'dst_country', label: 'Destination country', traffic: true, threat: true, filter: 'dcc' },
  { id: 'threat_category', label: 'Threat category', traffic: false, threat: true, filter: 'cat' }, { id: 'severity', label: 'Severity', traffic: false, threat: true, filter: 'sev' }, { id: 'threat_name', label: 'Threat name', traffic: false, threat: true, filter: 'thr' }, { id: 'app_category', label: 'App category', traffic: true, threat: true },
]
const NODE_OF: Record<string, string> = { src_ip: 'ip', dst_ip: 'ip', dst_port: 'port', application: 'application', rule: 'rule', src_country: 'country', dst_country: 'country', threat_name: 'threat' }

export default function Explorer() {
  const s = useScope(); const go = useGo()
  const [tab, setTab] = useState<'flow' | 'graph'>(s.sp.get('node') ? 'graph' : 'flow')
  return (
    <div className="page">
      <PageHead title="Connection Explorer" sub={<>Relationships between values that appear <b>in the same log line</b>. An edge means “logged together”; it does not show cause, direction of attack, or intent.</>} />
      <Tabs value={tab} onChange={setTab} items={[{ id: 'flow', label: 'Flow diagram' }, { id: 'graph', label: 'Relationship graph' }]} />
      {tab === 'flow' ? <Flow /> : <Graph />}
      {void s}{void go}
    </div>
  )
}

function Flow() {
  const go = useGo(); const nav = useNavigate()
  const [kind, setKind] = useState<'traffic' | 'threat'>('traffic'); const [metric, setMetric] = useState<'events' | 'bytes'>('events')
  const [dims, setDims] = useState(['src_country', 'rule', 'application', 'dst_ip']); const [limit, setLimit] = useState(150)
  const avail = DIMS.filter((d) => d[kind])
  const valid = dims.filter((d) => avail.some((a) => a.id === d))
  const q = useScoped<{ rows: { keys: string[]; events: number; bytes: number; denied: number }[]; dims: string[]; applicable: boolean; truncated: boolean }>('/api/v4/graph/flow', { kind, dims: valid, limit, metric }, { enabled: valid.length >= 2 })
  const [pick, setPick] = useState<{ dim: string; name: string } | null>(null)
  const setDim = (i: number, v: string) => setDims((c) => c.map((x, j) => (j === i ? v : x)))
  const swapKind = (k: 'traffic' | 'threat') => { setKind(k); setPick(null); setDims(k === 'traffic' ? ['src_country', 'rule', 'application', 'dst_ip'] : ['src_country', 'threat_category', 'severity', 'dst_ip']) }
  const info = DIMS.find((d) => d.id === pick?.dim)
  return (
    <div className="stack">
      <Panel>
        <div className="row wrap">
          <Segmented value={kind} onChange={swapKind} items={[{ id: 'traffic', label: 'Traffic' }, { id: 'threat', label: 'Threat' }]} />
          {dims.map((d, i) => <select key={i} className="select" value={d} onChange={(e) => setDim(i, e.target.value)} aria-label={`Layer ${i + 1}`}>{avail.map((a) => <option key={a.id} value={a.id} disabled={dims.includes(a.id) && a.id !== d}>{i + 1}. {a.label}</option>)}</select>)}
          {dims.length < 4 && <button className="btn sm" onClick={() => setDims((c) => [...c, avail.find((a) => !c.includes(a.id))?.id ?? c[0]])}>Add layer</button>}
          {dims.length > 2 && <button className="btn sm ghost" onClick={() => setDims((c) => c.slice(0, -1))}>Remove layer</button>}
          {kind === 'traffic' && <Segmented value={metric} onChange={setMetric} items={[{ id: 'events', label: 'Events' }, { id: 'bytes', label: 'Bytes' }]} />}
          <select className="select" value={limit} onChange={(e) => setLimit(Number(e.target.value))} aria-label="Detail">{[50, 100, 150, 250, 400].map((n) => <option key={n} value={n}>Top {n} paths</option>)}</select>
        </div>
      </Panel>
      <div className={pick ? 'grid g-side' : 'stack'}>
        <Panel title="Flow" sub="Width = events or bytes. Click a node to pivot." q={q}>
          <Async q={q} rows={8} minH={520} isEmpty={(d) => !d.rows.length} empty={<Empty title="No connections to draw" hint="Widen the time range or relax the filters in the scope bar." />}>
            {(d) => !d.applicable ? <div className="note">Current filters cannot match {kind} logs.</div> : <>
              <Sankey rows={d.rows} dims={valid.map((v) => avail.find((a) => a.id === v)?.label ?? v)} metric={metric} onNode={(i, name) => setPick({ dim: valid[i], name })} />
              {d.truncated && <div className="dim" style={{ fontSize: 11.5 }}>Showing the top {limit} paths; smaller paths are not drawn.</div>}</>}
          </Async>
        </Panel>
        {pick && <Panel title="Selected node" actions={<button className="btn sm ghost" onClick={() => setPick(null)}>Close</button>}>
          {(
            <div className="stack">
              <div><div className="dim" style={{ fontSize: 11 }}>{info?.label.toUpperCase()}</div><div style={{ wordBreak: 'break-all', fontSize: 15 }}>{pick.name}</div></div>
              {info?.filter && pick.name !== '(empty)' && !pick.name.startsWith('Internal') && <>
                <button className="btn" onClick={() => go(kind === 'traffic' ? '/live' : '/threats', { [info.filter!]: pick.dim === 'threat_name' ? pick.name.replace(/\(\d+\)\s*$/, '').trim() : pick.name }, { keepFilters: true })}>Open {kind} events</button>
                {kind === 'traffic' && <button className="btn" onClick={() => go('/threats', { [info.filter!]: pick.name }, { keepFilters: true })}>Open related threat events</button>}
              </>}
              {NODE_OF[pick.dim] && pick.name !== '(empty)' && !pick.name.startsWith('Internal') && <button className="btn" onClick={() => go('/explorer', {}, { keepFilters: true, extra: { node: `${NODE_OF[pick.dim]}:${pick.name}` } })}>Expand as relationship graph</button>}
              {NODE_OF[pick.dim] === 'ip' && <button className="btn" onClick={() => nav(`/ip/${encodeURIComponent(pick.name)}${location.search}`)}>IP intelligence</button>}
              <div className="note">Pivots filter on this single value and keep your current scope filters.</div>
            </div>)}
        </Panel>}
      </div>
    </div>
  )
}

function Graph() {
  const s = useScope(); const go = useGo(); const nav = useNavigate()
  const [start, setStart] = useState(s.sp.get('node') ?? '')
  const [type, setType] = useState(start.split(':')[0] || 'ip'); const [val, setVal] = useState(start.includes(':') ? start.slice(start.indexOf(':') + 1) : '')
  const [nodes, setNodes] = useState<GNode[]>([]); const [edges, setEdges] = useState<GEdge[]>([]); const [center, setCenter] = useState(''); const [sel, setSel] = useState<GNode | null>(null)
  const [err, setErr] = useState<unknown>(null); const [busy, setBusy] = useState(false)
  const fetchNode = useCallback(async (n: { type: string; value: string }, replace: boolean) => {
    setBusy(true); setErr(null)
    try {
      const r = await post<Reply<{ center: string; nodes: GNode[]; edges: GEdge[] }>>('/api/v4/graph/neighbors', { node: n, limit: 10, scope: { from: s.from, to: s.to, filters: s.filters } })
      const d = r.data
      setNodes((cur) => { const m = new Map((replace ? [] : cur).map((x) => [x.id, x])); for (const x of d.nodes) m.set(x.id, x); return [...m.values()] })
      setEdges((cur) => { const m = new Map((replace ? [] : cur).map((x) => [`${x.source}|${x.target}|${x.rel}`, x])); for (const x of d.edges) m.set(`${x.source}|${x.target}|${x.rel}`, x); return [...m.values()] })
      if (replace) { setCenter(d.center); setSel(d.nodes.find((x) => x.id === d.center) ?? null) }
    } catch (e) { setErr(e) } finally { setBusy(false) }
  }, [s.from, s.to, s.filters])
  useEffect(() => { if (start.includes(':')) void fetchNode({ type: start.split(':')[0], value: start.slice(start.indexOf(':') + 1) }, true) }, [start]) // eslint-disable-line react-hooks/exhaustive-deps
  const filterKey: Record<string, string> = { ip: 'ip', port: 'port', application: 'app', rule: 'rule', country: 'cc', threat: 'thr' }
  return (
    <div className="stack">
      <Panel>
        <form className="row wrap" onSubmit={(e) => { e.preventDefault(); if (val.trim()) { setStart(`${type}:${val.trim()}`) } }}>
          <select className="select" value={type} onChange={(e) => setType(e.target.value)} aria-label="Node type">{['ip', 'port', 'application', 'rule', 'country', 'threat'].map((t) => <option key={t}>{t}</option>)}</select>
          <input className="input" style={{ width: 300 }} placeholder={type === 'country' ? 'Country name (e.g. Russia)' : type === 'threat' ? 'Exact threat name' : 'Value'} value={val} onChange={(e) => setVal(e.target.value)} aria-label="Node value" />
          <button className="btn primary" disabled={!val.trim() || busy}>{busy ? 'Loading…' : 'Explore'}</button>
          <span className="dim">Click a node to expand one more level. Each level shows its 10 busiest relations.</span>
        </form>
      </Panel>
      <div className="grid g-side">
        <Panel title="Relationships" sub={nodes.length ? `${nodes.length} nodes · ${edges.length} links` : undefined}>
          {err ? <ErrorBox error={err} what="the relationships" /> : !nodes.length ? <Empty title="Choose a starting node" hint="Enter an IP, port, application, rule, country or threat name above, or use “Explore connections” from any entity menu." /> :
            <RelGraph nodes={nodes} edges={edges} center={center} onNode={(n) => { setSel(n); void fetchNode({ type: n.type, value: n.value }, false) }} />}
        </Panel>
        <Panel title="Selected node">
          {!sel ? <div className="dim">Click a node.</div> : <div className="stack">
            <div><div className="dim" style={{ fontSize: 11 }}>{sel.type.toUpperCase()}</div><div style={{ wordBreak: 'break-all', fontSize: 15 }}>{sel.value}</div></div>
            <button className="btn" onClick={() => go('/live', { [filterKey[sel.type] ?? 'q']: sel.value })}>Open traffic</button>
            <button className="btn" onClick={() => go('/threats', { [filterKey[sel.type] ?? 'q']: sel.type === 'threat' ? sel.value.replace(/\(\d+\)\s*$/, '').trim() : sel.value })}>Open threats</button>
            {sel.type === 'ip' && <button className="btn" onClick={() => nav(`/ip/${encodeURIComponent(sel.value)}${location.search}`)}>IP intelligence</button>}
            <button className="btn" onClick={() => void fetchNode({ type: sel.type, value: sel.value }, true)}>Re-centre here</button>
            <div className="note"><Tag kind="evidence">Observed</Tag> Links are counts of log lines that contain both values. Colour: red = threat link, amber = mostly denied.</div>
            <div className="dim" style={{ fontSize: 11.5 }}>Link widths use log scale. Edges: {edges.filter((e) => e.source === sel.id || e.target === sel.id).map((e) => `${e.rel} (${fmtInt(e.events)}${e.bytes ? ', ' + fmtBytes(e.bytes, 0) : ''})`).slice(0, 6).join('; ') || 'none'}.</div>
          </div>}
        </Panel>
      </div>
    </div>
  )
}
