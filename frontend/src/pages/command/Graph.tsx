// Relationship graph: IP → Host → User → Application → Alert → Incident, drawn as fixed columns. Solid edges are CONFIRMED (both ends appear in one stored record);
// dashed edges are INFERRED (correlation or mapping). Hovering an edge says why it exists. Nothing is drawn that the backend did not return.
import { useState } from 'react'

export interface GraphData { nodes: { id: string; type: string; label: string }[]; edges: { from: string; to: string; basis: 'confirmed' | 'inferred'; why: string }[]; legend?: { confirmed: string; inferred: string } }
const COLS = ['ip', 'host', 'user', 'application', 'alert', 'incident']
const COLOR: Record<string, string> = { ip: 'var(--c1)', host: 'var(--c3)', user: 'var(--c5)', application: 'var(--c4)', alert: 'var(--sev-critical)', incident: 'var(--c7)' }
const W = 150, GAP = 34, ROW = 30, PAD = 12

export function Graph({ data, onIp }: { data: GraphData; onIp?: (ip: string) => void }) {
  const [hover, setHover] = useState<string | null>(null)
  if (!data.nodes.length) return <span className="dim">No relationships are supported by the telemetry for this selection.</span>
  const cols = COLS.filter((c) => data.nodes.some((n) => n.type === c))
  const pos = new Map<string, { x: number; y: number }>()
  let height = 60
  cols.forEach((c, ci) => { const ns = data.nodes.filter((n) => n.type === c).slice(0, 14); height = Math.max(height, ns.length * ROW + PAD * 2); ns.forEach((n, i) => pos.set(n.id, { x: PAD + ci * (W + GAP), y: PAD + i * ROW + ROW / 2 })) })
  const width = PAD * 2 + cols.length * W + (cols.length - 1) * GAP
  const label = (s: string) => (s.length > 21 ? `${s.slice(0, 20)}…` : s)
  return (
    <div className="graph">
      <div className="scroll"><svg width={width} height={height} role="img" aria-label="Relationship graph">
        {data.edges.map((e, i) => {
          const a = pos.get(e.from), b = pos.get(e.to); if (!a || !b) return null
          const x1 = a.x + (a.x < b.x ? W : 0), x2 = b.x + (a.x < b.x ? 0 : W), mx = (x1 + x2) / 2
          const id = `${e.from}>${e.to}`
          return <path key={i} d={`M${x1},${a.y} C${mx},${a.y} ${mx},${b.y} ${x2},${b.y}`} fill="none" stroke={hover === id ? 'var(--accent)' : 'var(--text-3)'} strokeWidth={hover === id ? 2 : 1.2} strokeDasharray={e.basis === 'inferred' ? '5 4' : undefined} opacity={0.85} onMouseEnter={() => setHover(id)} onMouseLeave={() => setHover(null)}><title>{`${e.basis.toUpperCase()}: ${e.why}`}</title></path>
        })}
        {data.nodes.map((n) => {
          const p = pos.get(n.id); if (!p) return null
          const clickable = n.type === 'ip' && onIp
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y - 11})`} style={{ cursor: clickable ? 'pointer' : 'default' }} onClick={() => clickable && onIp!(n.label)}>
              <rect width={W} height={22} rx={4} fill="var(--s2)" stroke={COLOR[n.type]} strokeWidth={1.2} />
              <text x={8} y={15} fontSize={11.5} fill="var(--text)" className={n.type === 'ip' ? 'mono' : undefined}>{label(n.label)}<title>{`${n.type}: ${n.label}`}</title></text>
            </g>
          )
        })}
      </svg></div>
      <div className="row wrap dim" style={{ gap: 14, marginTop: 6 }}>
        {cols.map((c) => <span key={c}><i className="dotk" style={{ background: COLOR[c] }} />{c}</span>)}
        <span><svg width="26" height="8"><line x1="0" y1="4" x2="26" y2="4" stroke="var(--text-3)" strokeWidth="1.5" /></svg> confirmed</span>
        <span><svg width="26" height="8"><line x1="0" y1="4" x2="26" y2="4" stroke="var(--text-3)" strokeWidth="1.5" strokeDasharray="5 4" /></svg> inferred</span>
      </div>
      {data.legend && <p className="dim" style={{ margin: '4px 0 0' }}>Confirmed: {data.legend.confirmed} Inferred: {data.legend.inferred}</p>}
    </div>
  )
}
