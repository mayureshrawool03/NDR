// Attack timeline: an activity histogram (with first / last activity marked) above a vertical event list. Click an event to open its stored log fields.
import { useState } from 'react'
import { EChart, TOOLTIP } from '@/charts/EChart'
import { fmtAxis, fmtFull, fmtInt } from '@/lib/format'
import { actionKind } from './parts'

interface TL { t: number; kind: string; title: string; detail?: string; severity?: string; action?: string; ref?: Record<string, any> }
const KINDS: Record<string, { label: string; color: string }> = {
  first_detection: { label: 'First detection', color: 'var(--sev-critical)' }, detection: { label: 'Detection', color: 'var(--sev-high)' }, firewall: { label: 'Firewall action', color: 'var(--allow)' },
  authentication: { label: 'Authentication service', color: 'var(--c5)' }, peak: { label: 'Peak activity', color: 'var(--sev-medium)' }, last_activity: { label: 'Last observed activity', color: 'var(--text-2)' },
  analyst: { label: 'Analyst', color: 'var(--accent)' }, resolution: { label: 'Resolution', color: 'var(--ok)' }, reopened: { label: 'Reopened', color: 'var(--sev-high)' },
}
const HIDDEN = new Set(['ingested', 'source', 't'])

export function ActivityChart({ histogram, first, last }: { histogram: { interval_sec: number; buckets: { t: number; n: number; allowed: number }[] }; first: number; last: number }) {
  if (!histogram.buckets.length) return <span className="dim">No matching log records were found in this window, so no activity curve can be drawn.</span>
  const span = (histogram.buckets.at(-1)!.t - histogram.buckets[0].t) || 1
  return (
    <EChart height={200} ariaLabel="Events over time for this alert" deps={[histogram, first, last]} build={(t) => ({
      grid: { left: 40, right: 12, top: 14, bottom: 22 }, tooltip: { ...TOOLTIP(t), trigger: 'axis', formatter: (p: any) => `${fmtFull(p[0].value[0] / 1000)}<br/>${fmtInt(p[0].value[1])} events` },
      xAxis: { type: 'time', axisLabel: { color: t.text3, hideOverlap: true, formatter: (v: number) => fmtAxis(v, span) }, axisLine: { lineStyle: { color: t.line } } },
      yAxis: { type: 'value', minInterval: 1, axisLabel: { color: t.text3 }, splitLine: { lineStyle: { color: t.line } } },
      series: [{ type: 'bar', barMaxWidth: 14, itemStyle: { color: t.sev.high }, data: histogram.buckets.map((b) => [b.t * 1000, b.n]),
        markLine: { symbol: 'none', silent: true, label: { color: t.text2, fontSize: 10 }, lineStyle: { type: 'dashed', color: t.text3 }, data: [{ xAxis: first * 1000, label: { formatter: 'first' } }, { xAxis: last * 1000, label: { formatter: 'last' } }] } }],
    })} />
  )
}

export function EventTimeline({ events }: { events: TL[] }) {
  const [off, setOff] = useState<Set<string>>(new Set()), [open, setOpen] = useState<number | null>(null)
  const present = [...new Set(events.map((e) => e.kind))]
  const shown = events.filter((e) => !off.has(e.kind))
  return (
    <div>
      <div className="row wrap" style={{ gap: 6, marginBottom: 8 }}>
        {present.map((k) => <button key={k} className={`btn sm ${off.has(k) ? '' : 'on'}`} onClick={() => setOff((s) => { const n = new Set(s); n.has(k) ? n.delete(k) : n.add(k); return n })} aria-pressed={!off.has(k)}><i className="dotk" style={{ background: KINDS[k]?.color }} />{KINDS[k]?.label ?? k}</button>)}
      </div>
      <ol className="vtl">
        {shown.map((e, i) => {
          const k = KINDS[e.kind] ?? { label: e.kind, color: 'var(--text-3)' }, has = !!e.ref && e.ref.source
          return (
            <li key={`${e.t}-${i}`} className={open === i ? 'open' : ''}>
              <i className="pt" style={{ background: k.color }} />
              <button className="ev" onClick={() => has && setOpen(open === i ? null : i)} disabled={!has} aria-expanded={open === i}>
                <span className="num t">{fmtFull(e.t)}</span>
                <b>{e.title}</b>
                {e.action && <span className={`badge ${e.action === 'allowed' ? 'allow' : e.action === 'alert-only' ? 'neutral' : 'deny'}`}>{e.action}</span>}
                {e.severity && <span className={`badge ${e.severity}`}>{e.severity}</span>}
                <span className="dim">{e.detail}</span>
              </button>
              {open === i && e.ref && <dl className="log">{Object.entries(e.ref).filter(([key, v]) => !HIDDEN.has(key) && v !== '' && v != null && v !== 0).map(([key, v]) => <div key={key}><dt>{key.replace(/_/g, ' ')}</dt><dd className="mono">{key === 'action' ? `${v} (${actionKind(String(v))})` : String(v)}</dd></div>)}<div><dt>log source</dt><dd className="mono">firewall {String(e.ref.source)} log</dd></div>{e.ref.ingested ? <div><dt>ingested</dt><dd className="mono">{fmtFull(Number(e.ref.ingested))}</dd></div> : null}</dl>}
            </li>
          )
        })}
      </ol>
      {!shown.length && <span className="dim">No events match the selected types.</span>}
    </div>
  )
}
