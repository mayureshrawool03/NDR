import { useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Copy, ExternalLink, ShieldAlert } from 'lucide-react'
import { Async, Drawer, Tabs, Tag, SevBadge, ActionBadge } from '@/ui'
import { Ent, type EntType } from '@/ui/entity'
import { useApi } from '@/lib/queries'
import { copy, fmtBytes, fmtInt, NA } from '@/lib/format'
import { parseEv, threatLinkParams, type Kind } from './events'

interface Field { id: string; label: string; group: string; value: unknown; column: string }
interface Detail { kind: Kind; fields: Field[]; other: Record<string, unknown>; ambiguous: boolean }

const ENT: Record<string, EntType> = { src_ip: 'ip', dst_ip: 'ip', nat_src_ip: 'ip', nat_dst_ip: 'ip', dst_port: 'port', src_port: 'port', nat_src_port: 'port', nat_dst_port: 'port', application: 'application', rule: 'rule', protocol: 'protocol', firewall: 'firewall', src_zone: 'zone', dst_zone: 'zone', session_id: 'session', threat_name: 'threat' }
const COUNTRY = new Set(['src_country', 'dst_country'])

/** Slide-over with every field of one log line: normalised name, source column, value, pivots, and the raw message. */
export function EventDrawer() {
  const [sp, setSp] = useSearchParams(); const nav = useNavigate()
  const ev = useMemo(() => parseEv(sp.get('ev')), [sp])
  const close = () => setSp((c) => { const n = new URLSearchParams(c); n.delete('ev'); return n }, { replace: true })
  const [tab, setTab] = useState<'fields' | 'raw'>('fields')
  const q = useApi<Detail>('/api/v4/event', ev ? { kind: ev.kind, event_time: ev.event_time, sequence_number: ev.sequence_number, serial_number: ev.serial_number, session_id: ev.session_id || undefined, src_ip: ev.src_ip, dst_ip: ev.dst_ip } : {}, { enabled: !!ev, stale: 600_000 })
  if (!ev) return null
  const f = (id: string) => q.data?.data.fields.find((x) => x.id === id)?.value as any
  const groups = new Map<string, Field[]>()
  for (const x of q.data?.data.fields ?? []) if (x.id !== 'raw_message') { const g = groups.get(x.group) ?? []; g.push(x); groups.set(x.group, g) }
  const raw = f('raw_message') as string | undefined
  const nameOf = (x: Field) => x.id
  return (
    <Drawer onClose={close} title={<div className="row wrap" style={{ gap: 8 }}><b>{ev.kind === 'threat' ? 'Threat event' : 'Traffic event'}</b>{ev.kind === 'threat' && <SevBadge s={f('severity')} />}<ActionBadge a={f('action')} kind={ev.kind} /><span className="dim mono">{ev.src_ip} → {ev.dst_ip}</span></div>}
      actions={ev.kind === 'threat' ? <button className="btn sm" onClick={() => { close(); nav(`/threats/detail?${new URLSearchParams(threatLinkParams({ event_time: ev.event_time, sequence_number: ev.sequence_number, serial_number: ev.serial_number, session_id: ev.session_id, src_ip: ev.src_ip, dst_ip: ev.dst_ip }))}`) }}><ShieldAlert size={13} />Investigate</button> : undefined}>
      <Tabs value={tab} onChange={setTab} items={[{ id: 'fields', label: 'Fields' }, { id: 'raw', label: 'Raw log' }]} />
      <Async q={q} what="this event" rows={12}>{(d) => (
        tab === 'raw' ? (
          <div className="stack">
            <div className="note">Raw message exactly as stored in ClickHouse (<code>raw_message</code>). It is shown as text only. Unparsed values may appear here even when a parsed column is empty.</div>
            <div className="row"><button className="btn sm" onClick={() => copy(raw ?? '')}><Copy size={13} />Copy</button></div>
            <div className="raw">{raw || NA}</div>
          </div>
        ) : (
          <div className="stack" style={{ gap: 18 }}>
            {d.ambiguous && <div className="note warn">More than one stored line matches this identity; the first is shown.</div>}
            <Related d={d} ev={ev} />
            {[...groups.entries()].map(([g, fields]) => (
              <section key={g}><h4 className="dim" style={{ fontSize: 11, letterSpacing: '.08em', textTransform: 'uppercase', marginBottom: 4 }}>{g}</h4>
                <div className="kv">{fields.map((x) => (<div key={x.id} style={{ display: 'contents' }}><div className="k">{x.label}</div><div className="v">{renderValue(x, ev.kind, f)}<span className="col" title={`Normalised field ${nameOf(x)} ← column ${x.column}`}>{x.id}{x.column !== x.id ? ` ← ${x.column}` : ''}</span></div></div>))}</div></section>
            ))}
            {Object.keys(d.other).filter((k) => k !== 'raw_message').length > 0 && <section><h4 className="dim" style={{ fontSize: 11, letterSpacing: '.08em', textTransform: 'uppercase', marginBottom: 4 }}>Other stored columns</h4>
              <div className="kv">{Object.entries(d.other).map(([k, v]) => <div key={k} style={{ display: 'contents' }}><div className="k mono">{k}</div><div className="v">{Array.isArray(v) ? v.join(', ') || NA : v === '' || v == null ? NA : String(v)}</div></div>)}</div></section>}
          </div>
        )
      )}</Async>
    </Drawer>
  )
}

function renderValue(x: Field, kind: Kind, f: (id: string) => any) {
  const v = x.value
  if (v === '' || v == null || v === '0.0.0.0') return <span className="dim">{NA}</span>
  if (COUNTRY.has(x.id)) return <Ent type="country" value={String(v)} mono={false} />
  if (x.id === 'severity') return <SevBadge s={String(v)} />
  if (x.id === 'action') return <ActionBadge a={String(v)} kind={kind} />
  if (['bytes', 'bytes_sent', 'bytes_received'].includes(x.id)) return <span>{fmtBytes(v)} <span className="dim">({fmtInt(v)} B)</span></span>
  if (x.id === 'threat_name') return <Ent type="threat" value={String(v)} mono={false} />
  const t = ENT[x.id]
  if (t && (x.id !== 'session_id' || Number(v))) return <Ent type={t} value={String(v)} />
  return <span className={typeof v === 'number' ? 'num' : ''}>{String(v)}</span>
}

/** Links that open related searches for this event. */
function Related({ d, ev }: { d: Detail; ev: NonNullable<ReturnType<typeof parseEv>> }) {
  const nav = useNavigate(); const [sp] = useSearchParams()
  const get = (id: string) => d.fields.find((x) => x.id === id)?.value as any
  const base = () => { const n = new URLSearchParams(); for (const k of ['r', 'from', 'to']) if (sp.get(k)) n.set(k, sp.get(k)!); return n }
  const to = (path: string, kv: Record<string, string | number>) => { const n = base(); for (const [k, v] of Object.entries(kv)) n.set(k, String(v)); nav(`${path}?${n}`) }
  const links: [string, () => void][] = [
    [`Traffic from ${ev.src_ip}`, () => to('/live', { src: ev.src_ip })], [`Traffic to ${ev.dst_ip}`, () => to('/live', { dst: ev.dst_ip })],
    [`Threats involving ${ev.src_ip}`, () => to('/threats', { ip: ev.src_ip })], ['IP intelligence: source', () => nav(`/ip/${ev.src_ip}?${base()}`)], ['IP intelligence: destination', () => nav(`/ip/${ev.dst_ip}?${base()}`)],
  ]
  if (get('dst_port')) links.push([`Traffic to port ${get('dst_port')}`, () => to('/live', { dport: get('dst_port') })])
  if (get('session_id') && Number(get('session_id'))) links.push([`Session ${get('session_id')}`, () => to(ev.kind === 'threat' ? '/live' : '/threats', { sid: get('session_id') })])
  if (ev.kind === 'threat' && get('threat_id')) links.push([`Signature ${get('threat_id')}`, () => to('/threats', { tid: get('threat_id') })])
  return <section><h4 className="dim" style={{ fontSize: 11, letterSpacing: '.08em', textTransform: 'uppercase', marginBottom: 6 }}>Related searches <Tag kind="evidence">Exact field matches</Tag></h4><div className="row wrap">{links.map(([l, fn]) => <button key={l} className="btn sm" onClick={fn}><ExternalLink size={12} />{l}</button>)}</div></section>
}
