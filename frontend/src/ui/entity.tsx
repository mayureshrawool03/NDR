// Clickable entities (IPs, ports, applications, rules, countries, threats). Clicking opens a small pivot menu: the same few
// investigative moves everywhere, so an analyst never has to remember where a pivot lives.
import { useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { Copy, Crosshair, Filter, Globe2, Search, ShieldAlert, Waypoints, Network } from 'lucide-react'
import { copy } from '@/lib/format'
import { useGo } from '@/lib/scope'

export type EntType = 'ip' | 'port' | 'application' | 'rule' | 'country' | 'threat' | 'protocol' | 'firewall' | 'zone' | 'session'
interface Open { x: number; y: number; type: EntType; value: string; extra?: Record<string, string | number> }
let cur: Open | null = null
const subs = new Set<() => void>()
const set = (o: Open | null) => { cur = o; subs.forEach((f) => f()) }

export function Ent({ type, value, label, mono, extra, children }: { type: EntType; value: string | number | null | undefined; label?: ReactNode; mono?: boolean; extra?: Record<string, string | number>; children?: ReactNode }) {
  if (value === null || value === undefined || value === '' || value === '0.0.0.0') return <span className="dim">Not available</span>
  const v = String(value)
  return (
    <button className={`ent ${mono ?? (type === 'ip' || type === 'port' || type === 'session') ? 'mono' : ''}`} onClick={(e) => { e.stopPropagation(); const r = (e.currentTarget as HTMLElement).getBoundingClientRect(); set({ x: Math.min(r.left, window.innerWidth - 330), y: Math.min(r.bottom + 4, window.innerHeight - 300), type, value: v, extra }) }}>
      {children ?? label ?? v}
    </button>
  )
}

const FIELD_FOR: Partial<Record<EntType, Record<string, string>>> = {
  ip: { either: 'ip', src: 'src', dst: 'dst' },
  port: { either: 'port', dst: 'dport', src: 'sport' },
  application: { either: 'app' }, rule: { either: 'rule' }, protocol: { either: 'proto' }, firewall: { either: 'fw' }, zone: { either: 'zone' },
  country: { either: 'cc', src: 'scc', dst: 'dcc' }, threat: { either: 'thr' }, session: { either: 'sid' },
}

export function EntityMenuHost() {
  const o = useSyncExternalStore((f) => { subs.add(f); return () => { subs.delete(f) } }, () => cur)
  const go = useGo()
  const nav = useNavigate()
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!o) return
    const close = (e: Event) => { if (!ref.current?.contains(e.target as Node)) set(null) }
    const esc = (e: KeyboardEvent) => e.key === 'Escape' && set(null)
    document.addEventListener('mousedown', close); document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', esc) }
  }, [o])
  if (!o) return null
  const f = FIELD_FOR[o.type] ?? {}
  const show = (path: string, key: string) => { set(null); go(path, { [key]: o.type === 'threat' && f.either === 'thr' ? o.value.replace(/\(\d+\)\s*$/, '').trim() : o.value }) }
  const add = (key: string) => { set(null); go(location.pathname, { [key]: o.value }, { keepFilters: true }) }
  const Item = ({ icon, children, onClick }: { icon: ReactNode; children: ReactNode; onClick: () => void }) => <button onClick={onClick}>{icon}{children}</button>
  return (
    <div className="pop" ref={ref} style={{ left: o.x, top: o.y }} role="menu">
      <div className="hd">{o.type}: {o.value}</div>
      {o.type === 'ip' && <Item icon={<Crosshair size={14} />} onClick={() => { set(null); nav(`/ip/${encodeURIComponent(o.value)}${location.search}`) }}>Open IP intelligence</Item>}
      {o.type === 'country' && <Item icon={<Globe2 size={14} />} onClick={() => { set(null); go('/map', { sel: o.value }) }}>Open on the map</Item>}
      {o.type === 'threat' && o.extra?.time != null && <Item icon={<ShieldAlert size={14} />} onClick={() => { set(null); nav(`/threats/detail?${new URLSearchParams(Object.entries(o.extra!).map(([k, v]) => [k, String(v)]))}`) }}>Open threat investigation</Item>}
      <Item icon={<Waypoints size={14} />} onClick={() => show('/live', f.either)}>Show traffic with this {o.type === 'ip' ? 'IP (src or dst)' : o.type}</Item>
      <Item icon={<ShieldAlert size={14} />} onClick={() => show('/threats', f.either)}>Show threats with this {o.type === 'ip' ? 'IP' : o.type}</Item>
      {o.type === 'ip' && <><Item icon={<Search size={14} />} onClick={() => show('/live', 'src')}>Traffic where it is the source</Item><Item icon={<Search size={14} />} onClick={() => show('/live', 'dst')}>Traffic where it is the destination</Item></>}
      {o.type === 'port' && <Item icon={<Search size={14} />} onClick={() => show('/live', 'dport')}>Traffic to this destination port</Item>}
      {o.type === 'country' && <><Item icon={<Search size={14} />} onClick={() => show('/live', 'scc')}>Traffic from this country</Item><Item icon={<Search size={14} />} onClick={() => show('/live', 'dcc')}>Traffic to this country</Item></>}
      <Item icon={<Network size={14} />} onClick={() => { set(null); go('/explorer', { [f.either]: o.value }, { extra: { node: `${o.type === 'session' ? 'ip' : o.type}:${o.value}` } }) }}>Explore connections</Item>
      <Item icon={<Filter size={14} />} onClick={() => add(f.either)}>Add to current filters</Item>
      <Item icon={<Copy size={14} />} onClick={() => { copy(o.value); set(null) }}>Copy value</Item>
    </div>
  )
}

export function useDebounced<T>(v: T, ms = 300): T {
  const [x, setX] = useState(v)
  useEffect(() => { const t = setTimeout(() => setX(v), ms); return () => clearTimeout(t) }, [v, ms])
  return x
}
