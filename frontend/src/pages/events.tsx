// Shared pieces for every page that lists log events: column definitions, the click-to-open link, and the data hook.
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Columns3 } from 'lucide-react'
import { ActionBadge, DataTable, Pager, SevBadge, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useScoped } from '@/lib/queries'
import { fmtBytes, fmtFull, fmtInt, fmtTime } from '@/lib/format'

export type Kind = 'traffic' | 'threat'
export interface Loc { key: string; name: string; kind: string }
export type Row = Record<string, any> & { src_loc?: Loc; dst_loc?: Loc }

/** The identity of one log line: enough to fetch it again, and to correlate it. */
export const evParam = (kind: Kind, r: Row) => [kind[0], r.event_time, r.sequence_number ?? '', r.serial_number ?? '', r.session_id ?? '', r.src_ip ?? '', r.dst_ip ?? ''].join('~')
export function parseEv(s: string | null): { kind: Kind; event_time: number; sequence_number: string; serial_number: string; session_id: string; src_ip: string; dst_ip: string } | null {
  if (!s) return null
  const p = s.split('~'); if (p.length < 7) return null
  return { kind: p[0] === 't' ? 'traffic' : 'threat', event_time: Number(p[1]), sequence_number: p[2], serial_number: p[3], session_id: p[4], src_ip: p[5], dst_ip: p[6] }
}
export function useOpenEvent() {
  const [, setSp] = useSearchParams()
  return useCallback((kind: Kind, r: Row) => setSp((c) => { const n = new URLSearchParams(c); n.set('ev', evParam(kind, r)); return n }), [setSp])
}
export const threatLinkParams = (r: Row) => ({ time: String(r.event_time), seq: String(r.sequence_number ?? ''), serial: String(r.serial_number ?? ''), tsid: String(r.session_id ?? ''), tsrc: String(r.src_ip ?? ''), tdst: String(r.dst_ip ?? '') })

export const CountryCell = ({ loc, raw }: { loc?: Loc; raw?: string }) => {
  if (!loc) return raw ? <span>{raw}</span> : <span className="dim">Not available</span>
  if (loc.kind === 'internal') return <span className="dim" title={raw}>Internal</span>
  // India is green, every other country amber, so traffic to or from outside India stands out at a glance.
  if (loc.kind === 'country') return <span className={`cc ${loc.key === 'India' || loc.name === 'India' ? 'cc-in' : 'cc-out'}`} title={loc.key === 'India' || loc.name === 'India' ? 'India' : `${loc.name} (outside India)`}><Ent type="country" value={loc.key} label={loc.name} mono={false} /></span>
  if (loc.kind === 'unknown') return <span className="dim" title={`Firewall recorded: ${raw}`}>Unknown</span>
  return <span title="Not a country; shown as the firewall recorded it">{loc.name}</span>
}

export const ALL_COLS: Record<string, Col<Row> & { kinds?: Kind[] }> = {
  event_time: { key: 'event_time', header: 'Time', sort: 'event_time', render: (r) => <span className="num" title={fmtFull(r.event_time)}>{fmtTime(r.event_time)}</span> },
  severity: { key: 'severity', header: 'Severity', sort: 'severity', kinds: ['threat'], render: (r) => <SevBadge s={r.severity} /> },
  threat_name: { key: 'threat_name', header: 'Threat', sort: 'threat_name', kinds: ['threat'], render: (r) => <span title={r.threat_name}>{r.threat_name}</span> },
  threat_id: { key: 'threat_id', header: 'ID', sort: 'threat_id', kinds: ['threat'], r: true, render: (r) => r.threat_id || <span className="dim">—</span> },
  threat_category: { key: 'threat_category', header: 'Category', sort: 'threat_category', kinds: ['threat'], render: (r) => r.threat_category || <span className="dim">—</span> },
  src_ip: { key: 'src_ip', header: 'Source IP', sort: 'src_ip', render: (r) => <Ent type="ip" value={r.src_ip} /> },
  src_port: { key: 'src_port', header: 'Src port', sort: 'src_port', r: true, render: (r) => <span className="mono">{r.src_port}</span> },
  src_country: { key: 'src_country', header: 'Src country', sort: 'src_country', render: (r) => <CountryCell loc={r.src_loc} raw={r.src_country} /> },
  dst_ip: { key: 'dst_ip', header: 'Destination IP', sort: 'dst_ip', render: (r) => <Ent type="ip" value={r.dst_ip} /> },
  dst_port: { key: 'dst_port', header: 'Dst port', sort: 'dst_port', r: true, render: (r) => <Ent type="port" value={r.dst_port} /> },
  dst_country: { key: 'dst_country', header: 'Dst country', sort: 'dst_country', render: (r) => <CountryCell loc={r.dst_loc} raw={r.dst_country} /> },
  protocol: { key: 'protocol', header: 'Proto', sort: 'protocol', render: (r) => <Ent type="protocol" value={r.protocol} mono={false} /> },
  application: { key: 'application', header: 'Application', sort: 'application', render: (r) => <Ent type="application" value={r.application} mono={false} /> },
  action: { key: 'action', header: 'Action', sort: 'action', render: (r) => null },
  rule: { key: 'rule', header: 'Rule', sort: 'rule', render: (r) => <Ent type="rule" value={r.rule} mono={false} /> },
  bytes: { key: 'bytes', header: 'Bytes', sort: 'bytes', r: true, kinds: ['traffic'], render: (r) => <span title={`${fmtInt(r.bytes)} B`}>{fmtBytes(r.bytes)}</span> },
  bytes_sent: { key: 'bytes_sent', header: 'Sent', sort: 'bytes_sent', r: true, kinds: ['traffic'], render: (r) => fmtBytes(r.bytes_sent) },
  bytes_received: { key: 'bytes_received', header: 'Received', sort: 'bytes_received', r: true, kinds: ['traffic'], render: (r) => fmtBytes(r.bytes_received) },
  packets: { key: 'packets', header: 'Packets', sort: 'packets', r: true, kinds: ['traffic'], render: (r) => fmtInt(r.packets) },
  elapsed_sec: { key: 'elapsed_sec', header: 'Duration', sort: 'elapsed_sec', r: true, kinds: ['traffic'], render: (r) => `${fmtInt(r.elapsed_sec)} s` },
  src_zone: { key: 'src_zone', header: 'Src zone', sort: 'src_zone', render: (r) => r.src_zone ? <Ent type="zone" value={r.src_zone} mono={false} /> : <span className="dim">—</span> },
  dst_zone: { key: 'dst_zone', header: 'Dst zone', sort: 'dst_zone', render: (r) => r.dst_zone ? <Ent type="zone" value={r.dst_zone} mono={false} /> : <span className="dim">—</span> },
  in_interface: { key: 'in_interface', header: 'Ingress', sort: 'in_interface', render: (r) => r.in_interface || <span className="dim">—</span> },
  out_interface: { key: 'out_interface', header: 'Egress', sort: 'out_interface', render: (r) => r.out_interface || <span className="dim">—</span> },
  nat_src_ip: { key: 'nat_src_ip', header: 'NAT src', render: (r) => r.nat_src_ip && r.nat_src_ip !== '0.0.0.0' ? <span className="mono">{r.nat_src_ip}{r.nat_src_port ? `:${r.nat_src_port}` : ''}</span> : <span className="dim">—</span> },
  nat_dst_ip: { key: 'nat_dst_ip', header: 'NAT dst', render: (r) => r.nat_dst_ip && r.nat_dst_ip !== '0.0.0.0' ? <span className="mono">{r.nat_dst_ip}{r.nat_dst_port ? `:${r.nat_dst_port}` : ''}</span> : <span className="dim">—</span> },
  firewall: { key: 'firewall', header: 'Firewall', sort: 'firewall', render: (r) => <Ent type="firewall" value={r.firewall} mono={false} /> },
  session_id: { key: 'session_id', header: 'Session', sort: 'session_id', r: true, render: (r) => r.session_id ? <Ent type="session" value={r.session_id} /> : <span className="dim">—</span> },
  log_subtype: { key: 'log_subtype', header: 'Subtype', sort: 'log_subtype', render: (r) => r.log_subtype },
  session_end_reason: { key: 'session_end_reason', header: 'End reason', sort: 'session_end_reason', kinds: ['traffic'], render: (r) => r.session_end_reason || <span className="dim">—</span> },
  direction: { key: 'direction', header: 'Direction', sort: 'direction', kinds: ['threat'], render: (r) => r.direction || <span className="dim">—</span> },
  url_or_filename: { key: 'url_or_filename', header: 'URL / file', kinds: ['threat'], render: (r) => <span title={r.url_or_filename}>{r.url_or_filename || <span className="dim">—</span>}</span> },
  repeat_count: { key: 'repeat_count', header: 'Repeat', r: true, render: (r) => fmtInt(r.repeat_count) },
}
export const DEFAULT_COLS: Record<Kind, string[]> = {
  traffic: ['event_time', 'src_ip', 'src_country', 'dst_ip', 'dst_port', 'dst_country', 'protocol', 'application', 'action', 'rule', 'bytes', 'src_zone', 'dst_zone'],
  threat: ['event_time', 'severity', 'threat_name', 'threat_category', 'src_ip', 'src_country', 'dst_ip', 'dst_port', 'application', 'action', 'rule'],
}
export const AVAILABLE_COLS = (kind: Kind) => Object.entries(ALL_COLS).filter(([, c]) => !c.kinds || c.kinds.includes(kind)).map(([k, c]) => ({ id: k, label: String(c.header) }))

export function colsFor(kind: Kind, ids: string[]): Col<Row>[] {
  return ids.filter((id) => ALL_COLS[id] && (!ALL_COLS[id].kinds || ALL_COLS[id].kinds!.includes(kind))).map((id) => id === 'action' ? { ...ALL_COLS.action, render: (r: Row) => <ActionBadge a={r.action} kind={kind} /> } : ALL_COLS[id])
}

export function useColumnPrefs(kind: Kind) {
  const key = `ndr4.cols.${kind}`
  const [ids, setIds] = useState<string[]>(() => { try { const v = JSON.parse(localStorage.getItem(key) ?? 'null'); return Array.isArray(v) && v.length ? v : DEFAULT_COLS[kind] } catch { return DEFAULT_COLS[kind] } })
  const save = (n: string[]) => { setIds(n); try { localStorage.setItem(key, JSON.stringify(n)) } catch { /* ignore */ } }
  return [ids, save, () => save(DEFAULT_COLS[kind])] as const
}
export function ColumnMenu({ kind, ids, onChange, onReset }: { kind: Kind; ids: string[]; onChange: (ids: string[]) => void; onReset: () => void }) {
  const [open, setOpen] = useState(false); const ref = useRef<HTMLDivElement>(null)
  useEffect(() => { const h = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }; document.addEventListener('mousedown', h); return () => document.removeEventListener('mousedown', h) }, [])
  const all = AVAILABLE_COLS(kind)
  return (
    <div ref={ref} style={{ position: 'relative' }}>
      <button className="btn sm" onClick={() => setOpen((o) => !o)}><Columns3 size={13} />Columns</button>
      {open && <div className="pop" style={{ position: 'absolute', right: 0, top: 28, maxHeight: 360, overflow: 'auto', width: 220 }}>
        {all.map((c) => <label key={c.id} className="row" style={{ padding: '3px 8px', gap: 8, cursor: 'pointer' }}><input type="checkbox" checked={ids.includes(c.id)} onChange={(e) => onChange(e.target.checked ? [...ids, c.id] : ids.filter((x) => x !== c.id))} />{c.label}</label>)}
        <button onClick={onReset}>Reset to default</button>
      </div>}
    </div>
  )
}

export interface EventsReply { rows: Row[]; hasMore: boolean; columns: string[]; applicable: boolean; total: number | null; totalCapped: boolean; page: number; pageSize: number }
export function useEvents(kind: Kind, o: { page: number; pageSize: number; sort: { field: string; dir: 'asc' | 'desc' }; withCount?: boolean; refetchMs?: number | false; enabled?: boolean; exact?: boolean; columns?: string[]; filters?: Record<string, string | number | string[]> }) {
  return useScoped<EventsReply>('/api/v4/events', { kind, page: o.page, pageSize: o.pageSize, sort: o.sort, withCount: o.withCount ?? true, columns: o.columns }, { refetchMs: o.refetchMs, enabled: o.enabled, exact: o.exact, scopeOverride: o.filters ? { filters: o.filters } : undefined })
}

/** The standard event table: server-sorted, server-paged, click a row for the full record. */
export function EventTable({ kind, rows, loading, sort, onSort, page, pageSize, hasMore, total, capped, onPage, onSize, colIds, onRow, selected, maxHeight, empty, busy }: {
  kind: Kind; rows: Row[]; loading?: boolean; sort: { field: string; dir: 'asc' | 'desc' }; onSort: (f: string) => void; page: number; pageSize: number; hasMore: boolean; total?: number | null; capped?: boolean; onPage: (p: number) => void; onSize?: (n: number) => void; colIds: string[]; onRow: (r: Row) => void; selected?: string | null; maxHeight?: number | string; empty?: ReactNode; busy?: boolean
}) {
  return (
    <>
      <DataTable cols={colsFor(kind, colIds)} rows={rows} loading={loading} rowKey={(r, i) => evParam(kind, r) + i} onRow={onRow} selected={selected} sort={sort} onSort={onSort} dense maxHeight={maxHeight} empty={empty} />
      <Pager page={page} pageSize={pageSize} hasMore={hasMore} total={total} capped={capped} onPage={onPage} onSize={onSize} busy={busy} />
    </>
  )
}
