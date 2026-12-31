// Data layer for the Security Alerts & Incident Command Center. Shapes mirror ndr-backend/server/v4/command.ts.
// The browser only formats: lifecycle, ranking and correlation are decided by the backend.
import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useApi } from './queries'
import { post } from './api'
import { useScope } from './scope'

export type Sev = 'critical' | 'high' | 'medium' | 'low'
export type Activity = 'ACTIVE' | 'STOPPED' | 'UNKNOWN'
export type State = 'ACTIVE' | 'STOPPED' | 'RESOLVED' | 'UNDER_INVESTIGATION' | 'REOPENED' | 'UNKNOWN'

export interface Life {
  activity: Activity; state: State; workflow: string; inactivity_suspected: boolean
  started_at: number; last_activity_at: number; ended_at: number | null; duration_sec: number; since_last_event_sec: number; reason: string; notice: string | null
}
export interface Row {
  id: string; source: 'ml' | 'ti'; ref: string; name: string; category: string; severity: Sev; severity_raw: string
  risk: number | null; priority: number; priority_basis: string[]
  workflow: string; reopened: boolean; assignee: string | null; status_raw: string
  src_ip: string | null; dst_ip: string | null; src_host: string | null; dst_host: string | null
  user: string | null; application: string | null; dst_port: number | null; protocol: string | null; direction: string | null
  technique: string | null; mitre: { id: string; name: string; confidence?: string }[]
  first_seen: number; last_seen: number; events: number; assets: number; target_criticality: string | null
  outcome: string | null; indicator: string | null; resolved_at: number | null; investigation_id: string | null
  life: Life
  telemetry?: { actions: { action: string; n: number }[]; users: string[]; applications: string[]; ports: number[]; last_event_received: number | null; events: number } | null
}
export interface CardData { total: number; previous: number | null; active: number; resolved: number; unknown: number; spark: number[]; note?: string }
export interface Overview {
  as_of: number; window: { from: number; to: number }; truncated: boolean
  config: { active_window_sec: number; telemetry_stale_sec: number }
  telemetry: { newest_traffic: number | null; newest_threat: number | null; newest: number | null; age_sec: number | null; fresh: boolean | null; error: string | null }
  cards: Record<'critical' | 'high' | 'medium' | 'low' | 'active' | 'resolved', CardData>
  top10: { sort: string; total_open_critical: number; rows: Row[] }
  active_attacks: Row[]; recent_activity: Row[]; resolved_history: Row[]
  trends: { interval_sec: number; buckets: { t: number; critical: number; high: number; medium: number; low: number }[] }
  top_targets: { key: string; ip?: string; host?: string; alerts: number; active: number; critical: number; max_risk: number }[]
  top_sources: { key: string; host?: string; alerts: number; active: number; critical: number; max_risk: number }[]
  top_applications: { application: string; events: number }[]
  notes: string[]
}
export interface ListData { rows: Row[]; total: number; page: number; page_size: number; truncated: boolean; by_state: Record<string, number>; by_activity: Record<string, number> }
export interface PipelineStatus {
  now: number; thresholds: { active_window_sec: number; telemetry_stale_sec: number }
  telemetry: { newest: number | null; newest_traffic: number | null; newest_threat: number | null; age_sec: number | null; fresh: boolean | null; error: string | null }
  ingestion: { consumers: { table: string; last_poll: number | null; last_commit: number | null; error: string | null; healthy: boolean }[]; error: string | null; ok: boolean | null }
  alert_engine: { heartbeat_at: number | null; age_sec: number | null; ok: boolean | null; open_issues: { key: string; title: string; severity: string; opened_at: number }[] }
  correlation: { last_update_at: number | null; age_sec: number | null }
}

export const SEVS: Sev[] = ['critical', 'high', 'medium', 'low']
export const SEV_LABEL: Record<Sev, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }
export const STATE_LABEL: Record<State, string> = { ACTIVE: 'ACTIVE', STOPPED: 'STOPPED', RESOLVED: 'RESOLVED', UNDER_INVESTIGATION: 'UNDER INVESTIGATION', REOPENED: 'REOPENED', UNKNOWN: 'UNKNOWN' }
export const SORTS = [
  { id: 'priority', label: 'Priority (composite)' }, { id: 'risk', label: 'Highest risk score' }, { id: 'recent', label: 'Most recent' },
  { id: 'longest', label: 'Longest-running attack' }, { id: 'events', label: 'Highest number of events' }, { id: 'assets', label: 'Most affected assets' },
] as const

/** Seconds as "47 min 23 s" style text. Never rounds up. */
export function durText(sec: number | null | undefined): string {
  if (sec == null || !Number.isFinite(sec)) return 'Not available'
  const s = Math.max(0, Math.floor(sec)), d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60), r = s % 60
  const p = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`
  return d ? `${p(d, 'day')} ${p(h, 'hour')}` : h ? `${p(h, 'hour')} ${p(m, 'minute')}` : m ? `${p(m, 'minute')} ${p(r, 'second')}` : p(r, 'second')
}
export const shortDur = (sec: number) => { const s = Math.max(0, Math.floor(sec)); return s >= 86400 ? `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h` : s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s` }

// ---- one shared 1 s clock so every visible duration advances together without re-fetching ----
let tick = Math.floor(Date.now() / 1000)
const subs = new Set<() => void>()
let timer: ReturnType<typeof setInterval> | null = null
const sub = (f: () => void) => { subs.add(f); if (!timer) timer = setInterval(() => { if (document.hidden) return; tick = Math.floor(Date.now() / 1000); subs.forEach((g) => g()) }, 1000); return () => { subs.delete(f); if (!subs.size && timer) { clearInterval(timer); timer = null } } }
export const useClock = () => useSyncExternalStore(sub, () => tick)

/**
 * Live view of a row between refreshes. Only an ACTIVE, still-open row keeps its duration running; any other state stops at the last observed event.
 * Elapsed time is measured on the browser clock from the moment the data arrived, so clock skew with the server cannot distort it.
 */
export function liveDuration(r: Row, now: number, fetchedAtMs: number): { duration: number; since: number } {
  const elapsed = Math.max(0, now - Math.floor(fetchedAtMs / 1000))
  return { duration: r.life.activity === 'ACTIVE' && r.life.state !== 'RESOLVED' ? r.life.duration_sec + elapsed : r.life.duration_sec, since: r.life.since_last_event_sec + elapsed }
}

// ---- hooks ----
export function useCommand<T>(path: string, extra: Record<string, unknown> = {}, opts: { enabled?: boolean; refetchMs?: number | false } = {}) {
  const { scope } = useScope()
  return useApi<T>(`/api/v4/command/${path}`, { ...extra, scope: { from: scope.from, to: scope.to, filters: {} } }, { stale: 5_000, refetchMs: opts.refetchMs ?? false, enabled: opts.enabled })
}

export interface LiveState { connected: boolean; lastTickAt: number | null; lastRowsAt: number | null; newRows: number }
/**
 * Server-sent events from the existing /api/stream. A tick that reports new rows refreshes every command query once (debounced), so the page updates without a manual refresh.
 * If the stream is down the page falls back to a visible 30 s poll and says so. No data is ever synthesised here.
 */
export function useLive(enabled = true): LiveState {
  const qc = useQueryClient()
  const [st, setSt] = useState<LiveState>({ connected: false, lastTickAt: null, lastRowsAt: null, newRows: 0 })
  const pending = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(() => {
    if (!enabled) return
    const refresh = () => { if (pending.current) return; pending.current = setTimeout(() => { pending.current = null; void qc.invalidateQueries({ predicate: (q) => String(q.queryKey[1] ?? '').startsWith('/api/v4/command/') }) }, 1500) }
    let es: EventSource | null = null
    try {
      es = new EventSource('/api/stream')
      es.addEventListener('hello', () => setSt((s) => ({ ...s, connected: true })))
      es.addEventListener('tick', (e) => {
        try {
          const t = JSON.parse((e as MessageEvent).data), rows = Number(t.newRows ?? 0) + Number(t.newThreatRows ?? 0)
          setSt((s) => ({ connected: !t.error, lastTickAt: Date.now(), lastRowsAt: rows > 0 ? Date.now() : s.lastRowsAt, newRows: rows > 0 ? s.newRows + rows : s.newRows }))
          if (rows > 0 && !document.hidden) refresh()
        } catch { /* ignore a malformed frame */ }
      })
      es.onerror = () => setSt((s) => ({ ...s, connected: false }))
    } catch { setSt((s) => ({ ...s, connected: false })) }
    const slow = setInterval(() => { if (!document.hidden) refresh() }, 30_000)
    return () => { es?.close(); clearInterval(slow); if (pending.current) clearTimeout(pending.current) }
  }, [enabled, qc])
  return st
}

// ---- export ----
const csvCell = (v: unknown) => { const s = v == null ? '' : String(v); const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s; return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe }
export function rowsToCsv(rows: Row[]): string {
  const iso = (t: number | null) => (t ? new Date(t * 1000).toISOString() : '')
  const head = ['alert_id', 'source', 'name', 'severity', 'risk', 'state', 'activity', 'workflow', 'assignee', 'src_ip', 'dst_ip', 'src_host', 'dst_host', 'user', 'application', 'dst_port', 'protocol', 'technique', 'first_seen', 'last_seen', 'ended_by_analyst_at', 'duration_sec', 'events']
  return [head.join(','), ...rows.map((r) => [r.id, r.source === 'ml' ? 'NDR' : 'CSIRT-Fin', r.name, r.severity, r.risk ?? '', r.life.state, r.life.activity, r.workflow, r.assignee, r.src_ip, r.dst_ip, r.src_host, r.dst_host, r.user, r.application, r.dst_port, r.protocol, r.technique, iso(r.first_seen), iso(r.last_seen), iso(r.life.ended_at), r.life.duration_sec, r.events].map(csvCell).join(','))].join('\n')
}
export function downloadText(name: string, text: string, mime = 'text/csv') {
  const url = URL.createObjectURL(new Blob([text], { type: `${mime};charset=utf-8` }))
  const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 4000)
}
export async function fetchAllRows(scope: { from: number; to: number }, body: Record<string, unknown>): Promise<{ rows: Row[]; total: number; truncated: boolean }> {
  const r = await post<{ data: { rows: Row[]; total: number; truncated: boolean } }>('/api/v4/command/list', { ...body, export: true, scope: { ...scope, filters: {} } })
  return r.data
}

export const ACTIVITY_NOTICE = 'Activity status unknown – no recent telemetry.'
export const rowRef = (r: Row) => (r.source === 'ml' ? `/ml/alerts/${encodeURIComponent(r.ref)}` : null)
