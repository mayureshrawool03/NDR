// Types and pure helpers for global search. The backend decides what matches; nothing here fabricates or reorders results.
import { fmtFull } from './format'
import { PAGE_CATEGORIES } from './ti'

export type SearchState = 'ok' | 'denied' | 'skipped' | 'error'
export interface SearchItem { type: string; value: string; snippet: string; status: string | null; last_seen: number | null; events?: number | null; ref?: Record<string, string | number | null> }
export interface SearchSource { id: string; label: string; state: SearchState; scope: string; message?: string; items: SearchItem[]; more: boolean }
export interface SearchReply { q: string; limit: number; scope?: { from: number; to: number; filters: Record<string, unknown> }; as_of?: number; sources: SearchSource[]; not_searchable: string[]; too_short?: boolean }

export const TYPE_LABEL: Record<string, string> = { ip: 'IP address', application: 'Application', rule: 'Firewall rule', threat: 'Threat signature', alert: 'NDR alert', finding: 'CSIRT-Fin finding', asset: 'Server (inventory)' }

/** Where a result opens. `patch` becomes a filter on the destination page; the caller keeps the time range. */
export function target(i: SearchItem): { path: string; patch?: Record<string, string> } {
  const r = i.ref ?? {}
  switch (i.type) {
    case 'ip': return { path: `/ip/${encodeURIComponent(String(r.key))}` }
    case 'application': return { path: '/live', patch: { app: String(r.key) } }
    case 'rule': return { path: '/live', patch: { rule: String(r.key) } }
    case 'threat': return { path: '/threats', patch: { thr: String(r.key).replace(/\(\d+\)\s*$/, '').trim() } }
    case 'asset': return r.ip ? { path: `/assets/${encodeURIComponent(String(r.ip))}` } : { path: '/servers' }
    case 'alert': return { path: `/ml/alerts/${encodeURIComponent(String(r.id))}` }
    case 'finding': {
      if (r.host_ip) return { path: `/ti/hosts/${encodeURIComponent(String(r.host_ip))}` }
      const page = (Object.entries(PAGE_CATEGORIES).find(([, c]) => c.includes(String(r.category)))?.[0] ?? 'matches')
      return { path: `/ti/${page}` }
    }
    default: return { path: '/' }
  }
}

/** One plain sentence saying what a search covered, so results are never read as wider than they were. */
export function scopeSentence(rangeLabel: string, from: number, to: number, filterCount: number): string {
  return `${rangeLabel} (${fmtFull(from)} to ${fmtFull(to)}). ${filterCount ? `${filterCount} active filter${filterCount === 1 ? '' : 's'} narrow the firewall-log results only.` : 'No filters are active.'} Alerts and findings use the time range only; the server inventory is not time-based.`
}

/** Sources that did not produce a complete answer: the search is incomplete when this is not empty. */
export const incomplete = (r: SearchReply | undefined) => (r?.sources ?? []).filter((s) => s.state !== 'ok')
export const totalHits = (r: SearchReply | undefined) => (r?.sources ?? []).reduce((n, s) => n + s.items.length, 0)
