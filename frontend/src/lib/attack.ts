// Types and helpers for the ATT&CK live panel. The shapes mirror ndr-backend/server/attack/map.ts and api.ts.
import { useEffect, useState } from 'react'
import { tickClock } from './scope'

export type Confidence = 'low' | 'medium' | 'high'
export interface AttackMapping { tactic_id: string; tactic: string; technique_id: string; technique: string; confidence: Confidence; basis: string; evidence: { field: string; value: string }[]; rule_id: string; evidenced_as: 'attempt' }
export type EventAttack = { status: 'mapped'; mappings: AttackMapping[] } | { status: 'unmapped'; reason: 'no_rule' | 'insufficient_fields' | 'malformed' }
export interface AttackRow {
  event_time: number; ingest_ms: number; src_ip: string; dst_ip: string; src_port?: number; dst_port?: number; application?: string; action?: string; severity?: string
  threat_name?: string; threat_id?: number; threat_category?: string; sequence_number?: string; serial_number?: string; session_id?: number; attack: EventAttack
}
export interface AttackFeed {
  applicable: boolean; rows: AttackRow[]; hasMore?: boolean; duplicates_removed?: number
  stats: { rows: number; mapped: number; unmapped: number; unmapped_by_category: { category: string; n: number }[] }
  catalog: { attackVersion: string | null; generatedAt: string | null; techniques: number }; mapper_version: number; note?: string
}
export const REASON: Record<string, string> = { no_rule: 'No mapping rule covers this signature category', insufficient_fields: 'The event has no signature category or name', malformed: 'The event could not be read' }
/** The URL MITRE publishes for a technique id (T1190 or T1505.003). The id is validated, so a log value can never shape the link. */
export const techniqueUrl = (id: string) => (/^T\d{4}(\.\d{3})?$/.test(id) ? `https://attack.mitre.org/techniques/${id.replace('.', '/')}/` : null)

/** Connects to the existing /api/stream (SSE) and refreshes the page clock when new network or threat rows land. Falls back to a slow timer. */
export function useLiveTicks(enabled: boolean) {
  const [connected, setConnected] = useState(false)
  useEffect(() => {
    if (!enabled) return
    let es: EventSource | null = null
    try {
      es = new EventSource('/api/stream')
      es.addEventListener('hello', () => setConnected(true))
      es.addEventListener('tick', (e) => { setConnected(true); try { const t = JSON.parse((e as MessageEvent).data); if ((t.newThreatRows > 0 || t.newRows > 0) && !document.hidden) tickClock() } catch { /* ignore a malformed frame */ } })
      es.onerror = () => setConnected(false)
    } catch { setConnected(false) }
    const safety = setInterval(() => { if (!document.hidden) tickClock() }, 10_000)
    const vis = () => { if (!document.hidden) tickClock() }
    document.addEventListener('visibilitychange', vis)
    return () => { es?.close(); setConnected(false); clearInterval(safety); document.removeEventListener('visibilitychange', vis) }
  }, [enabled])
  return connected
}
