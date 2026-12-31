// Server-inventory naming for destination IPs, shared by the console panel and the PDF report. Pure: an index in, a verdict out.
import { viewOf } from '../inventory/targets.ts'
import type { Index } from '../inventory/resolve.ts'

/** Server inventory result for a destination IP. This is NOT a DNS name: it comes only from the imported server inventory (Assets > Server (inventory)). */
export type MappingStatus = 'matched' | 'none' | 'ambiguous'
export interface PanelInventory { status: MappingStatus; name: string | null; hostname: string | null; environment: string | null; criticality: string | null; confidence: 'high' | 'medium' | null; candidates: string[]; reason: string | null; source: 'Server inventory' }

/**
 * Exact-address lookup in the inventory index (the same resolver the Assets page uses). Matched only when the inventory names exactly one server for the address;
 * several candidate servers (shared address, conflict) is "ambiguous" and no name is chosen; anything else is "No server inventory match". Nothing is inferred from nearby addresses or names.
 */
export function inventoryOf(ix: Index, ip: string): PanelInventory {
  const base = { name: null, hostname: null, environment: null, criticality: null, confidence: null, candidates: [] as string[], reason: null, source: 'Server inventory' as const }
  const v = viewOf(ix, { asset: ip })
  if (v.status === 'resolved') return { ...base, status: 'matched', name: v.name ?? null, hostname: v.hostname || null, environment: v.environment ?? null, criticality: v.criticality ?? null, confidence: v.confidence ?? null }
  if (v.code === 'ambiguous' || v.code === 'conflict') return { ...base, status: 'ambiguous', candidates: v.candidates ?? [], reason: v.reason ?? null }
  return { ...base, status: 'none', reason: v.reason ?? null }
}
export const MAPPING_WORDS: Record<MappingStatus, string> = { matched: 'Matched', none: 'No server inventory match', ambiguous: 'Ambiguous' }
