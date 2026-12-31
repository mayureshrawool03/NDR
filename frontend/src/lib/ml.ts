import { useMutation, useQueryClient } from '@tanstack/react-query'
import { post } from './api'

export type Direction = 'inbound' | 'outbound' | 'east_west' | 'unknown'
export const DIRECTIONS: Direction[] = ['inbound', 'outbound', 'east_west', 'unknown']
export const DIR_LABEL: Record<string, string> = { inbound: 'Inbound', outbound: 'Outbound', east_west: 'East-west', unknown: 'Unknown' }
export const DIR_SLUG: Record<Direction, string> = { inbound: 'inbound', outbound: 'outbound', east_west: 'east-west', unknown: 'unknown' }
export const slugToDir = (s?: string): Direction => (DIRECTIONS.find((d) => DIR_SLUG[d] === s) ?? 'inbound')
export const DIR_HINT: Record<Direction, string> = {
  inbound: 'An external source reaching one of our assets. The asset is the address behind the firewall NAT (the DNAT target) when there is one.',
  outbound: 'An internal asset connecting to an external destination.',
  east_west: 'An internal asset talking to another internal asset (LAN, VPN, DMZ).',
  unknown: 'Direction could not be determined: both ends outside, or a zone and an address that cannot be classified. Shown explicitly, never folded into inbound or outbound.',
}

export const STATUS_LABEL: Record<string, string> = { new: 'New', acknowledged: 'Acknowledged', investigating: 'Investigating', resolved: 'Resolved', false_positive: 'False positive' }
export const STATUS_TONE: Record<string, string> = { new: 'bad', acknowledged: 'warn', investigating: 'warn', resolved: 'ok', false_positive: 'neutral' }
export const catLabel = (c: string) => c.replace(/_/g, ' ')

/** Alert / detection actions. Invalidates every ML query afterwards so lists and details agree. */
export function useMlPost<T = unknown>(path: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: (body: Record<string, unknown>) => post<{ data: T }>(path, body), onSuccess: () => { void qc.invalidateQueries({ queryKey: ['v4'] }) } })
}
