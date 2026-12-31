// Types and pure helpers for the threat investigation map. The backend (server/v4/mapIncidents.ts) decides what counts as a detection and
// where it is placed; nothing here invents data. This file only groups the incidents it is given into drawable flows.

export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'informational'
export type Dir = 'inbound' | 'outbound' | 'east_west' | 'unknown'
export interface Place { kind: 'internal' | 'country' | 'unknown'; name: string; lonlat: [number, number] | null; certainty: 'internal' | 'estimated' | 'unknown' }
export interface MapIncident {
  key: string; source: 'ml' | 'ti'; id: string; types: string[]; type_labels: string[]; severity: Sev; risk: number | null
  confidence: { level: 'high' | 'medium' | 'low' | null; basis: string }
  direction: Dir; reason: string; asset: string | null; asset_label: string | null; peer: string | null
  src_ip: string | null; dst_ip: string | null; src: Place; dst: Place
  first_seen: number; last_seen: number; events: number; status: string; zone: string | null; site: string | null; link: string
}
export interface MapData {
  available: boolean; sources: Record<'ml' | 'ti', { available: boolean; reason?: string }>
  counters: { active_incidents: number; affected_assets: number; high_severity: number; external_destinations: number }
  incidents: MapIncident[]; total: number; truncated: boolean; placed_on_map: number
  types: { id: string; label: string; n: number }[]; zones: { id: string; n: number }[]; sites: { id: string; n: number }[]
  home: { name: string; lonlat: [number, number]; basis: string } | null
  method: { scope: string; grouping: string; location: string }
}

export const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1 }
export const SEV_FILTERS: Sev[] = ['critical', 'high', 'medium', 'low']
export const DIR_OPTIONS: { id: Dir; label: string; hint: string }[] = [
  { id: 'inbound', label: 'Inbound', hint: 'An external address reaching an internal asset' },
  { id: 'outbound', label: 'Outbound', hint: 'An internal asset reaching an external address' },
  { id: 'east_west', label: 'East-west', hint: 'Between internal addresses' },
]
export const DIR_WORD: Record<string, string> = { inbound: 'Inbound', outbound: 'Outbound', east_west: 'East-west', unknown: 'Direction unknown' }
export const STATUS_WORD: Record<string, string> = { pending: 'Not yet triaged', new: 'New', open: 'Open', acknowledged: 'Acknowledged', investigating: 'Investigating', reviewing: 'Reviewing', resolved: 'Resolved', false_positive: 'False positive' }
export const worst = (a: string, b: string) => ((SEV_RANK[a] ?? 0) >= (SEV_RANK[b] ?? 0) ? a : b)

/** The map draws one flow per (direction, peer country): related incidents collapse into it. East-west incidents never leave the internal network, so they form one marker. */
export interface Flow {
  id: string; dir: 'inbound' | 'outbound'; country: string; lonlat: [number, number]; incidents: MapIncident[]; sev: Sev
  peers: number; assets: number; last_seen: number
}
export interface Node { country: string; lonlat: [number, number]; incidents: number; sev: Sev }
export interface Layout { flows: Flow[]; nodes: Node[]; eastWest: MapIncident[]; unplaced: MapIncident[] }

export const EW_FOCUS = 'east_west'
export const UNPLACED_FOCUS = 'unplaced'
export const peerPlace = (i: MapIncident): Place | null => (i.direction === 'inbound' ? i.src : i.direction === 'outbound' ? i.dst : null)

export function layoutOf(incidents: MapIncident[], hasHome: boolean): Layout {
  const flows = new Map<string, Flow>(); const eastWest: MapIncident[] = []; const unplaced: MapIncident[] = []
  const peersOf = new Map<string, Set<string>>(), assetsOf = new Map<string, Set<string>>()
  for (const i of incidents) {
    if (i.direction === 'east_west') { (hasHome ? eastWest : unplaced).push(i); continue }
    const p = peerPlace(i)
    if (!hasHome || !p || p.kind !== 'country' || !p.lonlat || (i.direction !== 'inbound' && i.direction !== 'outbound')) { unplaced.push(i); continue }
    const id = `${i.direction}|${p.name}`
    let f = flows.get(id)
    if (!f) { f = { id, dir: i.direction, country: p.name, lonlat: p.lonlat, incidents: [], sev: 'informational', peers: 0, assets: 0, last_seen: 0 }; flows.set(id, f); peersOf.set(id, new Set()); assetsOf.set(id, new Set()) }
    f.incidents.push(i); f.sev = worst(f.sev, i.severity) as Sev; f.last_seen = Math.max(f.last_seen, i.last_seen)
    if (i.peer) peersOf.get(id)!.add(i.peer); if (i.asset) assetsOf.get(id)!.add(i.asset)
  }
  for (const [id, f] of flows) { f.peers = peersOf.get(id)!.size; f.assets = assetsOf.get(id)!.size }
  const nodes = new Map<string, Node>()
  for (const f of flows.values()) {
    const n = nodes.get(f.country) ?? { country: f.country, lonlat: f.lonlat, incidents: 0, sev: 'informational' as Sev }
    n.incidents += f.incidents.length; n.sev = worst(n.sev, f.sev) as Sev; nodes.set(f.country, n)
  }
  return { flows: [...flows.values()].sort((a, b) => (SEV_RANK[b.sev] - SEV_RANK[a.sev]) || b.incidents.length - a.incidents.length), nodes: [...nodes.values()], eastWest, unplaced }
}

/** Which incidents a map selection stands for. `focus` is a flow id ("inbound|Country"), a bare country name, or one of the two special buckets. */
export function inFocus(i: MapIncident, focus: string): boolean {
  if (!focus) return true
  if (focus === EW_FOCUS) return i.direction === 'east_west'
  if (focus === UNPLACED_FOCUS) { const p = peerPlace(i); return i.direction !== 'east_west' && !(p && p.kind === 'country' && p.lonlat) }
  const [d, c] = focus.includes('|') ? focus.split('|') : ['', focus]
  const p = peerPlace(i)
  return !!p && p.name === c && (!d || i.direction === d)
}

export const confLabel = (l: string | null | undefined) => (l === 'high' ? 'High' : l === 'medium' ? 'Medium' : l === 'low' ? 'Low' : 'Not rated')
export const placeLabel = (p: Place | undefined | null) => (!p ? 'Unknown' : p.kind === 'internal' ? 'Internal network' : p.kind === 'country' ? `${p.name} (estimated)` : 'Location unknown')
export const sevLabel = (s: string) => (s === 'informational' ? 'Info' : s.charAt(0).toUpperCase() + s.slice(1))

/** `#rrggbb` blend, used to tint countries on the canvas (canvas cannot read CSS color-mix). */
export function mixHex(a: string, b: string, t: number): string {
  const p = (h: string) => { const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(h.trim()); return m ? [parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16)] : null }
  const x = p(a), y = p(b); if (!x || !y) return a
  return `#${x.map((v, i) => Math.round(v + (y[i] - v) * Math.min(1, Math.max(0, t))).toString(16).padStart(2, '0')).join('')}`
}
