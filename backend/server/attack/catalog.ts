// ATT&CK reference data (tactic and technique ids and names) loaded from catalog.data.json.
// The JSON is regenerated offline from a MITRE STIX bundle (scripts/update-attack-catalog.mjs); the server never downloads it at runtime.
import data from './catalog.data.json' with { type: 'json' }

export interface Tactic { name: string; order: number }
export interface Technique { name: string; tactics: string[]; deprecated?: boolean }

export const TACTICS: Record<string, Tactic> = data.tactics
export const TECHNIQUES: Record<string, Technique> = data.techniques as Record<string, Technique>
export const CATALOG_INFO = { source: data.source, attackVersion: data.attack_version as string | null, generatedAt: data.generated_at as string | null, techniques: Object.keys(data.techniques).length }

export interface Resolved { tacticId: string; tactic: string; techniqueId: string; technique: string }

/** Resolve a technique to its display names. `tacticId` selects which tactic when a technique belongs to several. Returns null for an id the catalog does not know. */
export function resolve(techniqueId: string, tacticId?: string): Resolved | null {
  const t = TECHNIQUES[techniqueId]
  if (!t || t.deprecated) return null
  const ta = tacticId && t.tactics.includes(tacticId) ? tacticId : t.tactics[0]
  const tac = TACTICS[ta]
  if (!tac) return null
  return { tacticId: ta, tactic: tac.name, techniqueId, technique: t.name }
}
