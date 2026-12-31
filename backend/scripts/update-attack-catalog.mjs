// Offline: build server/attack/catalog.data.json from a MITRE ATT&CK Enterprise STIX 2.x bundle that you downloaded yourself.
//   node scripts/update-attack-catalog.mjs path/to/enterprise-attack.json [attack_version]
// Revoked techniques are dropped; deprecated ones are kept and flagged so a rule that still references one fails the catalog test.
import fs from 'node:fs'
import path from 'node:path'

const [, , file, version] = process.argv
if (!file) { console.error('usage: node scripts/update-attack-catalog.mjs <enterprise-attack.json> [attack_version]'); process.exit(2) }
const bundle = JSON.parse(fs.readFileSync(file, 'utf8'))
const objs = bundle.objects ?? []
const extId = (o) => o.external_references?.find((r) => r.source_name === 'mitre-attack')?.external_id
const live = (o) => !o.revoked

const tacticByShort = new Map()
const tactics = {}
for (const o of objs.filter((x) => x.type === 'x-mitre-tactic' && live(x))) {
  const id = extId(o); if (!id) continue
  tacticByShort.set(o.x_mitre_shortname, id)
  tactics[id] = { name: o.name }
}
// kill-chain order is the matrix order, which STIX gives in the x-mitre-matrix tactic_refs
const matrix = objs.find((x) => x.type === 'x-mitre-matrix')
const idByStix = new Map(objs.filter((x) => x.type === 'x-mitre-tactic').map((x) => [x.id, extId(x)]))
;(matrix?.tactic_refs ?? []).forEach((ref, i) => { const id = idByStix.get(ref); if (tactics[id]) tactics[id].order = i + 1 })

const patterns = objs.filter((x) => x.type === 'attack-pattern' && live(x))
const byStix = new Map(patterns.map((p) => [p.id, p]))
const parentOf = new Map()
for (const r of objs.filter((x) => x.type === 'relationship' && x.relationship_type === 'subtechnique-of' && live(x))) parentOf.set(r.source_ref, r.target_ref)

const techniques = {}
for (const p of patterns) {
  const id = extId(p); if (!id) continue
  const parent = byStix.get(parentOf.get(p.id))
  const ids = (p.kill_chain_phases ?? []).filter((k) => k.kill_chain_name === 'mitre-attack').map((k) => tacticByShort.get(k.phase_name)).filter(Boolean)
  techniques[id] = { name: parent ? `${parent.name}: ${p.name}` : p.name, tactics: ids.length ? ids : (parent ? (techniques[extId(parent)]?.tactics ?? []) : []), ...(p.x_mitre_deprecated ? { deprecated: true } : {}) }
}
// subtechniques may precede their parent in the bundle: fill tactics from the parent id (T1234.001 -> T1234) afterwards
for (const [id, t] of Object.entries(techniques)) if (!t.tactics.length && id.includes('.')) t.tactics = techniques[id.split('.')[0]]?.tactics ?? []

const out = { source: `Generated from ${path.basename(file)}`, attack_version: version ?? null, generated_at: new Date().toISOString(), tactics, techniques }
const dest = path.join(import.meta.dirname, '../server/attack/catalog.data.json')
fs.writeFileSync(dest, JSON.stringify(out, null, 1) + '\n')
console.log(`wrote ${Object.keys(tactics).length} tactics and ${Object.keys(techniques).length} techniques to ${dest}`)
