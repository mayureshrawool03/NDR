// Location classification for the firewall's own src_location / dst_location fields.
//
// Source of truth: PAN-OS writes a country NAME (from its built-in GeoIP database) for public addresses and an address RANGE
// ("10.0.0.0-10.255.255.255") for private ones. No separate GeoIP database is queried: country attribution is exactly what the firewall
// recorded at log time, so it can be wrong or stale (VPNs, proxies, cloud hosting, NAT and database errors all distort it) and it
// says nothing about who is behind an address. City, region and ASN are not recorded and are reported as "Not available".
import centroids from './countryGeo.json' with { type: 'json' }

export type LocKind = 'internal' | 'country' | 'territory' | 'placeholder' | 'unknown'
export interface Loc {
  kind: LocKind
  /** stable key used by filters and the map (atlas feature name for countries, the raw text otherwise) */
  key: string
  name: string
  lonlat: [number, number] | null
}

const CENTROIDS = centroids as unknown as Record<string, [number, number]>
const norm = (s: string) => s.toLowerCase().replace(/[^a-z]/g, '')

/** PAN-OS spells some countries in its own way; map each to the Natural Earth name the map uses. Anything not listed is matched by normalised name. */
const ALIAS: Record<string, string> = {
  'United States': 'United States of America',
  'Russian Federation': 'Russia',
  'Korea Republic Of': 'South Korea',
  'Korea Democratic Peoples Republic Of': 'North Korea',
  'Viet Nam': 'Vietnam',
  'Tanzania United Republic Of': 'Tanzania',
  'Congo The Democratic Republic Of The': 'Dem. Rep. Congo',
  'Czech Republic': 'Czechia',
  'Moldova Republic Of': 'Moldova',
  'CTe D Ivoire': "Côte d'Ivoire",
  'Iran Islamic Republic Of': 'Iran',
  'Lao Peoples Democratic Republic': 'Laos',
  'Bolivia Plurinational State Of': 'Bolivia',
  'Virgin Islands British': 'British Virgin Is.',
  'Virgin Islands U.S.': 'U.S. Virgin Is.',
  'Brunei Darussalam': 'Brunei',
  'Macedonia The Former Yugoslav Republic Of': 'Macedonia',
  'Palestinian Territory Occupied': 'Palestine',
  'Venezuela Bolivarian Republic Of': 'Venezuela',
  'Libyan Arab Jamahiriya': 'Libya',
  'Syrian Arab Republic': 'Syria',
  'Swaziland': 'eSwatini',
  'Cape Verde': 'Cabo Verde',
  'Trinidad And Tobago': 'Trinidad and Tobago',
  'Bosnia And Herzegovina': 'Bosnia and Herz.',
  'Saint Kitts And Nevis': 'St. Kitts and Nevis',
  'Saint Vincent And The Grenadines': 'St. Vin. and Gren.',
  'Sao Tome And Principe': 'São Tomé and Principe',
  'Dominican Republic': 'Dominican Rep.',
  'Isle Of Man': 'Isle of Man',
  'French Polynesia': 'Fr. Polynesia',
  'Equatorial Guinea': 'Eq. Guinea',
  'Central African Republic': 'Central African Rep.',
  'Antigua And Barbuda': 'Antigua and Barb.',
  'Solomon Islands': 'Solomon Is.',
  'Falkland Islands (Malvinas)': 'Falkland Is.',
  'Faroe Islands': 'Faeroe Is.',
  'Cayman Islands': 'Cayman Is.',
  'Turks And Caicos Islands': 'Turks and Caicos Is.',
  'Cook Islands': 'Cook Is.',
  'Marshall Islands': 'Marshall Is.',
  'Micronesia Federated States Of': 'Micronesia',
  'Myanmar': 'Myanmar',
  'South Sudan': 'S. Sudan',
  'Western Sahara': 'W. Sahara',
  'Timor-Leste': 'Timor-Leste',
  'Holy See (Vatican City State)': 'Vatican',
  'Saint Lucia': 'Saint Lucia',
  'Wallis And Futuna': 'Wallis and Futuna Is.',
  'Saint Pierre And Miquelon': 'St. Pierre and Miquelon',
  'Northern Mariana Islands': 'N. Mariana Is.',
}

/** Values the firewall's GeoIP database uses for things that are not a country. They are kept visible but never drawn on the map. */
const PLACEHOLDER = new Set(['asiapacificregion', 'europeanunion', 'anonymousproxy', 'satelliteprovider', 'othercountry', 'europe', 'asia'])
/** Territories the GeoIP database reports that have no outline in the map data. Shown by name, not geometry; no political attribution is made. */
const TERRITORY = new Set(['crimea', 'donetsk', 'luhansk', 'zaporizhzhia', 'kherson', 'netherlandsantilles', 'runion', 'reunion', 'mayotte', 'guadeloupe', 'martinique', 'frenchguiana', 'frenchsouthernterritories'])

const BY_NORM = new Map<string, string>()
for (const name of Object.keys(CENTROIDS)) BY_NORM.set(norm(name), name)
for (const [pan, atlas] of Object.entries(ALIAS)) BY_NORM.set(norm(pan), atlas)

const RANGE = /^\d{1,3}(\.\d{1,3}){3}-\d{1,3}(\.\d{1,3}){3}$/
const V6RANGE = /^[0-9a-fA-F:]+-[0-9a-fA-F:]+$/

const memo = new Map<string, Loc>()
export function classifyLocation(rawIn: string | null | undefined): Loc {
  const raw = String(rawIn ?? '').trim()
  const hit = memo.get(raw)
  if (hit) return hit
  const out = ((): Loc => {
    if (!raw || norm(raw) === 'unknown') return { kind: 'unknown', key: 'Unknown', name: 'Unknown', lonlat: null }
    if (RANGE.test(raw) || V6RANGE.test(raw)) return { kind: 'internal', key: 'Internal', name: 'Internal / private address space', lonlat: null }
    const n = norm(raw)
    if (PLACEHOLDER.has(n)) return { kind: 'placeholder', key: raw, name: raw, lonlat: null }
    const atlas = BY_NORM.get(n)
    if (atlas) return { kind: 'country', key: atlas, name: atlas, lonlat: CENTROIDS[atlas] ?? null }
    if (TERRITORY.has(n)) return { kind: 'territory', key: raw, name: raw, lonlat: null }
    // Anything else (including fields the parser mis-sliced, e.g. a threat name landing in a location column) is neither guessed at nor mapped.
    return { kind: 'unknown', key: `Unrecognised: ${raw.slice(0, 40)}`, name: `Unrecognised value`, lonlat: null }
  })()
  if (memo.size < 5000) memo.set(raw, out)
  return out
}

/** Reverse index: country key -> raw location strings seen in the data (filled from a cached DISTINCT query). */
let reverse = new Map<string, Set<string>>()
export function setLocationIndex(raws: string[]) {
  const m = new Map<string, Set<string>>()
  for (const r of raws) {
    const c = classifyLocation(r)
    if (!m.has(c.key)) m.set(c.key, new Set())
    m.get(c.key)!.add(r)
  }
  reverse = m
}
/** Raw strings to put in `src_location IN (...)` for a country key. Unknown keys are passed through verbatim (they may be raw names). */
export function rawFor(key: string): string[] {
  const s = reverse.get(key)
  const out = new Set<string>(s ?? [])
  if (!s) out.add(key)
  if (key === 'Unknown') out.add('')
  return [...out]
}
export const hasLocationIndex = () => reverse.size > 0

/** Address scope from the IP text alone (RFC 1918 / loopback / link-local / CGNAT / multicast / reserved). Not a statement about ownership. */
export function ipScope(ip: string): { scope: 'private' | 'loopback' | 'link-local' | 'cgnat' | 'multicast' | 'reserved' | 'public' | 'invalid'; family: 4 | 6 | 0 } {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number)
    if ([a, b, c, d].some((x) => x > 255)) return { scope: 'invalid', family: 0 }
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return { scope: 'private', family: 4 }
    if (a === 127) return { scope: 'loopback', family: 4 }
    if (a === 169 && b === 254) return { scope: 'link-local', family: 4 }
    if (a === 100 && b >= 64 && b <= 127) return { scope: 'cgnat', family: 4 }
    if (a >= 224 && a <= 239) return { scope: 'multicast', family: 4 }
    if (a === 0 || a >= 240 || (a === 192 && b === 0 && c === 0) || (a === 192 && b === 0 && c === 2) || (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return { scope: 'reserved', family: 4 }
    return { scope: 'public', family: 4 }
  }
  if (/^[0-9a-fA-F:]+$/.test(ip) && ip.includes(':')) {
    const l = ip.toLowerCase()
    if (l === '::1') return { scope: 'loopback', family: 6 }
    if (/^f[cd]/.test(l)) return { scope: 'private', family: 6 }
    if (/^fe[89ab]/.test(l)) return { scope: 'link-local', family: 6 }
    if (l.startsWith('ff')) return { scope: 'multicast', family: 6 }
    if (l === '::' || l.startsWith('2001:db8')) return { scope: 'reserved', family: 6 }
    return { scope: 'public', family: 6 }
  }
  return { scope: 'invalid', family: 0 }
}

/** Adds `src_loc` / `dst_loc` ({ key, name, kind }) next to the raw `src_country` / `dst_country` strings, so the UI never re-implements the classification. */
export function decorateLoc<T extends Record<string, any>>(rows: T[]): T[] {
  for (const r of rows) {
    for (const [raw, out] of [['src_country', 'src_loc'], ['dst_country', 'dst_loc']] as const) {
      if (raw in r) { const l = classifyLocation(r[raw]); (r as any)[out] = { key: l.key, name: l.name, kind: l.kind } }
    }
  }
  return rows
}
