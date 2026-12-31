// One-off generator: reads the Natural Earth 1:50m world TopoJSON (via the `world-atlas` npm package, public domain) and writes
// backend/server/v4/countryGeo.json = { "<atlas feature name>": [lon, lat] } using the centroid of each country's largest polygon.
// Run:  node backend/scripts/gen-country-centroids.mjs frontend/public/geo/countries-50m.json
import fs from 'node:fs'
import { createRequire } from 'node:module'
const require = createRequire(new URL('../../frontend/package.json', import.meta.url))
const { feature } = require('topojson-client')
const topo = JSON.parse(fs.readFileSync(process.argv[2] ?? 'frontend/public/geo/countries-50m.json', 'utf8'))
const ring = (r) => { // planar area-weighted centroid of one ring
  let a = 0, cx = 0, cy = 0
  for (let i = 0, n = r.length - 1; i < n; i++) { const [x0, y0] = r[i], [x1, y1] = r[i + 1]; const f = x0 * y1 - x1 * y0; a += f; cx += (x0 + x1) * f; cy += (y0 + y1) * f }
  return { a: a / 2, c: a ? [cx / (6 * (a / 2) * 1) / 1, cy / (6 * (a / 2) * 1) / 1] : r[0] }
}
const out = {}
for (const f of feature(topo, topo.objects.countries).features) {
  const polys = f.geometry.type === 'Polygon' ? [f.geometry.coordinates] : f.geometry.coordinates
  let best = null
  for (const p of polys) { const r = ring(p[0]); if (!best || Math.abs(r.a) > Math.abs(best.a)) best = r }
  if (best) out[f.properties.name] = [Math.round(best.c[0] * 100) / 100, Math.round(best.c[1] * 100) / 100]
}
// Polygons that cross the antimeridian are unwrapped in the source data and give meaningless planar centroids; set by hand (approximate label points).
Object.assign(out, { Russia: [96, 61], Fiji: [178, -17.8] })
fs.writeFileSync(new URL('../server/v4/countryGeo.json', import.meta.url), JSON.stringify(out))
console.log(Object.keys(out).length, 'countries')
