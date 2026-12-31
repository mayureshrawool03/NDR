// Threat investigation map: analyst-relevant detections grouped into incidents, each placed on the map from what the firewall recorded.
//
// Sources (nothing new is detected here, this module only reads and groups what the product already produced):
//   - ML / rule detections and correlated incidents  (ClickHouse ndr_ml_detections)
//   - Threat-intelligence findings                   (PostgreSQL ti_detections; skipped when the user lacks threat_intel.view)
// Locations come from the firewall's own src_location / dst_location fields, so they are ESTIMATES (GeoIP at log time) and never attribution.
// Routine categories (long sessions, denied-connection noise, new destinations, web/auth rate anomalies ...) are deliberately not mapped.
import { all } from '../auth/db.ts'
import { ApiError, query } from '../ch.ts'
import { config } from '../config.ts'
import { RULE } from '../ti/rules.ts'
import { Trace, num, SEV_RANK } from './common.ts'
import { scopeOf, type H } from './explore.ts'
import { DIRECTIONS, type Direction } from './direction.ts'
import { classifyLocation, ipScope } from './geo.ts'
import { EXTERNAL_ZONES, TABLE } from './model.ts'

const DB = `\`${config.database}\``
const MLD = `${DB}.\`ndr_ml_detections\``
const iso = (t: number) => new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ')
const arrLit = (xs: string[]) => `[${xs.map((x) => `'${String(x).replace(/[^0-9A-Za-z_.:-]/g, '')}'`).join(',')}]`

/** Analyst-facing detection types. Each maps only categories the product really emits; anything not listed is not shown on this map. */
export const TYPE_GROUPS = [
  { id: 'c2', label: 'Command & control / beaconing' },
  { id: 'malware', label: 'Malware / botnet indicator' },
  { id: 'scan', label: 'Scanning & probing' },
  { id: 'lateral', label: 'Lateral movement' },
  { id: 'dns', label: 'Suspicious DNS' },
  { id: 'exploit', label: 'Exploit attempt' },
  { id: 'exfil', label: 'Possible data exfiltration' },
] as const
type TypeId = (typeof TYPE_GROUPS)[number]['id']
const TYPE_LABEL = Object.fromEntries(TYPE_GROUPS.map((t) => [t.id, t.label])) as Record<TypeId, string>

const ML_TYPE: Record<string, TypeId> = {
  periodic_connections: 'c2',
  port_scan: 'scan', slow_horizontal_scan: 'scan', persistent_probing: 'scan', one_source_many_targets: 'scan', one_source_many_ports: 'scan', repeated_service_access_attempts: 'scan', web_sensitive_path_probing: 'scan', distributed_targeting: 'scan',
  lateral_movement_indicator: 'lateral',
  dns_tunneling_indicators: 'dns', dns_high_query_rate: 'dns', dns_nxdomain_burst: 'dns',
  critical_exploit_attempt: 'exploit', repeated_exploitation: 'exploit', repeated_rce_indicators: 'exploit', repeated_command_injection: 'exploit', exploit_not_blocked: 'exploit', exploit_possible_response: 'exploit',
  multiple_exploit_categories: 'exploit', repeated_attacks_same_application: 'exploit', web_path_traversal_indicators: 'exploit', web_sql_injection_indicators: 'exploit', web_xss_indicators: 'exploit', threat_from_internal_asset: 'exploit', multi_stage_source_activity: 'exploit',
  outbound_volume_anomaly: 'exfil',
}
const TI_TYPE: Record<string, TypeId> = {
  c2_beacon_port: 'c2', outbound_repeated: 'c2',
  ioc_ip_match: 'malware', ioc_url_match: 'malware', ioc_filename_match: 'malware', multi_indicator_host: 'malware',
  outbound_volume_spike: 'exfil', payment_egress: 'exfil',
}
const TI_CONFIDENCE: Record<string, { level: 'high' | 'medium' | 'low'; basis: string }> = {
  exact_indicator: { level: 'high', basis: 'Exact match to an imported indicator' },
  behavioral: { level: 'medium', basis: 'Behavioural rule on observed traffic' },
  weak: { level: 'low', basis: 'Weak signal; needs corroboration' },
  policy: { level: 'low', basis: 'Policy or baseline deviation, not a proven threat' },
}
const SEVS = ['informational', 'low', 'medium', 'high', 'critical']
const CLOSED = new Set(['resolved', 'false_positive'])

interface Place { kind: 'internal' | 'country' | 'unknown'; name: string; lonlat: [number, number] | null; certainty: 'internal' | 'estimated' | 'unknown' }
export interface MapIncident {
  key: string; source: 'ml' | 'ti'; id: string; types: TypeId[]; type_labels: string[]; severity: string; risk: number | null
  confidence: { level: 'high' | 'medium' | 'low' | null; basis: string }
  direction: Direction; reason: string; asset: string | null; asset_label: string | null; peer: string | null
  src_ip: string | null; dst_ip: string | null; src: Place; dst: Place
  first_seen: number; last_seen: number; events: number; status: string; zone: string | null; site: string | null; link: string
}

const placeOf = (ip: string | null, loc: string | undefined): Place => {
  if (!ip) return { kind: 'unknown', name: 'Unknown', lonlat: null, certainty: 'unknown' }
  const sc = ipScope(ip).scope
  if (sc !== 'public') return sc === 'invalid' ? { kind: 'unknown', name: 'Unknown', lonlat: null, certainty: 'unknown' } : { kind: 'internal', name: 'Internal network', lonlat: null, certainty: 'internal' }
  const l = classifyLocation(loc ?? '')
  return l.kind === 'country' ? { kind: 'country', name: l.name, lonlat: l.lonlat, certainty: 'estimated' } : { kind: 'unknown', name: 'Unknown', lonlat: null, certainty: 'unknown' }
}
const normDir = (d: unknown): Direction => ((DIRECTIONS as readonly string[]).includes(String(d)) ? (String(d) as Direction) : 'unknown')
const isInternal = (ip: string | null) => !!ip && ['private', 'cgnat', 'loopback', 'link-local'].includes(ipScope(ip).scope)

export const mapIncidents: H = async (b, ctx) => {
  const tr = new Trace(ctx)
  const s = scopeOf(b)
  const strList = (v: unknown, allowed?: readonly string[]) => { const a = Array.isArray(v) ? v.map(String) : []; if (a.length > 20 || a.some((x) => !/^[A-Za-z0-9_. :-]{1,64}$/.test(x) || (allowed && !allowed.includes(x)))) throw new ApiError('bad_request', 'invalid filter', 400); return a }
  const fSev = strList(b.severity, SEVS), fType = strList(b.type, TYPE_GROUPS.map((t) => t.id)), fZone = strList(b.zone), fSite = strList(b.site)
  const fDir = b.direction ? String(b.direction) : ''
  if (fDir && !(DIRECTIONS as readonly string[]).includes(fDir)) throw new ApiError('bad_request', 'invalid direction', 400)

  const sources: Record<string, { available: boolean; reason?: string }> = { ml: { available: true }, ti: { available: true } }
  const raw: MapIncident[] = []
  const mlCats = Object.keys(ML_TYPE)

  // ---- ML / rule detections, grouped per incident (or per detection when it has no incident)
  try {
    const have = await query<{ name: string }>(`SELECT name FROM system.tables WHERE database = {d:String} AND name = 'ndr_ml_detections'`, { d: config.database })
    if (!have.rows.length) sources.ml = { available: false, reason: 'The ML detection tables are not installed on this server.' }
    else {
      const rk = `multiIf(severity='critical',5,severity='high',4,severity='medium',3,severity='low',2,1)`
      const r = await tr.q('map incidents (ml)', `SELECT if(investigation_id = '', detection_id, investigation_id) AS gid, investigation_id AS inv,
          argMax(src_ip, ${rk} * 1000 + risk_score) AS src_ip, argMax(dst_ip, ${rk} * 1000 + risk_score) AS dst_ip, argMax(asset, ${rk} * 1000 + risk_score) AS asset,
          argMax(JSONExtractString(observed, 'direction'), ${rk} * 1000 + risk_score) AS direction, argMax(JSONExtractString(evidence, 1), ${rk} * 1000 + risk_score) AS headline,
          max(${rk}) AS sev_rank, max(risk_score) AS risk, groupUniqArray(category) AS cats, toUnixTimestamp(min(first_seen)) AS first_seen, toUnixTimestamp(max(last_seen)) AS last_seen,
          sum(observations) AS obs, count() AS dets
        FROM ${MLD} FINAL WHERE last_seen >= {from:DateTime64(3,'UTC')} AND first_seen <= {to:DateTime64(3,'UTC')} AND day >= toDate({from:DateTime64(3,'UTC')}) - 1 AND category IN {cats:Array(String)}
        GROUP BY gid, inv ORDER BY sev_rank DESC, risk DESC LIMIT 1500`, { from: iso(s.from), to: iso(s.to), cats: arrLit(mlCats) })
      for (const x of r.rows) {
        const cats = (x.cats as string[]).filter((c) => ML_TYPE[c])
        const types = [...new Set(cats.map((c) => ML_TYPE[c]))]
        if (!types.length) continue
        const dir = normDir(x.direction)
        const srcIp = String(x.src_ip || '') || null, dstIp = String(x.dst_ip || '') || null, asset = String(x.asset || '') || null
        // the internal asset is the detection's `asset`; for outbound the peer is the destination, for inbound the source
        const peer = dir === 'outbound' ? dstIp : dir === 'inbound' ? srcIp : null
        const sevName = SEVS[num(x.sev_rank) - 1] ?? 'low'
        raw.push({
          key: `ml:${x.gid}`, source: 'ml', id: String(x.inv || x.gid), types, type_labels: types.map((t) => TYPE_LABEL[t]), severity: sevName, risk: Math.round(num(x.risk)),
          confidence: { level: null, basis: 'Not rated on the list; the full assessment in the investigation view states confidence and its reason' },
          direction: dir, reason: String(x.headline || cats.map((c) => c.replace(/_/g, ' ')).join(', ')), asset, asset_label: null, peer,
          src_ip: srcIp, dst_ip: dstIp, src: placeOf(null, undefined), dst: placeOf(null, undefined),
          first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.obs) || num(x.dets), status: 'pending', zone: null, site: null,
          link: x.inv ? `/ml/alerts/${encodeURIComponent(String(x.inv))}` : `/ip/${encodeURIComponent(asset ?? srcIp ?? '')}`,
        })
      }
      // alert lifecycle (optional): an incident that an analyst resolved or marked false positive is no longer "active"
      const ids = raw.filter((i) => i.source === 'ml').map((i) => i.id).filter((id) => /^[A-Za-z0-9_-]{6,64}$/.test(id)).slice(0, 1500)
      if (ids.length) {
        try { const life = await all<any>('SELECT id, status FROM ml_alerts WHERE id = ANY(?)', `{${ids.join(',')}}`); const m = new Map(life.map((l: any) => [l.id, l.status])); for (const i of raw) if (i.source === 'ml' && m.has(i.id)) i.status = String(m.get(i.id)) } catch { /* lifecycle unavailable: incidents stay "pending" */ }
      }
    }
  } catch (e) { sources.ml = { available: false, reason: (e as Error).message.slice(0, 200) } }

  // ---- threat-intelligence findings
  if (!ctx.permissions.has('threat_intel.view')) sources.ti = { available: false, reason: 'Your role cannot view threat-intelligence findings.' }
  else {
    try {
      const rules = Object.keys(TI_TYPE)
      const rows = await all<any>(`SELECT id, rule, severity, confidence, host_ip, host_name, host_env, peer_ip, direction, indicator, first_seen, last_seen, events, status FROM ti_detections
        WHERE last_seen >= ? AND first_seen <= ? AND rule = ANY(?) AND severity <> 'informational' ORDER BY array_position(ARRAY['informational','low','medium','high','critical'], severity) DESC, last_seen DESC LIMIT 1500`, s.from, s.to, `{${rules.join(',')}}`)
      for (const x of rows) {
        const t = TI_TYPE[x.rule]; if (!t) continue
        const dir = normDir(x.direction)
        const conf = TI_CONFIDENCE[x.confidence] ?? { level: null as null, basis: 'Confidence not recorded' }
        const def = RULE[x.rule]
        const host = x.host_ip ?? null, peer = x.peer_ip ?? null
        const [srcIp, dstIp] = dir === 'inbound' ? [peer, host] : [host, peer]
        raw.push({
          key: `ti:${x.id}`, source: 'ti', id: String(x.id), types: [t], type_labels: [TYPE_LABEL[t]], severity: x.severity, risk: null,
          confidence: { level: conf.level, basis: conf.basis }, direction: dir,
          reason: `${def?.name ?? x.rule}${x.indicator ? ` · indicator ${String(x.indicator).slice(0, 80)}` : ''}`, asset: host, asset_label: x.host_name ?? null, peer,
          src_ip: srcIp, dst_ip: dstIp, src: placeOf(null, undefined), dst: placeOf(null, undefined),
          first_seen: num(x.first_seen), last_seen: num(x.last_seen), events: num(x.events), status: x.status, zone: null, site: null,
          link: host ? `/ti/hosts/${encodeURIComponent(host)}` : t === 'malware' ? '/ti/matches' : '/ti/c2',
        })
      }
    } catch (e) { sources.ti = { available: false, reason: 'Threat-intelligence findings could not be read.' }; console.warn('map incidents: ti read failed:', (e as Error).message) }
  }

  // ---- locations, zones and sites from the firewall's own fields (bounded, one query)
  let home: { name: string; lonlat: [number, number]; basis: string } | null = null
  if (raw.length) {
    const ips = [...new Set(raw.flatMap((i) => [i.src_ip, i.dst_ip, i.asset, i.peer]).filter((x): x is string => !!x && /^[0-9a-fA-F:.]{2,45}$/.test(x)))].slice(0, 800)
    const lo = Math.max(Math.min(...raw.map((i) => i.first_seen)), s.to - 31 * 86400), hi = Math.max(...raw.map((i) => i.last_seen)) + 1
    const locs = new Map<string, { loc: string; zone: string; fw: string }>()
    try {
      const T = TABLE.traffic, p = { a: iso(lo), z: iso(Math.max(hi, lo + 1)), ips: arrLit(ips) }
      const r = await tr.q('map endpoint locations', `SELECT ip, anyIf(loc, loc != '') AS loc, anyIf(zone, zone != '') AS zone, any(fw) AS fw FROM (
          SELECT src_ip AS ip, src_location AS loc, src_zone AS zone, firewall_host AS fw FROM ${T} WHERE event_time >= {a:DateTime('UTC')} AND event_time < {z:DateTime('UTC')} AND src_ip IN {ips:Array(String)}
          UNION ALL SELECT dst_ip, dst_location, dst_zone, firewall_host FROM ${T} WHERE event_time >= {a:DateTime('UTC')} AND event_time < {z:DateTime('UTC')} AND dst_ip IN {ips:Array(String)}) GROUP BY ip`, p)
      for (const x of r.rows) locs.set(String(x.ip), { loc: String(x.loc ?? ''), zone: String(x.zone ?? ''), fw: String(x.fw ?? '') })
      // the protected network has no coordinates; it is drawn at the country the firewall itself records for inbound destinations (approximate, labelled)
      const ext = EXTERNAL_ZONES.map((z) => `'${z.replace(/'/g, '')}'`).join(',')
      const h = await tr.q('map home location', `SELECT dst_location AS loc, count() AS n FROM ${T} WHERE event_time >= {a:DateTime('UTC')} AND event_time < {z:DateTime('UTC')} AND src_zone IN (${ext}) AND dst_zone NOT IN (${ext}) AND dst_location != '' GROUP BY loc ORDER BY n DESC LIMIT 5`, { a: iso(Math.max(lo, hi - 7 * 86400)), z: iso(Math.max(hi, lo + 1)) })
      for (const x of h.rows) { const l = classifyLocation(String(x.loc)); if (l.kind === 'country' && l.lonlat) { home = { name: l.name, lonlat: l.lonlat, basis: 'Where the firewall records inbound destinations. The internal network is drawn here for orientation only; it is not a site coordinate.' }; break } }
    } catch (e) { console.warn('map incidents: location lookup failed:', (e as Error).message) }
    for (const i of raw) {
      i.src = placeOf(i.src_ip, i.src_ip ? locs.get(i.src_ip)?.loc : undefined); i.dst = placeOf(i.dst_ip, i.dst_ip ? locs.get(i.dst_ip)?.loc : undefined)
      const a = i.asset ?? (isInternal(i.src_ip) ? i.src_ip : isInternal(i.dst_ip) ? i.dst_ip : null)
      if (a) { i.asset = a; const z = locs.get(a); i.zone = z?.zone || null; i.site = z?.fw || null }
      // an internal address reported without a direction still resolves to a direction when exactly one end is internal
      if (i.direction === 'unknown') { const si = isInternal(i.src_ip), di = isInternal(i.dst_ip); if (si && di) i.direction = 'east_west'; else if (si && i.dst_ip) i.direction = 'outbound'; else if (di && i.src_ip) i.direction = 'inbound' }
      if (!i.peer) i.peer = i.direction === 'outbound' ? i.dst_ip : i.direction === 'inbound' ? i.src_ip : null
    }
  }

  // ---- filters (type counts ignore the type filter so the filter shows what each choice would add)
  const base = raw.filter((i) => (!fSev.length || fSev.includes(i.severity)) && (!fDir || i.direction === fDir) && (!fZone.length || (i.zone && fZone.includes(i.zone))) && (!fSite.length || (i.site && fSite.includes(i.site))))
  const filtered = base.filter((i) => !fType.length || i.types.some((t) => fType.includes(t)))
  const sorted = filtered.sort((a, z) => (SEV_RANK[z.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0) || (z.risk ?? 0) - (a.risk ?? 0) || z.last_seen - a.last_seen)
  const active = sorted.filter((i) => !CLOSED.has(i.status))
  const count = <K extends string>(rows: MapIncident[], f: (i: MapIncident) => (K | null)[]) => { const m = new Map<K, number>(); for (const i of rows) for (const k of f(i)) if (k) m.set(k, (m.get(k) ?? 0) + 1); return m }
  const byType = count(base, (i) => i.types)
  const zonesAll = count(raw, (i) => [i.zone as string | null]), sitesAll = count(raw, (i) => [i.site as string | null])
  const externalPeers = new Set(active.map((i) => i.peer).filter((p): p is string => !!p && !isInternal(p) && ipScope(p).scope === 'public'))
  const limit = Math.min(400, Math.max(20, Number(b.limit) || 250))
  const placed = sorted.filter((i) => i.direction === 'east_west' ? !!home : i.direction === 'outbound' ? !!(i.dst.lonlat && home) : i.direction === 'inbound' ? !!(i.src.lonlat && home) : false).length
  return tr.reply({
    available: sources.ml.available || sources.ti.available, sources,
    counters: {
      active_incidents: active.length, affected_assets: new Set(active.map((i) => i.asset).filter(Boolean)).size,
      high_severity: active.filter((i) => i.severity === 'high' || i.severity === 'critical').length, external_destinations: externalPeers.size,
    },
    incidents: sorted.slice(0, limit), total: sorted.length, truncated: sorted.length > limit, placed_on_map: placed,
    types: TYPE_GROUPS.map((t) => ({ ...t, n: byType.get(t.id) ?? 0 })),
    zones: [...zonesAll].map(([id, n]) => ({ id, n })).sort((a, z) => z.n - a.n), sites: [...sitesAll].map(([id, n]) => ({ id, n })).sort((a, z) => z.n - a.n),
    home,
    method: {
      scope: 'Only detections of the types listed are mapped. Routine connections and system, application or audit logs are never included.',
      grouping: 'ML and rule detections are grouped per correlated incident; threat-intelligence findings are one row per rule, host and peer.',
      location: 'Country is the firewall\'s own GeoIP field at log time: an estimate that can be wrong (VPNs, proxies, cloud hosting, NAT). It is never evidence of who is behind an address. Addresses the firewall did not locate are "Unknown".',
    },
  })
}
