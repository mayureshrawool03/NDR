// Traffic-direction classification in SQL. Mirrors ml/ndr_ml/direction.py exactly (a golden-file test keeps the two in step); see that file for the reasoning.
//   zones known (WAN = outside by default; NDR_EXTERNAL_ZONES): ext->int INBOUND, int->ext OUTBOUND, int->int EAST_WEST, ext->ext UNKNOWN
//   a zone missing: fall back to internal address ranges (NDR_ML_INTERNAL_CIDRS), reported as basis "ip_range"
//   anything else: UNKNOWN. Proxies and load balancers are not detectable from this telemetry and are not guessed.
// The internal asset of an inbound session is the DNAT target (nat_dst_ip) when set, otherwise dst_ip. Original and translated addresses are both kept.
export interface DirectionPolicy { externalZones: string[]; internalZones: string[]; internalCidrs: string[] }

const safeZone = (z: string) => { if (!/^[A-Za-z0-9_. -]{1,40}$/.test(z)) throw new Error(`unsafe zone name ${JSON.stringify(z)}`); return `'${z}'` }
const safeCidr = (c: string) => { if (!/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(c)) throw new Error(`unsafe CIDR ${JSON.stringify(c)}`); return c }

export const DEFAULT_POLICY: DirectionPolicy = {
  externalZones: (process.env.NDR_EXTERNAL_ZONES ?? 'WAN').split(',').map((s) => s.trim()).filter(Boolean),
  internalZones: (process.env.NDR_ML_INTERNAL_ZONES ?? '').split(',').map((s) => s.trim()).filter(Boolean),
  internalCidrs: (process.env.NDR_ML_INTERNAL_CIDRS ?? '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7').split(',').map((s) => s.trim()).filter(Boolean),
}

const zoneSide = (col: string, p: DirectionPolicy) => {
  const ext = p.externalZones.map(safeZone).join(',')
  if (p.internalZones.length) return `multiIf(${col} IN (${ext}), 'ext', ${col} IN (${p.internalZones.map(safeZone).join(',')}), 'int', '')`
  return `multiIf(${col} = '', '', ${col} IN (${ext}), 'ext', 'int')`
}
const ipSide = (col: string, p: DirectionPolicy) => {
  const cidrs = p.internalCidrs.map(safeCidr)
  const conds = [...cidrs.filter((c) => !c.includes(':')), ...cidrs.filter((c) => c.includes(':'))].map((c) => `isIPAddressInRange(${col}, '${c}')`)
  return `multiIf(toIPv4OrNull(${col}) IS NULL AND toIPv6OrNull(${col}) IS NULL, '', ${col} IN ('0.0.0.0','::'), '', ${conds.join(' OR ') || '0'}, 'int', 'ext')`
}

export function directionSql(p: DirectionPolicy = DEFAULT_POLICY): string {
  const sz = zoneSide('src_zone', p), dz = zoneSide('dst_zone', p), si = ipSide('src_ip', p), di = ipSide('dst_ip', p)
  const s = `if(${sz} != '' AND ${dz} != '', ${sz}, ${si})`, d = `if(${sz} != '' AND ${dz} != '', ${dz}, ${di})`
  return `multiIf((${s}) = '' OR (${d}) = '', 'unknown', (${s}) = 'ext' AND (${d}) = 'int', 'inbound', (${s}) = 'int' AND (${d}) = 'ext', 'outbound', (${s}) = 'int' AND (${d}) = 'int', 'east_west', 'unknown')`
}
export const basisSql = (p: DirectionPolicy = DEFAULT_POLICY) => `if(${zoneSide('src_zone', p)} != '' AND ${zoneSide('dst_zone', p)} != '', 'zone', 'ip_range')`

export const DIRECTIONS = ['inbound', 'outbound', 'east_west', 'unknown'] as const
export type Direction = (typeof DIRECTIONS)[number]
export const NO_NAT = `('', '0.0.0.0', '::')`
/** The internal asset an inbound session reached. */
export const SERVER_ASSET = `if(nat_dst_ip IN ${NO_NAT}, dst_ip, nat_dst_ip)`
