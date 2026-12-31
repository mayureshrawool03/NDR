// IP intelligence endpoints (reached through the v4 route table, so session, CSRF, base permission and rate limits already apply).
//   POST /api/v4/intel/ip      { ip, refresh? }  reputation (cached, or looked up when stale), history of snapshots, and the NDR's own incident context for the address
//   POST /api/v4/intel/status  {}                integration state and quota use; never contains the key
// The AbuseIPDB abuse-confidence score and the NDR's risk score are returned in separate objects on purpose: they measure different things.
import { audit } from '../auth/audit.ts'
import { all } from '../auth/db.ts'
import { hit } from '../auth/rateLimit.ts'
import { ApiError } from '../ch.ts'
import type { Ctx } from '../routes.ts'
import type { H } from '../v4/explore.ts'
import { classifyIp } from './classify.ts'
import { intelConfig } from './config.ts'
import { lookup, intelStatus } from './service.ts'
import { pgRepo } from './store.ts'

const reply = (data: unknown) => ({ data, meta: { queries: [], sql_visible: false } })
const bad = (m: string) => new ApiError('bad_request', m, 400)

/** The NDR's own view of an address: incidents it appears in. This is evidence from this platform, kept apart from provider reputation. */
export async function ndrContext(ip: string) {
  const rows = await all<any>(
    `SELECT id, category, severity, risk, status, src_ip, dst_ip, asset, first_seen, last_seen, observations FROM ml_alerts WHERE src_ip = ? OR dst_ip = ? ORDER BY last_seen DESC LIMIT 15`, ip, ip)
  const asSource = rows.filter((r: any) => r.src_ip === ip)
  return {
    basis: 'NDR incidents whose source or destination is this address (PostgreSQL ml_alerts). The risk is the NDR detection risk, not a reputation.',
    incidents: rows.map((r: any) => ({ id: r.id, category: r.category, severity: r.severity, risk: Number(r.risk), status: r.status, role: r.src_ip === ip ? 'source' : 'destination', asset: r.asset ?? null, first_seen: Number(r.first_seen), last_seen: Number(r.last_seen), observations: Number(r.observations) })),
    as_source: asSource.length, as_destination: rows.length - asSource.length,
    max_risk: asSource.length ? Math.max(...asSource.map((r: any) => Number(r.risk))) : null,
    open: rows.filter((r: any) => r.status === 'new' || r.status === 'investigating' || r.status === 'acknowledged').length,
    truncated: rows.length >= 15,
  }
}

export const intelIp: H = async (b: Record<string, any>, ctx: Ctx) => {
  const c = classifyIp(b.ip)
  if (!c.ip) throw bad('A valid IPv4 or IPv6 address is required')
  const refresh = b.refresh === true
  if (refresh) {
    const g = hit(`intel-refresh:${ctx.user}`, 10, 60)
    if (!g.ok) throw new ApiError('rate_limited', `Too many reputation refreshes. Try again in ${g.retryAfter} s.`, 429)
  }
  const view = await lookup(c.ip, { refresh, user: ctx.user, source: refresh ? 'console-refresh' : 'console' })
  if (refresh && view.source === 'live') await audit({ type: 'INTEL_LOOKUP_REFRESHED', meta: { actor_login: ctx.user, ip: c.ip, status: view.status } }).catch((e) => console.warn('audit failed:', (e as Error).message))
  const [history, ndr] = await Promise.all([pgRepo.history(c.ip, 20).catch(() => []), ndrContext(c.ip).catch(() => null)])
  return reply({ ip: c.ip, reputation: view, history, ndr, refresh_min_age_sec: intelConfig().refreshMinAgeSec })
}

export const intelStatusApi: H = async () => reply(await intelStatus())
