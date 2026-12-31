// AWS context for alert notifications. Read from the in-memory feed only (no network, no database wait), so it can never delay an alert; a failure leaves the alert unchanged.
// Only public addresses are reported: private, reserved and invalid addresses are not AWS candidates and would only add noise. The block is context for the analyst:
// it is never an input to the calculated risk, the routing severity, suppression or any allowlist.
import { awsFeed } from './feed.ts'
import { lookupIp, type AwsLookup, type FeedState } from './ranges.ts'

export interface AwsBrief {
  role: 'source' | 'destination'; ip: string; status: 'aws' | 'not_in_aws' | 'feed_unavailable'; label: string
  range: string | null; service: string | null; services: string[]; region: string | null; network_border_group: string | null
  feed_create_date: string | null; feed_sync_token: string | null; feed_stale: boolean; looked_up_at: number
}
export const AWS_NOTE = 'AWS ownership is context only: AWS hosts benign and abusive services alike, and it is not part of the risk score. Judge the traffic by its behaviour and expected business purpose.'

const PUBLIC = new Set(['aws', 'not_in_aws', 'feed_unavailable'])
/** Lookups behind the brief, for the audit log. */
export interface AwsContext { brief: AwsBrief[]; lookups: AwsLookup[] }

export function awsContext(addrs: { source?: string | null; destination?: string | null }, st: FeedState = awsFeed().state(), at = Math.floor(Date.now() / 1000)): AwsContext {
  const brief: AwsBrief[] = [], lookups: AwsLookup[] = [], seen = new Set<string>()
  for (const role of ['source', 'destination'] as const) {
    const ip = addrs[role]
    if (!ip) continue
    const r = lookupIp(ip, st, at)
    if (!PUBLIC.has(r.status) || !r.ip || seen.has(`${role}:${r.ip}`)) continue
    seen.add(`${role}:${r.ip}`); lookups.push(r)
    brief.push({ role, ip: r.ip, status: r.status as AwsBrief['status'], label: r.label, range: r.range, service: r.service, services: r.services, region: r.region, network_border_group: r.network_border_group,
      feed_create_date: r.feed?.create_date ?? null, feed_sync_token: r.feed?.sync_token ?? null, feed_stale: r.feed_stale, looked_up_at: r.looked_up_at })
  }
  return { brief, lookups }
}

/** One line per address, worded so that no state reads as safe or as malicious. */
export function awsLine(a: AwsBrief): string {
  const feed = a.feed_create_date ? `feed ${a.feed_create_date}${a.feed_stale ? ' STALE' : ''}` : 'no feed'
  if (a.status === 'aws') return `${a.role} ${a.ip}: ${a.label} · ${a.service ?? 'service not published'}${a.services.length > 1 ? ` (also ${a.services.filter((s) => s !== a.service).join(', ')})` : ''} · ${a.range} · region ${a.region ?? 'not published'} · border group ${a.network_border_group ?? 'not published'} · ${feed}`
  if (a.status === 'not_in_aws') return `${a.role} ${a.ip}: ${a.label} · ${feed}${a.feed_stale ? ' (this feed is stale)' : ''} (not being an AWS address does not make it safe)`
  return `${a.role} ${a.ip}: ${a.label}`
}
