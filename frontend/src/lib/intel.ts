// Types and pure helpers for the AbuseIPDB reputation shown on the IP Intelligence page. The backend does the lookup, the caching and the classification; nothing here decides
// whether an address is clean. "Not checked", "Lookup failed" and "Not applicable" are states of the LOOKUP, never of the address.
export type RepStatus = 'ok' | 'stale' | 'not_checked' | 'lookup_failed' | 'rate_limited' | 'disabled' | 'not_configured' | 'not_applicable'
export interface RepData {
  ip: string; ip_version: 4 | 6 | null; is_public: boolean | null; abuse_confidence_score: number; total_reports: number; num_distinct_users: number | null
  last_reported_at: string | null; country_code: string | null; country_name: string | null; isp: string | null; domain: string | null; usage_type: string | null
  hostnames: string[]; is_tor: boolean | null; is_whitelisted: boolean | null
}
export interface Reputation {
  provider: 'abuseipdb'; ip: string | null; classification: { family: 4 | 6 | 0; scope: string; lookup_eligible: boolean; reason: string }
  status: RepStatus; data: RepData | null; looked_up_at: number | null; age_sec: number | null; fresh: boolean; max_age_days: number | null; cache_ttl_sec: number
  last_error: { kind: string; message: string; at: number } | null; note: string; source: 'cache' | 'live' | 'none'
}
export interface NdrIncident { id: string; category: string; severity: string; risk: number; status: string; role: 'source' | 'destination'; asset: string | null; first_seen: number; last_seen: number; observations: number }
export interface NdrContext { basis: string; incidents: NdrIncident[]; as_source: number; as_destination: number; max_risk: number | null; open: number; truncated: boolean }
export interface IntelReply { ip: string; reputation: Reputation; history: { looked_up_at: number; score: number; total_reports: number; last_reported_at: string | null; source: string }[]; ndr: NdrContext | null; refresh_min_age_sec: number }

export const STATUS_LABEL: Record<RepStatus, string> = {
  ok: 'Checked', stale: 'Stale', not_checked: 'Not checked', lookup_failed: 'Lookup failed', rate_limited: 'Lookup paused', disabled: 'Not checked', not_configured: 'Not checked', not_applicable: 'Not applicable',
}
/** Badge tone for the LOOKUP state. A successful lookup is neutral-to-good; every failure is a warning. None of them says the address is safe. */
export const statusTone = (s: RepStatus): 'ok' | 'warn' | 'bad' | 'neutral' => (s === 'ok' ? 'ok' : s === 'stale' || s === 'rate_limited' ? 'warn' : s === 'lookup_failed' ? 'bad' : 'neutral')
/** Tone of the abuse confidence SCORE: only high values draw attention. A low score is not a "safe" colour. */
export const scoreTone = (n: number): 'bad' | 'warn' | 'neutral' => (n >= 75 ? 'bad' : n >= 25 ? 'warn' : 'neutral')

export function ageText(sec: number | null | undefined): string {
  if (sec == null || !Number.isFinite(sec)) return 'Unknown'
  if (sec < 90) return 'just now'
  if (sec < 5400) return `${Math.round(sec / 60)} min ago`
  if (sec < 172_800) return `${Math.round(sec / 3600)} h ago`
  return `${Math.round(sec / 86_400)} days ago`
}
export const ttlText = (sec: number) => (sec % 86_400 === 0 ? `${sec / 86_400} d` : sec % 3600 === 0 ? `${sec / 3600} h` : `${Math.round(sec / 60)} min`)

export const TIPS = {
  abuse: 'AbuseIPDB abuse confidence score (0 to 100): how confident AbuseIPDB is that the address is abusive, from reports by its community within the look-back window. It is context about the address, not evidence about this traffic. 0 does not mean safe, and a high score does not prove this traffic was malicious.',
  ndr: 'NDR risk: the highest detection risk (0 to 100) among incidents this platform raised for this address as a source. It is computed from observed network evidence and is not a reputation.',
  reports: 'Reports AbuseIPDB received for this address inside the look-back window, and how many different reporters made them.',
  freshness: 'When the stored reputation was fetched. Reputation changes over time; an old answer can be wrong today.',
  asn: 'AbuseIPDB\'s check answer does not include an AS number, so none is shown rather than guessing one.',
} as const

/** One line for places that show reputation compactly. Never wording that could be read as "clean". */
export function repSummary(r: Pick<Reputation, 'status' | 'data'> | null | undefined): string {
  if (!r) return 'Not checked'
  if ((r.status === 'ok' || r.status === 'stale') && r.data) return `AbuseIPDB ${r.data.abuse_confidence_score}/100${r.status === 'stale' ? ' (stale)' : ''}`
  return STATUS_LABEL[r.status] ?? 'Not checked'
}
