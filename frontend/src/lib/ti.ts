// Types and pure helpers for the CSIRT-Fin pages. The backend decides everything (classification, verdicts, severities); nothing here scores or judges. These helpers only choose
// wording and colour, and they never turn a missing or unknown value into a reassuring one.
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { post } from './api'
import { useApi } from './queries'

export const useTi = <T,>(path: string, body: Record<string, unknown> = {}, opts: { enabled?: boolean; stale?: number; refetchMs?: number | false } = {}) => useApi<T>(`/api/v4/ti/${path}`, body, opts)
/** A state-changing call. Every ['v4'] query is refreshed afterwards so lists and details agree. */
export function useTiPost<T = any>(path: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: (body: Record<string, unknown>) => post<{ data: T }>(`/api/v4/ti/${path}`, body), onSuccess: () => { void qc.invalidateQueries({ queryKey: ['v4'] }) } })
}

export const TABS = [
  { to: '/ti', label: 'Threat Intelligence', perm: 'threat_intel.view', end: true },
  { to: '/ti/matches', label: 'IOC Matches', perm: 'threat_intel.view' },
  { to: '/ti/outbound', label: 'Suspicious Outbound', perm: 'threat_intel.view' },
  { to: '/ti/c2', label: 'C2 Detection', perm: 'threat_intel.view' },
  { to: '/ti/behavior', label: 'Behavioral Anomalies', perm: 'threat_intel.view' },
  { to: '/ti/hosts', label: 'Host Investigation', perm: 'investigation.view' },
  { to: '/ti/hunt', label: 'Historical Hunting', perm: 'hunt.run' },
  { to: '/ti/safety', label: 'Block Safety', perm: 'threat_intel.view' },
  { to: '/ti/timeline', label: 'Incident Timeline', perm: 'threat_intel.view' },
  { to: '/ti/audit', label: 'Enforcement Audit', perm: 'threat_intel.view' },
  { to: '/ti/coverage', label: 'Coverage', perm: 'threat_intel.view' },
] as const

export const label = (s: string | null | undefined) => (s ? s.replace(/_/g, ' ') : 'Not available')
export const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s)

export type Tone = 'ok' | 'warn' | 'bad' | 'neutral'
export const FACTOR_TONE: Record<string, Tone> = { pass: 'ok', warn: 'warn', fail: 'bad', unknown: 'neutral' }
export const FACTOR_LABEL: Record<string, string> = { pass: 'Pass', warn: 'Review', fail: 'Fail', unknown: 'UNKNOWN' }
export const VERDICT_TONE: Record<string, Tone> = { acceptable: 'ok', review_required: 'warn', not_recommended: 'bad', prohibited: 'bad' }
export const VERDICT_LABEL: Record<string, string> = { acceptable: 'Acceptable for approval', review_required: 'Review required', not_recommended: 'Not recommended', prohibited: 'Prohibited' }
export const IMPACT_TONE: Record<string, Tone> = { low: 'ok', medium: 'warn', high: 'bad', unknown: 'neutral' }
export const LEVEL_TONE: Record<string, string> = { NORMAL: 'ok', SUSPICIOUS: 'medium', HIGH_RISK: 'high', CONFIRMED_COMPROMISE: 'critical', UNKNOWN: 'neutral' }
export const REVIEW_LABEL: Record<string, string> = { pending: 'Not reviewed', confirmed: 'Confirmed', needs_attention: 'Needs attention', false_positive: 'False positive' }
export const REVIEW_TONE: Record<string, Tone> = { pending: 'neutral', confirmed: 'ok', needs_attention: 'warn', false_positive: 'neutral' }
export const EFFECTIVE_TONE: Record<string, Tone> = { active: 'ok', expired: 'warn', revoked: 'neutral', false_positive: 'neutral' }
export const REQ_TONE: Record<string, Tone> = { draft: 'neutral', pending_approval: 'warn', approved: 'warn', applied: 'warn', verified: 'ok', unhealthy: 'bad', rolled_back: 'neutral', expired: 'neutral', rejected: 'neutral', cancelled: 'neutral', failed: 'bad' }
export const REQ_LABEL: Record<string, string> = { draft: 'Draft (recommendation)', pending_approval: 'Awaiting approval', approved: 'Approved, not yet applied', applied: 'Applied by a person', verified: 'Verified healthy', unhealthy: 'Unhealthy after change', rolled_back: 'Rolled back', expired: 'Expired', rejected: 'Rejected', cancelled: 'Cancelled', failed: 'Failed' }
export const STATUS_TEXT: Record<string, string> = { ok: 'Ran', disabled: 'Disabled', not_configured: 'Not configured', insufficient_baseline: 'Not enough history', no_indicators: 'No indicators', error: 'Error' }
export const STATUS_RULE_TONE: Record<string, Tone> = { ok: 'ok', disabled: 'neutral', not_configured: 'neutral', insufficient_baseline: 'warn', no_indicators: 'neutral', error: 'bad' }

/** The CSIRT-Fin findings pages and the categories each one lists. */
export const PAGE_CATEGORIES: Record<'matches' | 'outbound' | 'c2' | 'behavior', string[]> = { matches: ['ioc_match'], outbound: ['outbound'], c2: ['c2'], behavior: ['behavior', 'api_abuse', 'correlation'] }

export const ageText = (sec: number | null | undefined) => {
  if (sec == null || !Number.isFinite(sec)) return 'unknown'
  if (sec < 90) return 'just now'
  if (sec < 5400) return `${Math.round(sec / 60)} min ago`
  if (sec < 172_800) return `${Math.round(sec / 3600)} h ago`
  return `${Math.round(sec / 86_400)} days ago`
}
export const expiresText = (at: number | null | undefined, nowSec = Math.floor(Date.now() / 1000)) => {
  if (!at) return 'no expiry'
  const d = Math.round((at - nowSec) / 86400)
  return d < 0 ? `expired ${-d} d ago` : d === 0 ? 'expires today' : `in ${d} d`
}
/** `a, b, c` -> number list, rejecting anything that is not a valid port. */
export function parsePorts(text: string): number[] | null {
  const t = text.trim(); if (!t) return []
  const out = t.split(/[,\s]+/).map(Number)
  return out.every((p) => Number.isInteger(p) && p >= 1 && p <= 65535) ? [...new Set(out)] : null
}
export const splitList = (text: string) => text.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean)
