// Message renderers for the module's notifications (Slack, Teams, plain text/e-mail/webhook). Pure, and free of database imports so notify/channels.ts can use them without a cycle.
// Everything that came from logs or from an indicator file is escaped for Slack (no mentions, no broken links) and bounded in length; secrets are masked.
import { maskSecrets } from '../notify/policy.ts'

export type TiEvent = 'ioc_match' | 'suspicious_outbound' | 'beaconing' | 'correlation' | 'high_risk_host' | 'enforcement_requested' | 'website_impact' | 'health_failed' | 'enforcement_failed' | 'rate_limited' | 'test'
/** The analyst-template alert (same layout as the NDR incident alert). Built by alertText.ts from a finding's own evidence. */
export interface TiAlert {
  severity: string; severity_note: string; finding_id: string; category: string; source: string[]; target: string[]; details: string[]
  investigation: { head: string; timeline: string[]; evidence: string[]; why: string; investigate: string[]; mitigate: string[]; limits: string[]
    /** Present only when an AI analysis exists: advisory hypotheses and checks, shown separately and labelled as not evidence. */
    ai?: { summary: string; hypotheses: string[]; checks: string[]; gaps: string[] } }
  first_last: string; link: string
}
export interface TiPayload {
  alert?: TiAlert
  event: TiEvent; severity: string; title: string; summary: string; facts: [string, string][]; link: string; note: string; at: string; advisories: string[]
}
const clean = (v: unknown, n: number) => String(v ?? '').replace(/[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n)
const esc = (v: unknown) => clean(v, 600).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
const ICON: Record<string, string> = { critical: ':red_circle:', high: ':large_orange_circle:', medium: ':large_yellow_circle:', low: ':large_blue_circle:', informational: ':white_circle:' }
const LABEL: Record<TiEvent, string> = {
  ioc_match: 'IOC match', suspicious_outbound: 'Suspicious outbound traffic', beaconing: 'Repeated beaconing', correlation: 'Multiple correlated indicators', high_risk_host: 'High-risk host',
  enforcement_requested: 'Firewall change awaiting approval', website_impact: 'Possible website impact', health_failed: 'Website health check failed', enforcement_failed: 'Enforcement action failed', rate_limited: 'Findings held back by the notification limit', test: 'Test message',
}
export const tiLabel = (e: TiEvent) => LABEL[e]
export function buildTiPayload(p: Omit<TiPayload, 'at' | 'note'> & { note?: string }, atUnix = Math.floor(Date.now() / 1000)): TiPayload {
  return { ...p, alert: p.alert ? cleanAlert(p.alert) : undefined, title: clean(maskSecrets(p.title), 200), summary: clean(maskSecrets(p.summary), 700), facts: p.facts.slice(0, 12).map(([k, v]) => [clean(k, 40), clean(v, 300)] as [string, string]),
    note: p.note ?? 'Detection and alerting only. This module has not changed any firewall rule. Observed facts come from firewall logs; anything else is labelled.', at: new Date(atUnix * 1000).toISOString(), advisories: p.advisories.slice(0, 5).map((a) => clean(a, 60)) }
}
const cl = (xs: string[], n: number, m = 520) => xs.slice(0, n).map((x) => clean(maskSecrets(x), m))
function cleanAlert(a: TiAlert): TiAlert {
  return { ...a, severity_note: clean(a.severity_note, 200), finding_id: clean(a.finding_id, 20), category: clean(a.category, 120), source: cl(a.source, 8), target: cl(a.target, 8), details: cl(a.details, 8, 640), first_last: clean(a.first_last, 200),
    investigation: { head: clean(a.investigation.head, 240), timeline: cl(a.investigation.timeline, 6, 240), evidence: cl(a.investigation.evidence, 4, 260), why: clean(maskSecrets(a.investigation.why), 520), investigate: cl(a.investigation.investigate, 4, 260), mitigate: cl(a.investigation.mitigate, 4, 300), limits: cl(a.investigation.limits, 4, 240),
      ai: a.investigation.ai ? { summary: clean(maskSecrets(a.investigation.ai.summary), 420), hypotheses: cl(a.investigation.ai.hypotheses, 4, 300), checks: cl(a.investigation.ai.checks, 4, 260), gaps: cl(a.investigation.ai.gaps, 3, 220) } : undefined } }
}
const SEV_E: Record<string, string> = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', informational: '⚪' }
const line = (xs: string[]) => xs.map((x) => { const i = x.indexOf(': '); return i > 0 && i < 48 ? `• *${esc(x.slice(0, i))}:* ${esc(x.slice(i + 2))}` : `• ${esc(x)}` }).join('\n')
const sub = (xs: string[]) => xs.map((x) => `   ◦ ${esc(x)}`).join('\n')
/** Same section layout as the incident alert: header, ATTACK SOURCE, TARGET SERVER, ATTACK DETAILS, AI INVESTIGATION. Every string goes through esc(), so nothing can mention a channel. */
function alertSlack(p: TiPayload, a: TiAlert) {
  const sev = a.severity.toUpperCase()
  const header = `*Severity:* ${SEV_E[a.severity] ?? ''} *${esc(sev)}*  _(${esc(a.severity_note)})_\n*Finding ID:* \`${esc(a.finding_id)}\`\n*Category:* ${esc(a.category)}${p.advisories.length ? `\n*Advisory:* ${p.advisories.map(esc).join(', ')}` : ''}`
  const i = a.investigation
  const inv = [`*${esc(i.head.split(' (')[0])}* _(${esc((i.head.match(/\((.*)\)/)?.[1] ?? '').slice(0, 200))})_`, `• *Timeline (IST):*\n${sub(i.timeline)}`, `• *Evidence:*\n${sub(i.evidence)}`, `• *Why the alert was generated:* ${esc(i.why)}`,
    `• *Recommended investigation:*\n${sub(i.investigate)}`, `• *Recommended mitigation:* _(advisory; nothing is changed automatically)_\n${sub(i.mitigate)}`, `• *Limitations and missing telemetry:*\n${sub(i.limits)}`].join('\n')
  const ai = i.ai ? ['*AI analysis* _(advisory text from a local model. Hypotheses, not evidence; the software never acts on it.)_', ...(i.ai.summary ? [`• *Summary:* ${esc(i.ai.summary)}`] : []), ...(i.ai.hypotheses.length ? [`• *Hypotheses:*\n${sub(i.ai.hypotheses)}`] : []), ...(i.ai.checks.length ? [`• *Suggested checks:*\n${sub(i.ai.checks)}`] : []), ...(i.ai.gaps.length ? [`• *Gaps the model noted:*\n${sub(i.ai.gaps)}`] : [])].join('\n') : ''
  const secs = [header, `*ATTACK SOURCE*\n${line(a.source)}`, `*TARGET SERVER*\n${line(a.target)}`, `*ATTACK DETAILS*\n${line(a.details)}`, inv, ...(ai ? [ai] : [])]
  return {
    text: esc(`[${sev}] ${a.category}`).slice(0, 300),
    blocks: [
      { type: 'header', text: { type: 'plain_text', text: '🚨 NDR SECURITY ALERT: CSIRT-FIN THREAT INTEL', emoji: true } },
      ...secs.flatMap((t, n) => [...(n ? [{ type: 'divider' }] : []), { type: 'section', text: { type: 'mrkdwn', text: t.slice(0, 2950) } }]),
      { type: 'context', elements: [{ type: 'mrkdwn', text: esc(a.first_last) }] },
      { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open in the NDR' }, url: p.link, ...(['critical', 'high'].includes(a.severity) ? { style: 'danger' } : {}) }] },
      { type: 'context', elements: [{ type: 'mrkdwn', text: `${esc(p.note)} Validate the evidence before declaring compromise or taking disruptive action.` }] },
    ],
  }
}
function alertText(p: TiPayload, a: TiAlert) {
  const i = a.investigation
  return [`NDR SECURITY ALERT (CSIRT-Fin) [${a.severity.toUpperCase()}] ${a.category}`, `Severity: ${a.severity.toUpperCase()} (${a.severity_note})`, `Finding: ${a.finding_id}`, '', 'ATTACK SOURCE', ...a.source.map((x) => `- ${x}`), '', 'TARGET SERVER', ...a.target.map((x) => `- ${x}`), '', 'ATTACK DETAILS', ...a.details.map((x) => `- ${x}`), '',
    'INVESTIGATION', ...i.timeline.map((x) => `  * ${x}`), ...i.evidence.map((x) => `  evidence: ${x}`), `  why: ${i.why}`, ...i.investigate.map((x) => `  investigate: ${x}`), ...i.mitigate.map((x) => `  mitigation (advisory): ${x}`), ...i.limits.map((x) => `  limitation: ${x}`), ...(i.ai ? ['', 'AI ANALYSIS (advisory; hypotheses, not evidence)', ...(i.ai.summary ? [`  summary: ${i.ai.summary}`] : []), ...i.ai.hypotheses.map((x) => `  hypothesis: ${x}`), ...i.ai.checks.map((x) => `  suggested check: ${x}`), ...i.ai.gaps.map((x) => `  gap: ${x}`)] : []), '', a.first_last, `Open: ${p.link}`, '', p.note].join('\n')
}
const head = (p: TiPayload) => `${p.event === 'test' ? '[TEST] ' : ''}NDR CSIRT-Fin [${p.severity.toUpperCase()}] ${LABEL[p.event]}: ${p.title}`
export const renderTiText = (p: TiPayload) => p.alert ? alertText(p, p.alert) : [head(p), p.summary, ...p.facts.map(([k, v]) => `${k}: ${v}`), p.advisories.length ? `Advisory: ${p.advisories.join(', ')}` : '', `Open: ${p.link}`, '', p.note].filter(Boolean).join('\n')
export const renderTiSlack = (p: TiPayload) => p.alert ? alertSlack(p, p.alert) : ({
  text: esc(head(p)).slice(0, 300),     // the fallback text is parsed as mrkdwn too: a <!channel> here would page everyone
  blocks: [
    { type: 'section', text: { type: 'mrkdwn', text: `${ICON[p.severity] ?? ''} *${esc(LABEL[p.event])} (${esc(p.severity.toUpperCase())}):* ${esc(p.title)}\n${esc(p.summary)}`.slice(0, 2900) } },
    ...(p.facts.length ? [{ type: 'section', fields: p.facts.slice(0, 10).map(([k, v]) => ({ type: 'mrkdwn', text: `*${esc(k)}*\n${esc(v)}`.slice(0, 1900) })) }] : []),
    ...(p.advisories.length ? [{ type: 'context', elements: [{ type: 'mrkdwn', text: `Advisory: ${p.advisories.map(esc).join(', ')}` }] }] : []),
    { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open in the NDR' }, url: p.link, ...(['critical', 'high'].includes(p.severity) ? { style: 'danger' } : {}) }] },
    { type: 'context', elements: [{ type: 'mrkdwn', text: esc(p.note) }] },
  ],
})
export const renderTiTeams = (p: TiPayload) => ({
  '@type': 'MessageCard', '@context': 'https://schema.org/extensions', summary: head(p).slice(0, 200), themeColor: p.severity === 'critical' ? 'B91C1C' : p.severity === 'high' ? 'DC2626' : 'D97706', title: head(p).slice(0, 200),
  sections: [{ text: p.summary, facts: p.facts.map(([name, value]) => ({ name, value })) }], potentialAction: [{ '@type': 'OpenUri', name: 'Open in the NDR', targets: [{ os: 'default', uri: p.link }] }],
})
