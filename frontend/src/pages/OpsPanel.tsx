import { Async, DataTable, Empty, Panel, SevBadge, type Col } from '@/ui'
import { useApi } from '@/lib/queries'
import { fmtAge, fmtTime } from '@/lib/format'
import { useNowSec } from '@/lib/scope'

export interface OpsFinding { key: string; category: string; severity: string; title: string; detail: string }
export interface OpsStatus {
  state: { state: 'no_suspicious_activity' | 'no_telemetry' | 'processing_failed' | 'notification_failed' | 'unknown'; headline: string; reasons: string[] }
  findings: OpsFinding[]; stored: { key: string; severity: string; title: string; detail: string; status: string; opened_at: number; last_seen: number; episode: number; notified_at: number | null; resolved_at: number | null; category: string }[]
  settings: OpsSettings; alerts: { new_alerts: number; new_high: number; delivery_failed: number } | null; note: string
}
export interface OpsSettings { enabled: boolean; channels: string[]; min_severity: string; renotify_hours: number; send_recovery: boolean; resolve_after_sec: number; thresholds: Record<string, number> }

const STATE: Record<OpsStatus['state']['state'], { label: string; cls: string; meaning: string }> = {
  no_suspicious_activity: { label: 'Healthy', cls: 'ok', meaning: 'Telemetry is flowing and being processed. If there are no alerts, no detection fired.' },
  no_telemetry: { label: 'No telemetry', cls: 'bad', meaning: 'Data is not arriving. "No alerts" says nothing about the network until this is fixed.' },
  processing_failed: { label: 'Processing failed', cls: 'bad', meaning: 'Data arrives but detection or alert processing is failing. Detections may be missing or late.' },
  notification_failed: { label: 'Notifications failing', cls: 'warn', meaning: 'Detections may be succeeding but messages are not reaching the channel.' },
  unknown: { label: 'Unknown', cls: 'neutral', meaning: 'Something could not be measured. It is not reported as healthy.' },
}

/** The four situations an analyst must not confuse: nothing suspicious, no telemetry, processing failed, notification failed. */
export function OpsPanel() {
  const now = useNowSec()
  const q = useApi<OpsStatus>('/api/v4/ml/ops', {}, { refetchMs: 30_000, stale: 15_000 })
  const cols: Col<OpsStatus['stored'][number]>[] = [
    { key: 'sev', header: 'Severity', render: (r) => <SevBadge s={r.severity} /> },
    { key: 'title', header: 'Condition', wrap: true, render: (r) => <span title={r.detail}><b>{r.title}</b><div className="dim" style={{ fontSize: 12 }}>{r.detail}</div></span> },
    { key: 'area', header: 'Area', render: (r) => r.category },
    { key: 'status', header: 'Status', render: (r) => <span className={`badge ${r.status === 'open' ? 'bad' : 'ok'}`}>{r.status}</span> },
    { key: 'since', header: 'Since', render: (r) => fmtTime(r.opened_at) },
    { key: 'last', header: 'Last seen', render: (r) => fmtAge(now - r.last_seen) },
    { key: 'sent', header: 'Slack/channels', render: (r) => (r.notified_at ? <span className="dim">notified {fmtAge(now - r.notified_at)}</span> : <span className="dim" title="Below the operational policy's minimum severity, or no channel is enabled">in-app only</span>) },
  ]
  return (
    <Async q={q} what="operational health" rows={3}>{(d) => {
      const s = STATE[d.state.state]
      const open = d.stored.filter((r) => r.status === 'open')
      return (
        <Panel title="Pipeline state" sub="Can this NDR see, process and report? This is about the platform, not about traffic.">
          <div className="row wrap" style={{ gap: 10, marginBottom: 8 }}><span className={`badge ${s.cls}`}>{s.label}</span><b>{d.state.headline}</b></div>
          <div className="dim" style={{ marginBottom: 8 }}>{s.meaning}</div>
          {d.state.reasons.length > 0 && d.state.state !== 'no_suspicious_activity' && <ul style={{ margin: '0 0 8px', paddingLeft: 18 }}>{d.state.reasons.slice(0, 6).map((r, i) => <li key={i}>{r}</li>)}</ul>}
          {d.alerts && <div className="row wrap dim" style={{ gap: 14, marginBottom: 8 }}><span>{d.alerts.new_alerts} new alerts</span><span>{d.alerts.new_high} critical/high</span><span style={{ color: Number(d.alerts.delivery_failed) ? 'var(--bad)' : undefined }}>{d.alerts.delivery_failed} with failed delivery</span></div>}
          <DataTable dense cols={cols} rows={open.length ? open : d.stored.slice(0, 8)} rowKey={(r) => r.key} maxHeight={320} empty={<Empty title="No operational conditions recorded" hint="Conditions appear here when telemetry goes stale, a consumer stalls, the scorer or notifier fails, or a channel keeps failing." />} />
          <div className="dim" style={{ marginTop: 6 }}>{d.note} Policy and thresholds are on the Notifications page.</div>
        </Panel>)
    }}</Async>
  )
}
