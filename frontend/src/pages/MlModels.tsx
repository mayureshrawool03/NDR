import { useState } from 'react'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, type Col } from '@/ui'
import { TimeChart, type SeriesDef } from '@/charts'
import { useApi } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { useMlPost } from '@/lib/ml'
import { useNowSec } from '@/lib/scope'
import { fmtAge, fmtFull, fmtInt, fmtPct, fmtTime } from '@/lib/format'
import { AiHealth } from './AiPanel'

interface H {
  available: boolean; reason?: string; traffic_latest: number; watermark: number | null; processing_lag_sec: number | null; last_successful_scoring: number | null; last_baseline: number | null; last_training: number | null; history_from: number | null
  recent_runs: any[]; recent_failures: number; detections_per_day: { day: string; severity: string; n: number }[]; feedback_30d: { action: string; n: number }[]; models: any[]; telemetry?: Record<string, { status: string; table: string; missing: string[] }> | null; supervised?: { last_attempt: any; last_success: number | null }; rollbacks?: any[]; drift: any; degraded: string | null; tables_present: string[]
}
interface M { available: boolean; rows: any[] }
const SEV = ['critical', 'high', 'medium', 'low', 'informational']
const SERIES: SeriesDef[] = SEV.map((s) => ({ key: s, name: s, color: (t) => t.sev[s], stack: 's' }))

export default function MlModels() {
  const { can } = useAuth(); const now = useNowSec()
  const h = useApi<H>('/api/v4/ml/health', {}, { refetchMs: 30_000 })
  const m = useApi<M>('/api/v4/ml/models', {}, { refetchMs: 60_000 })
  const retrain = useMlPost('/api/v4/ml/retrain')
  const rollback = useMlPost('/api/v4/ml/rollback')
  const [msg, setMsg] = useState<string | null>(null)
  const doRollback = (model: string) => {
    const reason = window.prompt(`Roll back "${model}" to the previous verified version.\nReason (recorded in the audit trail):`)
    if (!reason || reason.trim().length < 5) return
    setMsg(null)
    rollback.mutate({ model, reason: reason.trim() }, { onSuccess: () => setMsg('Rollback requested. The ML worker verifies the older artifact and switches only if it is intact; the outcome appears below.'), onError: (e) => setMsg((e as Error).message) })
  }
  const modelCols: Col<any>[] = [
    { key: 'model_name', header: 'Population' }, { key: 'version', header: 'Version', render: (r) => <span className="mono">{r.version}</span> },
    { key: 'status', header: 'Status', render: (r) => <span className={`badge ${r.status === 'active' ? 'ok' : r.status === 'rejected' ? 'bad' : 'neutral'}`}>{r.status}</span> },
    { key: 'n_samples', header: 'Training windows', r: true, render: (r) => fmtInt(r.n_samples) }, { key: 'trained', header: 'Trained on', render: (r) => `${fmtTime(r.trained_from)} → ${fmtTime(r.trained_to)}` },
    { key: 'flag', header: 'Holdout flagged', r: true, render: (r) => (r.metrics?.flagged_fraction != null ? fmtPct(r.metrics.flagged_fraction * 100, 2) : '—') },
    { key: 'oor', header: 'Out of range', r: true, render: (r) => (r.metrics?.out_of_range_fraction != null ? fmtPct(r.metrics.out_of_range_fraction * 100, 1) : '—') },
    { key: 'reason', header: 'Note', wrap: true, render: (r) => <span className="dim">{r.reason}</span> },
    ...(can('settings.edit') ? [{ key: 'act', header: '', render: (r: any) => (r.status === 'active' ? <button className="btn" disabled={rollback.isPending} onClick={() => doRollback(r.model_name)}>Roll back</button> : null) } as Col<any>] : []),
  ]
  const runCols: Col<any>[] = [{ key: 'started_at', header: 'Started', render: (r) => fmtTime(r.started_at) }, { key: 'kind', header: 'Kind' }, { key: 'ok', header: 'Result', render: (r) => <span className={`badge ${Number(r.ok) ? 'ok' : 'bad'}`}>{Number(r.ok) ? 'ok' : 'failed'}</span> },
    { key: 'rows_read', header: 'Feature rows', r: true, render: (r) => fmtInt(r.rows_read) }, { key: 'detections', header: 'Detections', r: true, render: (r) => fmtInt(r.detections) }, { key: 'lag_sec', header: 'Lag', r: true, render: (r) => `${fmtInt(r.lag_sec)} s` },
    { key: 'duration_ms', header: 'Took', r: true, render: (r) => `${fmtInt(r.duration_ms)} ms` }, { key: 'error', header: 'Error', wrap: true, render: (r) => <span className="dim">{String(r.error ?? '').slice(0, 160)}</span> }]
  return (
    <div className="page">
      <PageHead title="Model health" sub="Scorer progress, models in use, training history and drift. Models are only promoted after a candidate passes evaluation; the last known-good model keeps scoring if a retrain fails."
        actions={can('settings.edit') ? <button className="btn" disabled={retrain.isPending} onClick={() => { setMsg(null); retrain.mutate({}, { onSuccess: () => setMsg('Retrain requested. The training job will evaluate a candidate and promote it only if it passes.'), onError: (e) => setMsg((e as Error).message) }) }}>Request retrain</button> : undefined} />
      {msg && <div className="note" style={{ marginBottom: 12 }} role="status">{msg}</div>}
      <div style={{ marginBottom: 12 }}><AiHealth /></div>
      <Async q={h} what="model health" rows={8}>{(d) => {
        if (!d.available) return <Panel title="ML engine not installed"><div className="note warn">{d.reason}</div><div className="dim" style={{ marginTop: 6 }}>Tables present: {d.tables_present.length ? d.tables_present.join(', ') : 'none'}.</div></Panel>
        const byDay: Record<string, Record<string, number>> = {}
        for (const r of d.detections_per_day) (byDay[r.day] ??= { t: Date.parse(r.day + 'T00:00:00Z') / 1000 })[r.severity] = Number(r.n)
        const lag = d.processing_lag_sec
        return (
          <div className="stack">
            {d.degraded && <div className="note warn" role="alert">{d.degraded}</div>}
            <div className="grid g-kpi">
              <Kpi label="Last successful scoring" value={d.last_successful_scoring ? fmtAge(now - d.last_successful_scoring) : 'Never'} tone={d.last_successful_scoring && now - d.last_successful_scoring > 900 ? 'warn' : undefined} sub={<span>{fmtTime(d.last_successful_scoring)}</span>} />
              <Kpi label="Processing lag" value={lag != null ? `${fmtInt(lag)} s` : '—'} sub={<span>newest traffic vs scored watermark</span>} hint="The scorer deliberately trails real time (watermark lag) because flows are logged at session end." />
              <Kpi label="Last training" value={d.last_training ? fmtAge(now - d.last_training) : 'Never'} sub={<span>{fmtTime(d.last_training)}</span>} />
              <Kpi label="Baselines built" value={d.last_baseline ? fmtAge(now - d.last_baseline) : 'Never'} sub={<span>history from {fmtTime(d.history_from)}</span>} />
              <Kpi label="Failed runs (recent)" value={fmtInt(d.recent_failures)} tone={d.recent_failures ? 'warn' : undefined} sub={<span>of the last {d.recent_runs.length}</span>} />
              <Kpi label="Drift (feature PSI)" value={d.drift?.level ?? 'Not measured'} tone={d.drift?.level === 'high' ? 'warn' : undefined} sub={<span>{d.drift ? `max ${Number(d.drift.psi_max).toFixed(2)}` : 'needs an active model'}</span>} hint="Population stability index of recent features against the training data. Above 0.25 means the traffic no longer resembles what the model learned." />
            </div>
            <Panel title="Telemetry sources" sub="Detections exist only for sources that are actually ingested. Nothing is inferred for the others">
              {[['Firewall traffic and threat logs', 'always on: the base telemetry'], ['http', 'Web attack indicators (sensitive paths, traversal, SQL/script-injection-like strings, error and rate)'], ['dns', 'DNS rate, NXDOMAIN burst and tunnelling indicators'], ['auth', 'Authentication failures, spraying, distributed and success-after-failures']].map(([k, label]) => {
                if (k.startsWith('Firewall')) return <div key={k} className="row" style={{ justifyContent: 'space-between' }}><span>{k}</span><span className="badge ok">ingested</span></div>
                const t = d.telemetry?.[k]
                const st = !t ? 'unknown' : t.status
                return <div key={k} className="row" style={{ justifyContent: 'space-between' }}><span>{label}</span><span className={`badge ${st === 'enabled' ? 'ok' : st === 'unreadable' || st === 'missing_columns' ? 'bad' : 'neutral'}`} title={t?.missing?.length ? `missing columns: ${t.missing.join(', ')}` : t?.table || ''}>{st === 'enabled' ? 'enabled' : st === 'not_configured' ? 'not ingested' : st === 'unknown' ? 'not reported yet' : st.replace('_', ' ')}</span></div>
              })}
              <div className="dim" style={{ marginTop: 8 }}>A source that is not ingested produces no detections of its kind: firewall connection counts are never read as failed logins, and web attacks cannot be told apart from normal traffic without request logs.</div>
            </Panel>
            <Panel title="Supervised attack classifier" sub="Trained only from analyst-reviewed detections. Refuses to train without enough labels in every class, and abstains rather than guess">
              {d.supervised?.last_attempt ? (
                <div>
                  <div className="row" style={{ justifyContent: 'space-between' }}><span>Last attempt</span><b>{fmtTime(d.supervised.last_attempt.at)} · <span className={`badge ${d.supervised.last_attempt.status === 'promoted' ? 'ok' : d.supervised.last_attempt.status === 'rejected' || d.supervised.last_attempt.status === 'error' ? 'bad' : 'neutral'}`}>{String(d.supervised.last_attempt.status).replace('_', ' ')}</span></b></div>
                  {d.supervised.last_attempt.reason && <div className="note" style={{ marginTop: 6 }}>{d.supervised.last_attempt.reason}</div>}
                  {d.supervised.last_attempt.reasons?.length > 0 && <div className="note warn" style={{ marginTop: 6 }}>{d.supervised.last_attempt.reasons.join('; ')}</div>}
                </div>) : <div className="dim">No training attempt has run yet. Until a classifier passes evaluation, detection categories come from deterministic rules only and no supervised prediction is shown anywhere.</div>}
              <div className="dim" style={{ marginTop: 8 }}>Per-class precision, recall and F1 of the active classifier are in the Models table (metrics column of the registry): they measure agreement with analyst labels on a later period, not accuracy against ground truth.</div>
            </Panel>
            {(d.rollbacks?.length ?? 0) > 0 && <Panel title="Rollback requests" sub="Outcome recorded by the ML worker; a refused rollback changes nothing" flush>
              <DataTable dense cols={[{ key: 'at', header: 'When', render: (r: any) => fmtTime(r.at) }, { key: 'model', header: 'Model', render: (r: any) => r.model ?? '—' }, { key: 'status', header: 'Outcome', render: (r: any) => <span className={`badge ${r.status === 'done' ? 'ok' : 'bad'}`}>{r.status}</span> },
                { key: 'v', header: 'Active version', render: (r: any) => <span className="mono">{r.active_version ?? '—'}</span> }, { key: 'actor', header: 'Requested by' }, { key: 'reason', header: 'Detail', wrap: true, render: (r: any) => <span className="dim">{r.reason ?? ''}</span> }]} rows={d.rollbacks!} rowKey={(r: any, i: number) => `${r.at}${i}`} />
            </Panel>}
            <Panel title="Models" sub="Newest first. Active models score live traffic" flush><Async q={m} rows={3}>{(x) => (x.available ? <DataTable dense cols={modelCols} rows={x.rows} rowKey={(r) => `${r.model_name}${r.version}${r.status}`} maxHeight={320} empty={<Empty title="No model has been trained yet" hint="Until the first promoted model, detection uses robust statistics and deterministic rules only." />} /> : <div className="note warn" style={{ margin: 12 }}>The model registry is not installed.</div>)}</Async></Panel>
            <div className="grid g-main">
              <Panel title="Detection volume" sub="Last 14 days, by severity. A sudden jump after a model change is a false-positive signal">
                {Object.keys(byDay).length ? <TimeChart points={Object.values(byDay)} series={SERIES} interval={86400} from={Math.min(...Object.values(byDay).map((x) => x.t))} to={Math.max(...Object.values(byDay).map((x) => x.t)) + 86400} label="Detections per day" /> : <Empty title="No detections stored yet" />}
              </Panel>
              <Panel title="Analyst feedback, 30 days" sub="Used for review and, later, supervised models. Never auto-absorbed into baselines">
                {d.feedback_30d.length ? d.feedback_30d.map((f) => <div key={f.action} className="row" style={{ justifyContent: 'space-between' }}><span>{f.action.replace('_', ' ')}</span><b>{fmtInt(f.n)}</b></div>) : <div className="dim">No feedback recorded.</div>}
                <div className="dim" style={{ marginTop: 8 }}>The false-positive rate cannot be measured without trustworthy labels; the counts above are analyst dispositions, not accuracy.</div>
              </Panel>
            </div>
            {d.drift?.worst_features && <Panel title="Drift detail" sub={`${fmtInt(d.drift.n)} recent windows`}>{d.drift.worst_features.map(([f, v]: [string, number]) => <div key={f} className="row" style={{ justifyContent: 'space-between' }}><span className="mono">{f}</span><b>{v.toFixed(2)}</b></div>)}</Panel>}
            <Panel title="Recent runs" flush><DataTable dense cols={runCols} rows={d.recent_runs} rowKey={(r, i) => `${r.started_at}${i}`} maxHeight={340} /></Panel>
            <div className="dim">Traffic data last seen {fmtFull(d.traffic_latest)} ({fmtAge(now - d.traffic_latest)}).</div>
          </div>)
      }}</Async>
    </div>
  )
}
