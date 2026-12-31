import { useEffect, useState } from 'react'
import { Async, DataTable, Drawer, Empty, PageHead, Panel, Tabs, type Col } from '@/ui'
import { useApi } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { useMlPost } from '@/lib/ml'
import { fmtAge, fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { useNowSec } from '@/lib/scope'

interface Param { key: string; label: string; type: 'int' | 'float'; default: number; min: number; max: number; unit?: string }
interface Rule { id: string; name: string; group: 'traffic' | 'threat'; category: string; description: string; required_telemetry: string[]; params: Param[]; severity_note: string; limitations: string
  enabled: boolean; params_effective: Record<string, number>; overridden: boolean; version: number | null; updated_by: string | null; updated_at: number | null; reason: string; mirrored: boolean }
interface Allow { id: string; rule_id: string; entity_type: string; entity: string; reason: string; created_by: string; created_at: number; expires_at: number; deleted: boolean }
interface Bt { id: string; requested_by: string; ts: number; rule_id: string; request: any; status: string; result: any; finished_at: number | null }

export default function Rules() {
  const { can } = useAuth(); const now = useNowSec()
  const q = useApi<{ rules: Rule[]; allow_active: number; note: string }>('/api/v4/ml/rules', {}, { refetchMs: 30_000 })
  const [tab, setTab] = useState<'rules' | 'allow' | 'backtests'>('rules'); const [open, setOpen] = useState<string | null>(null)
  const cols: Col<Rule>[] = [
    { key: 'name', header: 'Rule', render: (r) => <span><b>{r.name}</b><div className="dim mono" style={{ fontSize: 11 }}>{r.id}</div></span> },
    { key: 'group', header: 'Kind', render: (r) => <span className="tag" title={r.group === 'traffic' ? 'Applies per five-minute window to firewall traffic logs' : 'Correlates firewall threat events over a rolling 24 h horizon'}>{r.group === 'traffic' ? 'traffic' : 'threat'}</span> },
    { key: 'enabled', header: 'State', render: (r) => <span className={`badge ${r.enabled ? 'ok' : 'neutral'}`}>{r.enabled ? 'enabled' : 'disabled'}</span> },
    { key: 'params', header: 'Thresholds', wrap: true, render: (r) => (r.params.length ? <span className="dim">{r.params.map((p) => `${p.label}: ${fmtInt(r.params_effective[p.key])}${p.unit ? ` ${p.unit}` : ''}${r.params_effective[p.key] !== p.default ? ' *' : ''}`).join(' · ')}</span> : <span className="dim">none (on/off only)</span>) },
    { key: 'ov', header: 'Customised', render: (r) => (r.overridden ? <span title={r.reason}>{r.updated_by} · {fmtAge(now - (r.updated_at ?? now))}{r.mirrored ? '' : ' · applying…'}</span> : <span className="dim">defaults</span>) },
  ]
  return (
    <div className="page">
      <PageHead title="Detection Rules" sub="What each rule detects, what telemetry it needs, and what it cannot see. Thresholds can be tuned within safe bounds; every change is audited, and nothing here lowers a firewall severity or blocks anything." />
      <Tabs value={tab} onChange={setTab} items={[{ id: 'rules', label: 'Rules' }, { id: 'allow', label: 'Exceptions', count: q.data?.data.allow_active }, { id: 'backtests', label: 'Backtests' }]} />
      {tab === 'rules' && <Panel flush><Async q={q} what="detection rules" rows={8}>{(d) => (
        <>
          <DataTable dense cols={cols} rows={d.rules} rowKey={(r) => r.id} onRow={(r) => setOpen(r.id)} selected={open} maxHeight="calc(100vh - 260px)" />
          <div className="dim" style={{ padding: '6px 12px' }}>{d.note} * = differs from the default. Statistical and Isolation Forest detections are not rules and are managed through baselines and models.</div>
          {open && <RuleDrawer rule={d.rules.find((r) => r.id === open)!} onClose={() => setOpen(null)} canEdit={can('detection.edit')} canToggle={can('detection.toggle')} canTest={can('detection.test')} />}
        </>)}</Async></Panel>}
      {tab === 'allow' && <AllowPanel rules={q.data?.data.rules ?? []} canEdit={can('detection.edit')} />}
      {tab === 'backtests' && <BacktestPanel />}
    </div>
  )
}

function RuleDrawer({ rule, onClose, canEdit, canToggle, canTest }: { rule: Rule; onClose: () => void; canEdit: boolean; canToggle: boolean; canTest: boolean }) {
  const save = useMlPost('/api/v4/ml/rules/update'); const reset = useMlPost('/api/v4/ml/rules/reset'); const bt = useMlPost<{ id: string }>('/api/v4/ml/backtest')
  const hist = useApi<{ rows: { ts: number; actor: string; action: string; before: any; after: any; reason: string }[] }>('/api/v4/ml/rules/history', { rule_id: rule.id })
  const [vals, setVals] = useState<Record<string, number>>(rule.params_effective); const [enabled, setEnabled] = useState(rule.enabled); const [reason, setReason] = useState(''); const [hours, setHours] = useState(24)
  const [msg, setMsg] = useState<{ ok: boolean; t: string } | null>(null)
  useEffect(() => { setVals(rule.params_effective); setEnabled(rule.enabled) }, [rule])
  const changedParams = Object.fromEntries(rule.params.filter((p) => vals[p.key] !== rule.params_effective[p.key]).map((p) => [p.key, vals[p.key]]))
  const bad = rule.params.find((p) => !Number.isFinite(vals[p.key]) || vals[p.key] < p.min || vals[p.key] > p.max || (p.type === 'int' && !Number.isInteger(vals[p.key])))
  const dirty = Object.keys(changedParams).length > 0 || enabled !== rule.enabled
  const onErr = (e: unknown) => setMsg({ ok: false, t: (e as Error).message })
  return (
    <Drawer title={<span><b>{rule.name}</b><div className="dim mono" style={{ fontSize: 11 }}>{rule.id} · {rule.category}</div></span>} onClose={onClose}>
      <div className="stack">
        <div>{rule.description}</div>
        <div className="note"><b>Needs:</b> {rule.required_telemetry.join(', ')}<br /><b>Severity:</b> {rule.severity_note}<br /><b>Limits and blind spots:</b> {rule.limitations}</div>
        {msg && <div className={`note ${msg.ok ? '' : 'warn'}`} role="status">{msg.t}</div>}
        <label className="row" style={{ gap: 8 }}><input type="checkbox" checked={enabled} disabled={!canToggle} onChange={(e) => setEnabled(e.target.checked)} /><span>Rule enabled{!canToggle && <span className="dim"> (needs detection.toggle)</span>}</span></label>
        {rule.params.length > 0 && <table className="tbl dense"><thead><tr><th>Threshold</th><th className="r">Value</th><th className="r">Default</th><th className="r">Allowed range</th></tr></thead><tbody>
          {rule.params.map((p) => <tr key={p.key}><td>{p.label}{p.unit ? ` (${p.unit})` : ''}</td><td className="r"><input className="input" type="number" style={{ width: 130 }} step={p.type === 'int' ? 1 : 0.01} disabled={!canEdit} value={vals[p.key] ?? ''} onChange={(e) => setVals({ ...vals, [p.key]: e.target.value === '' ? NaN : Number(e.target.value) })} aria-label={p.label} /></td><td className="r dim">{fmtInt(p.default)}</td><td className="r dim">{fmtInt(p.min)} – {fmtInt(p.max)}</td></tr>)}</tbody></table>}
        {bad && <div className="note warn" role="alert">{bad.label} must be {bad.type === 'int' ? 'a whole number ' : ''}between {bad.min} and {bad.max}.</div>}
        {(canEdit || canToggle) && <>
          <textarea className="input" rows={2} style={{ width: '100%' }} placeholder="Reason for the change (required, kept in the audit trail)" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={300} aria-label="Reason" />
          <div className="row wrap">
            <button className="btn primary" disabled={!dirty || !!bad || reason.trim().length < 3 || save.isPending} onClick={() => { setMsg(null); save.mutate({ rule_id: rule.id, ...(Object.keys(changedParams).length ? { params: changedParams } : {}), ...(enabled !== rule.enabled ? { enabled } : {}), reason }, { onSuccess: () => { setReason(''); setMsg({ ok: true, t: 'Saved. The scorer picks it up within about two minutes.' }) }, onError: onErr }) }}>Save change</button>
            {rule.overridden && canEdit && canToggle && <button className="btn" disabled={reset.isPending} onClick={() => { setMsg(null); reset.mutate({ rule_id: rule.id, reason: reason.trim().length >= 3 ? reason : 'reset to defaults' }, { onSuccess: () => setMsg({ ok: true, t: 'Reset to defaults.' }), onError: onErr }) }}>Reset to defaults</button>}
          </div></>}
        {canTest && rule.group === 'traffic' && <div className="note"><b>Backtest</b> replays stored history in memory with your proposed values and shows how alert volume would change. Nothing is written to detections. There are no labels, so it measures volume, not accuracy.
          <div className="row wrap" style={{ marginTop: 6 }}><label className="row" style={{ gap: 4 }}>last<input className="input" type="number" min={1} max={24} style={{ width: 70 }} value={hours} onChange={(e) => setHours(Number(e.target.value))} />hours (max 24)</label>
            <button className="btn sm" disabled={!!bad || bt.isPending} onClick={() => { setMsg(null); bt.mutate({ rule_id: rule.id, hours, ...(Object.keys(changedParams).length ? { params: changedParams } : {}), ...(enabled !== rule.enabled ? { enabled } : {}) }, { onSuccess: () => setMsg({ ok: true, t: 'Backtest queued. See the Backtests tab for the result.' }), onError: onErr }) }}>Run backtest on these values</button></div></div>}
        {canTest && rule.group === 'threat' && <div className="dim">Threat-correlation rules work over a rolling 24 h horizon and are not backtested; new thresholds apply from the next correlation run.</div>}
        <Panel title="Change history" flush><DataTable dense cols={[{ key: 'ts', header: 'When', render: (r: any) => fmtFull(r.ts) }, { key: 'actor', header: 'Who' }, { key: 'action', header: 'Action' }, { key: 'chg', header: 'Change', wrap: true, render: (r: any) => <span className="dim mono" style={{ fontSize: 11 }}>{JSON.stringify(r.before)} → {JSON.stringify(r.after)}</span> }, { key: 'reason', header: 'Reason', wrap: true }]} rows={hist.data?.data.rows ?? []} rowKey={(_: any, i: number) => String(i)} empty={<Empty title="No changes yet" hint="This rule is on its defaults." />} /></Panel>
      </div>
    </Drawer>
  )
}

function AllowPanel({ rules, canEdit }: { rules: Rule[]; canEdit: boolean }) {
  const [inactive, setInactive] = useState(false)
  const q = useApi<{ rows: Allow[]; note: string }>('/api/v4/ml/allowlist', { include_inactive: inactive }, { refetchMs: 30_000 })
  const add = useMlPost('/api/v4/ml/allowlist/add'); const del = useMlPost('/api/v4/ml/allowlist/remove')
  const [f, setF] = useState({ rule_id: '*', entity_type: 'src', entity: '', reason: '', expires_days: 30 }); const [err, setErr] = useState<string | null>(null)
  const now = Math.floor(Date.now() / 1000)
  const cols: Col<Allow>[] = [
    { key: 'rule', header: 'Rule', render: (r) => (r.rule_id === '*' ? <b>all rules</b> : <span className="mono">{r.rule_id}</span>) },
    { key: 'entity', header: 'Applies to', render: (r) => <span><span className="tag">{r.entity_type}</span> <span className="mono">{r.entity}</span></span> },
    { key: 'reason', header: 'Reason', wrap: true }, { key: 'by', header: 'Added by', render: (r) => `${r.created_by} · ${fmtTime(r.created_at)}` },
    { key: 'exp', header: 'Expires', render: (r) => (r.deleted ? <span className="badge neutral">removed</span> : r.expires_at <= now ? <span className="badge neutral">expired</span> : fmtTime(r.expires_at)) },
    { key: 'x', header: '', render: (r) => (canEdit && !r.deleted && r.expires_at > now ? <button className="btn sm" disabled={del.isPending} onClick={() => del.mutate({ id: r.id })}>Remove</button> : null) },
  ]
  return (
    <div className="stack">
      {canEdit && <Panel title="Add an exception" sub="Scoped, reasoned and always expiring. A matching detection is kept and marked suppressed: visible and searchable, never notified.">
        <div className="row wrap" style={{ gap: 8 }}>
          <select className="input" value={f.rule_id} onChange={(e) => setF({ ...f, rule_id: e.target.value })} aria-label="Rule"><option value="*">All rules</option>{rules.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}</select>
          <select className="input" value={f.entity_type} onChange={(e) => setF({ ...f, entity_type: e.target.value })} aria-label="Entity type"><option value="src">Source address</option><option value="asset">Asset address</option><option value="cidr">Network (CIDR)</option></select>
          <input className="input" style={{ width: 170 }} placeholder={f.entity_type === 'cidr' ? '10.20.0.0/24' : '203.0.113.9'} value={f.entity} onChange={(e) => setF({ ...f, entity: e.target.value })} aria-label="Address" />
          <input className="input" style={{ width: 280 }} placeholder="Reason (for example: authorised vulnerability scanner)" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} aria-label="Reason" />
          <label className="row" style={{ gap: 4 }}>expires in<input className="input" type="number" min={1} max={365} style={{ width: 70 }} value={f.expires_days} onChange={(e) => setF({ ...f, expires_days: Number(e.target.value) })} />days</label>
          <button className="btn primary" disabled={add.isPending || !f.entity || f.reason.trim().length < 5} onClick={() => { setErr(null); add.mutate(f, { onSuccess: () => setF({ ...f, entity: '', reason: '' }), onError: (e) => setErr((e as Error).message) }) }}>Add exception</button>
        </div>
        {err && <div className="note warn" role="alert" style={{ marginTop: 6 }}>{err}</div>}
      </Panel>}
      <Panel title="Exceptions" sub={q.data?.data.note} actions={<label className="row" style={{ gap: 4 }}><input type="checkbox" checked={inactive} onChange={(e) => setInactive(e.target.checked)} />include removed and expired</label>} flush>
        <Async q={q} what="exceptions" rows={3}>{(d) => <DataTable dense cols={cols} rows={d.rows} rowKey={(r) => r.id} empty={<Empty title="No active exceptions" hint="Nothing is excluded from detection." />} />}</Async>
      </Panel>
    </div>
  )
}

function BacktestPanel() {
  const q = useApi<{ rows: Bt[] }>('/api/v4/ml/backtests', {}, { refetchMs: 10_000 })
  return (
    <Panel title="Backtests" sub="Each compares the current configuration with the proposed one over the same stored windows. Volume and changed entities only: no labels exist, so accuracy is not measured." flush>
      <Async q={q} what="backtests" rows={3}>{(d) => (d.rows.length ? <div className="stack" style={{ padding: 12 }}>{d.rows.map((b) => {
        const r = b.result
        return (
          <div key={b.id} className="note">
            <div className="row wrap" style={{ gap: 10 }}><b className="mono">{b.rule_id}</b><span className={`badge ${b.status === 'done' ? 'ok' : b.status === 'queued' ? 'warn' : b.status === 'partial' ? 'warn' : 'bad'}`}>{b.status}</span><span className="dim">requested by {b.requested_by} · {fmtFull(b.ts)} · {JSON.stringify(b.request.params)}{b.request.enabled === false ? ' · disabled' : ''} · {b.request.hours} h</span></div>
            {b.status === 'queued' && <div className="dim">Waiting for the scorer…</div>}
            {r && (r.status === 'done' || r.status === 'partial') && <table className="tbl dense" style={{ marginTop: 6 }}><thead><tr><th /><th className="r">Detections</th><th className="r">Per day</th><th>By severity</th></tr></thead><tbody>
              <tr><td>Current</td><td className="r">{fmtInt(r.current.detections)}</td><td className="r">{r.current.per_day}</td><td className="dim">{JSON.stringify(r.current.by_severity)}</td></tr>
              <tr><td>Proposed</td><td className="r">{fmtInt(r.proposed_result.detections)}</td><td className="r">{r.proposed_result.per_day}</td><td className="dim">{JSON.stringify(r.proposed_result.by_severity)}</td></tr>
              <tr><td><b>Change</b></td><td className="r"><b>{r.delta.detections > 0 ? '+' : ''}{fmtInt(r.delta.detections)}</b></td><td colSpan={2} className="dim">{r.delta.rule_entities_added.length ? `newly flagged: ${r.delta.rule_entities_added.join(', ')}. ` : ''}{r.delta.rule_entities_removed.length ? `no longer flagged: ${r.delta.rule_entities_removed.join(', ')}.` : ''} Covered {r.hours_covered} h.</td></tr></tbody></table>}
            {r && !['done', 'partial'].includes(r.status) && <div className="note warn" style={{ marginTop: 6 }}>{r.reason}</div>}
            {r?.status === 'partial' && <div className="dim">Stopped at its time budget before covering the full window.</div>}
          </div>) })}</div> : <Empty title="No backtests yet" hint="Open a traffic rule, change a value, and choose “Run backtest on these values”." />)}</Async>
    </Panel>
  )
}
