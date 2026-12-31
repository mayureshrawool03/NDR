import { useState } from 'react'
import { Async, DataTable, Panel, type Col } from '@/ui'
import { useAuth } from '@/lib/auth'
import { STATUS_RULE_TONE, STATUS_TEXT, label, parsePorts, splitList, useTi, useTiPost } from '@/lib/ti'
import { fmtTime } from '@/lib/format'
import { ErrorNote, Pill, TiHead } from './parts'
import { Unsupported } from './Findings'

export default function Coverage() {
  const cov = useTi<any>('coverage', {}, { stale: 15_000 })
  const { can } = useAuth()
  const scan = useTiPost('scan'), nt = useTi<any>('notify', {}, { stale: 30_000 }), upd = useTiPost('notify/update'), test = useTiPost('notify/test')
  const [open, setOpen] = useState<string | null>(null)
  return (
    <div className="page">
      <TiHead title="Detection Coverage and Rules" sub="Every detection, the telemetry it reads, its tunable thresholds, and what the advisories ask for that this platform cannot do. Thresholds are visible and editable; nothing is hidden in a model." actions={can('threat_intel.manage') ? <button className="btn sm" disabled={scan.isPending} onClick={() => scan.mutate({})}>{scan.isPending ? 'Scanning…' : 'Run a scan now'}</button> : null} />
      <div className="stack">
        {scan.data && <div className="note" role="status">Scan finished: {(scan.data as any).data.detections.new} new and {(scan.data as any).data.detections.updated} updated finding(s); {(scan.data as any).data.rules.filter((r: any) => r.status === 'error').length} rule error(s).</div>}
        <ErrorNote e={scan.error} />
        <Panel flush title="Detection rules" sub="Click a rule to see and tune its thresholds">
          <Async q={cov} what="the rules" rows={4}>{(d) => (
            <>
              <DataTable dense rows={d.rules} rowKey={(r: any) => r.id} onRow={(r: any) => setOpen(open === r.id ? null : r.id)} selected={open} cols={[
                { key: 'n', header: 'Rule', render: (r: any) => <b>{r.name}</b> }, { key: 'c', header: 'Group', render: (r: any) => label(r.category) },
                { key: 's', header: 'Last run', render: (r: any) => (!r.enabled ? <Pill>Disabled</Pill> : r.last_run ? <Pill tone={STATUS_RULE_TONE[r.last_run.status]}>{STATUS_TEXT[r.last_run.status] ?? r.last_run.status}</Pill> : <Pill>Not yet run</Pill>) },
                { key: 'f', header: 'Found', r: true, render: (r: any) => r.last_run?.found ?? '—' }, { key: 't', header: 'Telemetry', wrap: true, render: (r: any) => <span className="dim">{r.telemetry}</span> },
                { key: 'a', header: 'Advisory basis', wrap: true, render: (r: any) => <span className="dim">{r.advisory}</span> }] as Col<any>[]} />
              {open && <RuleEditor rule={d.rules.find((r: any) => r.id === open)} />}
            </>)}</Async>
        </Panel>
        <Unsupported />
        <Async q={cov} what="telemetry" rows={1}>{(d) => (
          <div className="grid g-2">
            <Panel title="Telemetry the NDR has">{<ul style={{ margin: '0 0 0 18px' }}>{d.telemetry_available.map((x: string) => <li key={x}>{x}</li>)}</ul>}</Panel>
            <Panel title="Telemetry the NDR does not have">{<ul style={{ margin: '0 0 0 18px' }}>{d.telemetry_absent.map((x: string) => <li key={x}>{x}</li>)}</ul>}</Panel>
          </div>)}</Async>
        <Panel title="Notifications" sub="Findings go to the channels configured on the Notifications page (Slack, Teams, webhook, e-mail). A channel receives a message only if it is enabled, configured and its minimum severity allows it.">
          <Async q={nt} what="notification settings" rows={1}>{(d) => (
            <div className="stack">
              <div className="row wrap">
                <label className="row"><input type="checkbox" checked={d.settings.enabled} disabled={!can('settings.edit')} onChange={(e) => upd.mutate({ enabled: e.target.checked })} /> Send CSIRT-Fin notifications</label>
                {(['min_ioc', 'min_outbound', 'min_other'] as const).map((k) => <label key={k} className="row dim">{k === 'min_ioc' ? 'IOC matches from' : k === 'min_outbound' ? 'Outbound and behaviour from' : 'API abuse from'}<select className="input" value={d.settings[k]} disabled={!can('settings.edit')} onChange={(e) => upd.mutate({ [k]: e.target.value })} aria-label={k}>{['low', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{s}</option>)}</select></label>)}
                <label className="row dim">At most <input className="input" style={{ width: 56 }} defaultValue={d.settings.max_per_hour} disabled={!can('settings.edit')} onBlur={(e) => Number(e.target.value) !== d.settings.max_per_hour && upd.mutate({ max_per_hour: Number(e.target.value) })} aria-label="Messages per hour" /> per channel per hour</label>
                {can('settings.edit') && <button className="btn sm" disabled={test.isPending} onClick={() => test.mutate({})}>Send a test message</button>}
              </div>
              {test.data && <div className="note">{(test.data as any).data.queued ? `Queued for ${(test.data as any).data.queued} channel(s); check the Notifications page for delivery.` : 'No channel is enabled and configured for this severity, so nothing was queued.'}</div>}
              <div className="dim" style={{ fontSize: 12 }}>{d.note} Messages: high-confidence IOC matches, suspicious outbound traffic, repeated beaconing, multiple correlated indicators, confirmed-compromise verdicts, block requests awaiting approval, possible website impact, failed health checks and failed enforcement actions.</div>
              <ErrorNote e={upd.error ?? test.error} />
            </div>)}</Async>
        </Panel>
      </div>
    </div>
  )
}

function RuleEditor({ rule }: { rule: any }) {
  const { can } = useAuth(); const upd = useTiPost('rules/update'), rst = useTiPost('rules/reset')
  const [vals, setVals] = useState<Record<string, string>>(() => Object.fromEntries(rule.spec.map((p: any) => [p.key, Array.isArray(rule.params[p.key]) ? rule.params[p.key].join(p.type === 'cidrs' ? '\n' : ', ') : String(rule.params[p.key])])))
  const [err, setErr] = useState<string | null>(null)
  const build = () => {
    const out: Record<string, unknown> = {}
    for (const p of rule.spec) {
      const v = vals[p.key] ?? ''
      if (p.type === 'int' || p.type === 'float') { const n = Number(v); if (!Number.isFinite(n)) { setErr(`${p.label} must be a number`); return null } out[p.key] = n }
      else if (p.type === 'ports') { const x = parsePorts(v); if (x === null) { setErr(`${p.label}: every port must be 1-65535`); return null } out[p.key] = x }
      else if (p.type === 'cidrs') out[p.key] = splitList(v)
      else out[p.key] = v === 'true'
    }
    setErr(null); return out
  }
  return (
    <div className="callout" style={{ margin: 12 }}>
      <b>{rule.name}</b><div className="dim" style={{ marginBottom: 6 }}>{rule.description}</div>
      <div className="stack" style={{ gap: 8 }}>{rule.spec.map((p: any) => (
        <label key={p.key} style={{ display: 'block' }}><span className="row" style={{ gap: 8 }}><b style={{ minWidth: 240 }}>{p.label}</b>
          {p.type === 'cidrs' ? <textarea className="input mono" rows={2} style={{ height: 'auto', width: 360 }} value={vals[p.key]} onChange={(e) => setVals({ ...vals, [p.key]: e.target.value })} disabled={!can('detection.edit')} /> : <input className="input" style={{ width: 220 }} value={vals[p.key]} onChange={(e) => setVals({ ...vals, [p.key]: e.target.value })} disabled={!can('detection.edit')} />}
          <span className="dim">default {Array.isArray(rule.defaults[p.key]) ? rule.defaults[p.key].join(', ') || 'none' : String(rule.defaults[p.key])}{p.min != null ? `; ${p.min} to ${p.max}` : ''}</span></span><span className="dim" style={{ fontSize: 12 }}>{p.help}</span></label>))}</div>
      <div className="row wrap" style={{ marginTop: 8 }}>
        {can('detection.edit') && <button className="btn sm primary" disabled={upd.isPending} onClick={() => { const p = build(); if (p) upd.mutate({ id: rule.id, params: p }) }}>Save thresholds</button>}
        {can('detection.edit') && <button className="btn sm" disabled={rst.isPending} onClick={() => rst.mutate({ id: rule.id })}>Reset to advisory defaults</button>}
        {can('detection.toggle') && <button className="btn sm" disabled={upd.isPending} onClick={() => upd.mutate({ id: rule.id, enabled: !rule.enabled })}>{rule.enabled ? 'Disable rule' : 'Enable rule'}</button>}
        {rule.last_run && <span className="dim">Last run: {rule.last_run.detail} ({rule.last_run.ms} ms)</span>}
      </div>
      <ErrorNote e={err ? new Error(err) : (upd.error ?? rst.error)} />
      {!can('detection.edit') && <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>Editing thresholds needs the detection.edit permission.</div>}
      <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>Changes are audited and take effect on the next scan. {fmtTime(Math.floor(Date.now() / 1000))}</div>
    </div>
  )
}
