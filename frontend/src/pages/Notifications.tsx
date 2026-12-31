import { useEffect, useState } from 'react'
import { Async, DataTable, PageHead, Panel, type Col } from '@/ui'
import { useApi } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { useMlPost } from '@/lib/ml'
import { fmtAge, fmtInt } from '@/lib/format'
import { useNowSec } from '@/lib/scope'
import { EnvironmentsEditor, OpsPolicyEditor, OverridesEditor, UpdatesEditor, type Override } from './PolicyEditors'

interface Ch { id: string; kind: string; name: string; enabled: boolean; configured: boolean; min_severity: string }
interface Route { mode: 'immediate' | 'digest' | 'none'; channels: string[]; digest_minutes?: number; escalate_after_min?: number }
interface S { routing: Record<string, Route>; throttle: { max_immediate_per_channel_per_hour: number }; delivery: { max_attempts: number; base_delay_sec: number; max_delay_sec: number; timeout_sec: number }; escalation: { channels: string[] }; max_age_min: number; overrides: Override[]; environments: Record<string, string[]>; updates: { on_resolve: boolean; on_assign: boolean; channels: string[] } }
interface D { channels: Ch[]; settings: S; health: any[]; secrets_note: string }
const SEVS = ['critical', 'high', 'medium', 'low', 'informational']

export default function Notifications() {
  const { can } = useAuth(); const now = useNowSec(); const edit = can('settings.edit')
  const q = useApi<D>('/api/v4/ml/notify/settings', {}, { refetchMs: 20_000 })
  const save = useMlPost('/api/v4/ml/notify/settings/update'); const test = useMlPost('/api/v4/ml/notify/test')
  const [s, setS] = useState<S | null>(null); const [ch, setCh] = useState<Ch[] | null>(null); const [msg, setMsg] = useState<{ ok: boolean; t: string } | null>(null)
  useEffect(() => { if (q.data && !s) { setS(structuredClone(q.data.data.settings)); setCh(structuredClone(q.data.data.channels)) } }, [q.data, s])
  const dirty = !!q.data && !!s && (JSON.stringify(s) !== JSON.stringify(q.data.data.settings) || JSON.stringify(ch) !== JSON.stringify(q.data.data.channels))
  const doSave = () => save.mutate({ settings: s, channels: ch!.map((c) => ({ id: c.id, enabled: c.enabled, min_severity: c.min_severity })) }, {
    onSuccess: () => { setMsg({ ok: true, t: 'Saved. The change is recorded in the audit trail.' }); setS(null) }, onError: (e) => setMsg({ ok: false, t: (e as Error).message }) })
  const doTest = (id: string) => test.mutate({ channel: id }, { onSuccess: () => setMsg({ ok: true, t: `Test queued for ${id}. Its real outcome appears under delivery history in the Alert Center; it is not reported as delivered until the provider confirms.` }), onError: (e) => setMsg({ ok: false, t: (e as Error).message }) })
  const setRoute = (sev: string, p: Partial<Route>) => setS((x) => (x ? { ...x, routing: { ...x.routing, [sev]: { ...x.routing[sev], ...p } } } : x))
  const health = (id: string) => q.data?.data.health.find((h) => h.channel_id === id)
  const chCols: Col<Ch>[] = [
    { key: 'name', header: 'Channel', render: (c) => <b>{c.name}</b> },
    { key: 'configured', header: 'Secret', render: (c) => <span className={`badge ${c.configured ? 'ok' : 'neutral'}`} title="The webhook URL / SMTP credentials live in Kubernetes Secrets and are never shown">{c.configured ? 'configured' : 'not configured'}</span> },
    { key: 'enabled', header: 'Enabled', render: (c) => <input type="checkbox" checked={c.enabled} disabled={!edit || (!c.configured && !c.enabled)} onChange={(e) => setCh((l) => l!.map((x) => (x.id === c.id ? { ...x, enabled: e.target.checked } : x)))} aria-label={`Enable ${c.name}`} /> },
    { key: 'min', header: 'Minimum severity', render: (c) => <select className="input" disabled={!edit} value={c.min_severity} onChange={(e) => setCh((l) => l!.map((x) => (x.id === c.id ? { ...x, min_severity: e.target.value } : x)))}>{SEVS.map((v) => <option key={v}>{v}</option>)}</select> },
    { key: 'health', header: 'Health (7 d)', render: (c) => { const h = health(c.id); return h ? <span className="dim">{fmtInt(h.sent)} sent · {fmtInt(h.pending)} pending · <span style={{ color: Number(h.dead) ? 'var(--bad)' : undefined }}>{fmtInt(h.dead)} dead</span>{h.last_sent ? ` · last ${fmtAge(now - h.last_sent)}` : ''}{Number(h.consecutive_failures) ? ` · ${h.consecutive_failures} failing in a row` : ''}</span> : <span className="dim">no activity</span> } },
    { key: 't', header: '', render: (c) => (edit ? <button className="btn sm" disabled={!c.configured || test.isPending || dirty} title={dirty ? 'Save first' : 'Sends one clearly labelled test message'} onClick={() => doTest(c.id)}>Send test</button> : null) },
  ]
  return (
    <div className="page">
      <PageHead title="Notifications" sub="Where alerts are sent, and how. In-app alerts always exist. Each channel is optional; credentials are provided through Kubernetes Secrets, never through this page." actions={edit ? <button className="btn primary" disabled={!dirty || save.isPending} onClick={doSave}>Save changes</button> : undefined} />
      {!edit && <div className="note" style={{ marginBottom: 12 }}>You can view this configuration. Changing it needs the settings.edit permission.</div>}
      {msg && <div className={`note ${msg.ok ? '' : 'warn'}`} style={{ marginBottom: 12 }} role="status">{msg.t}</div>}
      <Async q={q} what="notification settings" rows={6}>{(d) => (!s || !ch ? null : (
        <div className="stack">
          <Panel title="Channels" sub={d.secrets_note} flush><DataTable dense cols={chCols} rows={ch} rowKey={(c) => c.id} /></Panel>
          <Panel title="Severity routing" sub="What each severity does. Informational alerts are stored and shown, never sent." flush>
            <table className="tbl dense"><thead><tr><th>Severity</th><th>Mode</th><th>Channels</th><th>Digest every (min)</th><th>Escalate if unacknowledged (min)</th></tr></thead><tbody>
              {SEVS.map((sev) => { const r = s.routing[sev]; return (
                <tr key={sev}><td><span className={`badge ${sev}`}>{sev}</span></td>
                  <td><select className="input" disabled={!edit} value={r.mode} onChange={(e) => setRoute(sev, { mode: e.target.value as Route['mode'] })}><option value="immediate">Immediate</option><option value="digest">Digest</option><option value="none">In-app only</option></select></td>
                  <td>{r.mode === 'none' ? <span className="dim">none</span> : <div className="row wrap">{ch.map((c) => <label key={c.id} className="row" style={{ gap: 4 }}><input type="checkbox" disabled={!edit} checked={r.channels.includes('*') || r.channels.includes(c.id)} onChange={(e) => { const base = r.channels.includes('*') ? ch.map((x) => x.id) : r.channels; setRoute(sev, { channels: e.target.checked ? [...new Set([...base, c.id])] : base.filter((x) => x !== c.id) }) }} />{c.kind}</label>)}</div>}</td>
                  <td>{r.mode === 'digest' ? <input className="input" type="number" min={5} max={10080} style={{ width: 90 }} disabled={!edit} value={r.digest_minutes ?? 60} onChange={(e) => setRoute(sev, { digest_minutes: Number(e.target.value) })} /> : <span className="dim">n/a</span>}</td>
                  <td>{r.mode === 'immediate' ? <input className="input" type="number" min={1} max={1440} style={{ width: 90 }} disabled={!edit} placeholder="off" value={r.escalate_after_min ?? ''} onChange={(e) => setRoute(sev, { escalate_after_min: e.target.value ? Number(e.target.value) : undefined })} /> : <span className="dim">n/a</span>}</td></tr>) })}
            </tbody></table>
          </Panel>
          <div className="grid g-2">
            <Panel title="Throttling and staleness">
              <label className="row" style={{ justifyContent: 'space-between' }}><span>Max immediate messages per channel per hour<br /><span className="dim">Beyond this, alerts roll into the next digest instead of flooding the channel.</span></span><input className="input" type="number" min={1} max={1000} style={{ width: 90 }} disabled={!edit} value={s.throttle.max_immediate_per_channel_per_hour} onChange={(e) => setS({ ...s, throttle: { max_immediate_per_channel_per_hour: Number(e.target.value) } })} /></label>
              <label className="row" style={{ justifyContent: 'space-between', marginTop: 10 }}><span>Never notify about detections older than (min)<br /><span className="dim">Prevents a storm of stale alerts after downtime.</span></span><input className="input" type="number" min={5} max={1440} style={{ width: 90 }} disabled={!edit} value={s.max_age_min} onChange={(e) => setS({ ...s, max_age_min: Number(e.target.value) })} /></label>
            </Panel>
            <Panel title="Delivery and retries">
              {([['max_attempts', 'Attempts before a job is declared dead', 1, 20], ['base_delay_sec', 'First retry delay (s), doubling each time', 5, 3600], ['max_delay_sec', 'Longest retry delay (s)', 30, 86400], ['timeout_sec', 'Provider timeout (s)', 3, 60]] as const).map(([k, l, lo, hi]) => (
                <label key={k} className="row" style={{ justifyContent: 'space-between', marginBottom: 6 }}><span>{l}</span><input className="input" type="number" min={lo} max={hi} style={{ width: 90 }} disabled={!edit} value={s.delivery[k]} onChange={(e) => setS({ ...s, delivery: { ...s.delivery, [k]: Number(e.target.value) } })} /></label>))}
              <div className="dim">A job that exhausts its attempts is kept as “dead” (see Alert Center) and the alert is re-sent once through the other enabled channels.</div>
            </Panel>
          </div>
          <UpdatesEditor edit={edit} value={s.updates ?? { on_resolve: false, on_assign: false, channels: ['*'] }} onChange={(updates) => setS({ ...s, updates })} />
          <EnvironmentsEditor edit={edit} value={s.environments ?? {}} onChange={(environments) => setS({ ...s, environments })} />
          <OverridesEditor edit={edit} value={s.overrides ?? []} environments={Object.keys(s.environments ?? {})} onChange={(overrides) => setS({ ...s, overrides })} />
          <OpsPolicyEditor edit={edit} />
          <div className="dim">Every change on this page is recorded in the audit trail (who, what, when) without any credential.</div>
        </div>))}</Async>
    </div>
  )
}
