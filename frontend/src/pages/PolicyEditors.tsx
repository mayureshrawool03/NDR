import { useEffect, useState } from 'react'
import { Panel } from '@/ui'
import { useApi } from '@/lib/queries'
import { useMlPost } from '@/lib/ml'
import type { OpsSettings, OpsStatus } from './OpsPanel'

const SEVS = ['critical', 'high', 'medium', 'low', 'informational']
const DIRS = ['inbound', 'outbound', 'east_west', 'unknown']
export interface Override { name: string; match: { categories?: string[]; directions?: string[]; environments?: string[]; assets?: string[] }; mode: 'immediate' | 'none'; min_severity?: string; channels?: string[] }
export interface PolicyExtra { overrides: Override[]; environments: Record<string, string[]>; updates: { on_resolve: boolean; on_assign: boolean; channels: string[] } }
const list = (t: string) => t.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)

/** Named address groups (CIDR lists) that overrides can match on. Nothing is inferred: an "environment" exists only if an administrator defines it here. */
export function EnvironmentsEditor({ value, onChange, edit }: { value: PolicyExtra['environments']; onChange: (v: PolicyExtra['environments']) => void; edit: boolean }) {
  const [name, setName] = useState('')
  const rename = (from: string, to: string) => { const out: PolicyExtra['environments'] = {}; for (const [k, v] of Object.entries(value)) out[k === from ? to : k] = v; onChange(out) }
  return (
    <Panel title="Environments" sub="Name your address ranges (for example production, dmz, lab) so policy overrides can target them. Not inferred from hostnames or zones.">
      {Object.entries(value).map(([k, cidrs]) => (
        <div key={k} className="row" style={{ marginBottom: 6, gap: 8, alignItems: 'flex-start' }}>
          <input className="input" style={{ width: 130 }} disabled={!edit} value={k} onChange={(e) => e.target.value && rename(k, e.target.value)} aria-label="Environment name" />
          <textarea className="input" rows={2} style={{ flex: 1 }} disabled={!edit} defaultValue={cidrs.join(', ')} onBlur={(e) => onChange({ ...value, [k]: list(e.target.value) })} placeholder="10.20.0.0/16, 10.30.5.4" aria-label={`${k} addresses`} />
          {edit && <button className="btn sm ghost" onClick={() => { const { [k]: _gone, ...rest } = value; onChange(rest) }}>Remove</button>}
        </div>))}
      {Object.keys(value).length === 0 && <div className="dim" style={{ marginBottom: 8 }}>No environments defined.</div>}
      {edit && <div className="row"><input className="input" style={{ width: 160 }} placeholder="new environment name" value={name} onChange={(e) => setName(e.target.value)} /><button className="btn sm" disabled={!/^[A-Za-z0-9_-]{1,32}$/.test(name) || name in value} onClick={() => { onChange({ ...value, [name]: [] }); setName('') }}>Add</button></div>}
      <div className="dim" style={{ marginTop: 6 }}>IPv4 addresses and CIDR ranges only. Changes apply after “Save changes”.</div>
    </Panel>
  )
}

/** Ordered policy overrides: the first matching rule wins. A "none" override is recorded on the alert as a visible decision; nothing is dropped silently. */
export function OverridesEditor({ value, onChange, environments, edit }: { value: Override[]; onChange: (v: Override[]) => void; environments: string[]; edit: boolean }) {
  const set = (i: number, p: Partial<Override>) => onChange(value.map((o, k) => (k === i ? { ...o, ...p } : o)))
  const setMatch = (i: number, p: Partial<Override['match']>) => set(i, { match: Object.fromEntries(Object.entries({ ...value[i].match, ...p }).filter(([, v]) => v && (v as string[]).length)) as Override['match'] })
  const move = (i: number, d: number) => { const v = [...value]; const j = i + d; if (j < 0 || j >= v.length) return; [v[i], v[j]] = [v[j], v[i]]; onChange(v) }
  return (
    <Panel title="Policy overrides" sub="Route by category, direction, environment or address instead of severity alone. The first matching rule wins; order matters." actions={edit ? <button className="btn sm" disabled={value.length >= 50} onClick={() => onChange([...value, { name: `override ${value.length + 1}`, match: { categories: [] }, mode: 'immediate', min_severity: 'medium' }])}>Add override</button> : undefined}>
      {value.length === 0 && <div className="dim">No overrides: routing follows severity only.</div>}
      {value.map((o, i) => (
        <div key={i} className="note" style={{ marginBottom: 8 }}>
          <div className="row wrap" style={{ gap: 8, marginBottom: 6 }}>
            <b>{i + 1}.</b><input className="input" style={{ width: 200 }} disabled={!edit} value={o.name} onChange={(e) => set(i, { name: e.target.value })} aria-label="Override name" />
            <select className="input" disabled={!edit} value={o.mode} onChange={(e) => set(i, { mode: e.target.value as Override['mode'] })} aria-label="Mode"><option value="immediate">Notify immediately</option><option value="none">Do not notify (recorded on the alert)</option></select>
            {o.mode === 'immediate' && <label className="row" style={{ gap: 4 }}>at least<select className="input" disabled={!edit} value={o.min_severity ?? 'medium'} onChange={(e) => set(i, { min_severity: e.target.value })}>{SEVS.map((s) => <option key={s}>{s}</option>)}</select></label>}
            {edit && <span className="row" style={{ marginLeft: 'auto' }}><button className="btn sm ghost" disabled={i === 0} onClick={() => move(i, -1)} aria-label="Move up">↑</button><button className="btn sm ghost" disabled={i === value.length - 1} onClick={() => move(i, 1)} aria-label="Move down">↓</button><button className="btn sm ghost" onClick={() => onChange(value.filter((_, k) => k !== i))}>Remove</button></span>}
          </div>
          <div className="row wrap" style={{ gap: 12 }}>
            <label>Categories<br /><input className="input" style={{ width: 240 }} disabled={!edit} defaultValue={(o.match.categories ?? []).join(', ')} onBlur={(e) => setMatch(i, { categories: list(e.target.value) })} placeholder="port_scan, critical_exploit_attempt" /></label>
            <label>Addresses<br /><input className="input" style={{ width: 220 }} disabled={!edit} defaultValue={(o.match.assets ?? []).join(', ')} onBlur={(e) => setMatch(i, { assets: list(e.target.value) })} placeholder="10.20.0.0/24, 10.1.1.5" /></label>
            <div>Directions<br /><span className="row wrap">{DIRS.map((d) => <label key={d} className="row" style={{ gap: 3 }}><input type="checkbox" disabled={!edit} checked={(o.match.directions ?? []).includes(d)} onChange={(e) => setMatch(i, { directions: e.target.checked ? [...(o.match.directions ?? []), d] : (o.match.directions ?? []).filter((x) => x !== d) })} />{d}</label>)}</span></div>
            <div>Environments<br /><span className="row wrap">{environments.length ? environments.map((en) => <label key={en} className="row" style={{ gap: 3 }}><input type="checkbox" disabled={!edit} checked={(o.match.environments ?? []).includes(en)} onChange={(e) => setMatch(i, { environments: e.target.checked ? [...(o.match.environments ?? []), en] : (o.match.environments ?? []).filter((x) => x !== en) })} />{en}</label>) : <span className="dim">define one above</span>}</span></div>
          </div>
        </div>))}
      <div className="dim">All listed criteria must match (AND). An override needs at least one criterion. Channels follow the severity routing above.</div>
    </Panel>
  )
}

export function UpdatesEditor({ value, onChange, edit }: { value: PolicyExtra['updates']; onChange: (v: PolicyExtra['updates']) => void; edit: boolean }) {
  return (
    <Panel title="Analyst updates" sub="Short follow-up messages when an analyst acts. Off by default.">
      <label className="row" style={{ gap: 6, marginBottom: 6 }}><input type="checkbox" disabled={!edit} checked={value.on_resolve} onChange={(e) => onChange({ ...value, on_resolve: e.target.checked })} />Send a message when an alert is resolved</label>
      <label className="row" style={{ gap: 6 }}><input type="checkbox" disabled={!edit} checked={value.on_assign} onChange={(e) => onChange({ ...value, on_assign: e.target.checked })} />Send a message when an alert is assigned</label>
    </Panel>
  )
}

const OPS_LABELS: Record<string, string> = { traffic_stale_sec: 'Traffic telemetry stale after (s)', threat_stale_sec: 'Threat telemetry stale after (s, 0 = not monitored)', kafka_poll_stale_sec: 'Kafka consumer not polling for (s)', scorer_stale_sec: 'No successful scoring run for (s)',
  detection_lag_sec: 'Detection lag above (s)', backlog_max: 'Pending notifications above', backlog_age_sec: 'Oldest pending notification older than (s)', dead_recent_sec: 'Count failed notifications from the last (s)', channel_fail_consecutive: 'Channel failing after N consecutive failures', heartbeat_stale_sec: 'Notifier heartbeat missing for (s)' }

/** Policy for operational notices (telemetry loss, pipeline and delivery failures). Separate from security alert routing. */
export function OpsPolicyEditor({ edit }: { edit: boolean }) {
  const q = useApi<OpsStatus>('/api/v4/ml/ops', {}, { stale: 30_000 })
  const save = useMlPost('/api/v4/ml/ops/settings/update')
  const [s, setS] = useState<OpsSettings | null>(null); const [msg, setMsg] = useState<{ ok: boolean; t: string } | null>(null)
  useEffect(() => { if (q.data && !s) setS(structuredClone(q.data.data.settings)) }, [q.data, s])
  if (!s) return <Panel title="Operational alerts policy">{q.isError ? <div className="note warn">{(q.error as Error).message}</div> : <div className="dim">Loading…</div>}</Panel>
  const dirty = JSON.stringify(s) !== JSON.stringify(q.data!.data.settings)
  return (
    <Panel title="Operational alerts policy" sub="Messages about the NDR itself (stale telemetry, Kafka or ClickHouse trouble, scorer or notifier failure, failing channels). Separate from security alert routing; never sent into a channel that is itself failing."
      actions={edit ? <button className="btn primary sm" disabled={!dirty || save.isPending} onClick={() => save.mutate({ settings: s }, { onSuccess: () => { setMsg({ ok: true, t: 'Saved.' }); setS(null) }, onError: (e) => setMsg({ ok: false, t: (e as Error).message }) })}>Save operational policy</button> : undefined}>
      {msg && <div className={`note ${msg.ok ? '' : 'warn'}`} role="status" style={{ marginBottom: 8 }}>{msg.t}</div>}
      <div className="row wrap" style={{ gap: 16, marginBottom: 10 }}>
        <label className="row" style={{ gap: 6 }}><input type="checkbox" disabled={!edit} checked={s.enabled} onChange={(e) => setS({ ...s, enabled: e.target.checked })} />Send operational notices</label>
        <label className="row" style={{ gap: 6 }}>Minimum severity<select className="input" disabled={!edit} value={s.min_severity} onChange={(e) => setS({ ...s, min_severity: e.target.value })}>{SEVS.map((v) => <option key={v}>{v}</option>)}</select></label>
        <label className="row" style={{ gap: 6 }}>Remind every (h, 0 = never)<input className="input" type="number" min={0} max={168} style={{ width: 70 }} disabled={!edit} value={s.renotify_hours} onChange={(e) => setS({ ...s, renotify_hours: Number(e.target.value) })} /></label>
        <label className="row" style={{ gap: 6 }}><input type="checkbox" disabled={!edit} checked={s.send_recovery} onChange={(e) => setS({ ...s, send_recovery: e.target.checked })} />Send a recovery notice</label>
      </div>
      <table className="tbl dense"><tbody>{Object.keys(OPS_LABELS).map((k) => <tr key={k}><td>{OPS_LABELS[k]}</td><td className="r"><input className="input" type="number" style={{ width: 100 }} disabled={!edit} value={s.thresholds[k]} onChange={(e) => setS({ ...s, thresholds: { ...s.thresholds, [k]: Number(e.target.value) } })} /></td></tr>)}</tbody></table>
      <div className="dim" style={{ marginTop: 6 }}>Findings below the minimum severity stay visible on Data Health; they are never discarded. A condition must stay clear for {s.resolve_after_sec} s before it is resolved, so flapping does not spam the channel.</div>
    </Panel>
  )
}
