// Security Alerts & Incident Command Center (route /critical). Replaces the old Critical Alerts list; the old page remains at /critical/legacy.
// Layout: header + live status, severity cards, Top 10 critical, four severity sections, active/recent/resolved activity, then trends and top lists.
// Every number comes from POST /api/v4/command/*; this file only arranges and formats.
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ChevronDown, ChevronRight, Download, Radio, UserPlus } from 'lucide-react'
import { Async, Empty, PageHead, Panel, Pager, Rank } from '@/ui'
import { EChart, TOOLTIP } from '@/charts/EChart'
import { useAuth } from '@/lib/auth'
import { useApi } from '@/lib/queries'
import { useMlPost } from '@/lib/ml'
import { useScope } from '@/lib/scope'
import { fmtAxis, fmtFull, fmtInt, fmtTime, TZ } from '@/lib/format'
import { SEVS, SEV_LABEL, SORTS, downloadText, fetchAllRows, rowsToCsv, shortDur, useClock, useCommand, useLive, type ListData, type Overview, type PipelineStatus, type Row, type Sev } from '@/lib/command'
import { AlertCard, AlertRow, KpiCard, StateBadge } from './command/parts'
import Investigate from './command/Investigate'
import IpDrawer from './command/IpDrawer'

type Gate = { activity?: 'ACTIVE'; state?: 'RESOLVED' }
const WINDOWS = [{ s: 300, l: '5 min' }, { s: 900, l: '15 min' }, { s: 1800, l: '30 min' }, { s: 3600, l: '1 hour' }]
const winStore = () => { try { const n = Number(localStorage.getItem('ndr4.activeWindow')); return WINDOWS.some((w) => w.s === n) ? n : 300 } catch { return 300 } }

export default function CommandCenter() {
  const [sp, setSp] = useSearchParams()
  const [win, setWin] = useState(winStore)
  const [sort, setSort] = useState('priority'), [withResolved, setWithResolved] = useState(false)
  const [gate, setGate] = useState<Gate>({}), [sevFocus, setSevFocus] = useState<Sev | null>(null)
  const live = useLive(true)
  const extra = { active_window_sec: win }
  const ov = useCommand<Overview>('overview', { ...extra, sort, include_resolved: withResolved }, { refetchMs: live.connected ? 60_000 : 30_000 })
  const st = useCommand<PipelineStatus>('status', extra, { refetchMs: 15_000 })
  const fetchedAt = ov.dataUpdatedAt || Date.now()

  const alertId = sp.get('alert'), ipSel = sp.get('ip')
  const [openRow, setOpenRow] = useState<Row | null>(null)
  const patch = (k: string, v: string | null) => setSp((p) => { const n = new URLSearchParams(p); v ? n.set(k, v) : n.delete(k); return n }, { replace: false })
  const open = (r: Row) => { setOpenRow(r); patch('alert', r.id) }
  const closeAlert = () => { setOpenRow(null); patch('alert', null) }
  const setIp = (ip: string | null) => patch('ip', ip)
  const jump = (sev: Sev) => document.getElementById(`sec-${sev}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' })

  return (
    <div className="page cmd">
      <PageHead title="Security Alerts & Incident Command Center"
        sub={<>Detection severity and attack activity are separate: a critical alert can be resolved, and a medium alert can still be happening. Times in {TZ}.</>}
        actions={<div className="row wrap" style={{ gap: 8 }}>
          <label className="dim row" style={{ gap: 4 }} title="An alert with no event for longer than this, while the feed is fresh, is shown as STOPPED (inactivity suspected). Silence never means ended."><span>Inactivity threshold</span>
            <select className="select" value={win} onChange={(e) => { const n = Number(e.target.value); setWin(n); try { localStorage.setItem('ndr4.activeWindow', String(n)) } catch { /* private mode */ } }} aria-label="Inactivity threshold">{WINDOWS.map((w) => <option key={w.s} value={w.s}>{w.l}</option>)}</select></label>
          <LiveBadge connected={live.connected} q={ov} />
        </div>} />
      <StatusBar st={st.data?.data} ov={ov.data?.data} live={live.connected} />

      <Async q={ov} what="the command center" rows={8}>{(d) => (
        <div className="stack">
          {d.truncated && <div className="note warn">More than 5,000 alerts overlap this range; the newest 5,000 are loaded. Narrow the time range for complete counts.</div>}
          {/* 1 — severity cards */}
          <div className="cmd-kpis">
            {SEVS.map((s) => <KpiCard key={s} id={s} mode="severity" sev={s} label={`${SEV_LABEL[s]} alerts`} card={d.cards[s]} active={sevFocus === s} onClick={() => { setSevFocus(sevFocus === s ? null : s); if (sevFocus !== s) jump(s) }} />)}
            <KpiCard id="active" mode="active" label="Active attacks" card={d.cards.active} active={gate.activity === 'ACTIVE'} onClick={() => setGate(gate.activity ? {} : { activity: 'ACTIVE' })} />
            <KpiCard id="resolved" mode="resolved" label="Resolved attacks" card={d.cards.resolved} active={gate.state === 'RESOLVED'} onClick={() => setGate(gate.state ? {} : { state: 'RESOLVED' })} />
          </div>
          {(gate.activity || gate.state || sevFocus) && <div className="row wrap"><span className="dim">Filtering the severity sections:</span>{sevFocus && <button className="chip" onClick={() => setSevFocus(null)}><b>severity</b> {sevFocus} ×</button>}{gate.activity && <button className="chip" onClick={() => setGate({})}><b>activity</b> active ×</button>}{gate.state && <button className="chip" onClick={() => setGate({})}><b>state</b> resolved ×</button>}</div>}

          {/* 2 — top 10 */}
          <Panel title={<span>Top 10 critical alerts</span>} sub={`${fmtInt(d.top10.total_open_critical)} critical alert${d.top10.total_open_critical === 1 ? '' : 's'} ${withResolved ? 'in range' : 'still open'} · ranked by ${SORTS.find((x) => x.id === sort)?.label.toLowerCase()}`} className="top10"
            actions={<div className="row wrap" style={{ gap: 8 }}><label className="row dim" style={{ gap: 4 }}><input type="checkbox" checked={withResolved} onChange={(e) => setWithResolved(e.target.checked)} /> include resolved</label><select className="select" value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort Top 10">{SORTS.map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}</select></div>}>
            {d.top10.rows.length === 0
              ? <Empty title="No open critical alerts in this time range" hint={d.telemetry.fresh === false ? 'The telemetry feed is stale, so this does not mean the network is clean.' : 'Based on alerts and findings the platform produced; detections it cannot make are not covered.'} />
              : <div className="acards">{d.top10.rows.map((r, i) => <AlertCard key={r.id} r={r} rank={i + 1} fetchedAt={fetchedAt} onOpen={open} onIp={setIp} selected={alertId === r.id} />)}</div>}
            <details className="dim" style={{ marginTop: 8 }}><summary>How the Top 10 is chosen</summary><p style={{ margin: '4px 0 0' }}>Open critical alerts, ordered by the sort above. The default priority adds, to the risk score (or a severity baseline where none is recorded), a bonus for current activity, destination asset criticality, a threat-intelligence indicator match, escalation and event volume. The terms are listed under each alert's Details.</p></details>
          </Panel>

          {/* 3 — severity sections */}
          {SEVS.map((s) => <SeveritySection key={s} sev={s} total={d.cards[s].total} gate={gate} dim={sevFocus != null && sevFocus !== s} win={win} onOpen={open} onIp={setIp} defaultOpen={s === 'critical' || s === 'high' || sevFocus === s} />)}

          {/* 4 — activity */}
          <div className="two-col">
            <Panel title="Active attack timeline" sub={`${fmtInt(d.cards.active.total)} active · bars run from first detection to now`}><Swimlane rows={d.active_attacks} from={d.window.from} to={d.window.to} onOpen={open} fetchedAt={fetchedAt} /></Panel>
            <Panel title="Recent attack activity" sub="newest last event first" flush>
              <ul className="feed">{d.recent_activity.map((r) => <li key={r.id} onClick={() => open(r)}><span className={`badge ${r.severity}`}>{r.severity}</span> <b>{r.name}</b> <span className="mono dim">{r.src_ip ?? '?'} → {r.dst_ip ?? '?'}</span><span className="grow" /><StateBadge state={r.life.state} small /><span className="dim num" title={fmtFull(r.last_seen)}>{fmtTime(r.last_seen)}</span></li>)}{!d.recent_activity.length && <li className="dim">No alerts in this range.</li>}</ul>
            </Panel>
          </div>
          <Panel title="Resolved attack history" sub="records are kept after resolution" flush>
            <ul className="feed">{d.resolved_history.map((r) => <li key={r.id} onClick={() => open(r)}><span className={`badge ${r.severity}`}>{r.severity}</span> <b>{r.name}</b> <span className="mono dim">{r.src_ip ?? '?'} → {r.dst_ip ?? '?'}</span><span className="grow" /><span className="dim">{r.life.workflow === 'false_positive' ? 'false positive' : 'resolved'} {r.life.ended_at ? fmtTime(r.life.ended_at) : ''}</span><span className="dim num">ran {shortDur(r.life.duration_sec)}</span></li>)}{!d.resolved_history.length && <li className="dim">Nothing has been resolved in this range.</li>}</ul>
          </Panel>

          {/* 5 — trends and top lists */}
          <div className="two-col">
            <Panel title="Threat trends" sub="alerts first detected per interval"><EChart height={220} ariaLabel="Alerts per interval by severity" deps={[d.trends]} build={(t) => ({
              grid: { left: 36, right: 10, top: 24, bottom: 24 }, legend: { top: 0, textStyle: { color: t.text2 } }, tooltip: { ...TOOLTIP(t), trigger: 'axis' },
              xAxis: { type: 'time', axisLabel: { color: t.text3, formatter: (v: number) => fmtAxis(v, d.window.to - d.window.from) } }, yAxis: { type: 'value', minInterval: 1, axisLabel: { color: t.text3 }, splitLine: { lineStyle: { color: t.line } } },
              series: SEVS.map((s) => ({ name: SEV_LABEL[s], type: 'bar', stack: 'sev', itemStyle: { color: t.sev[s] }, barMaxWidth: 22, data: d.trends.buckets.map((b) => [b.t * 1000, b[s]]) })) })} /></Panel>
            <Panel title="Most targeted hosts" sub="by alerts, critical first"><Rank items={d.top_targets.map((x) => ({ key: x.key, label: <span className="mono">{x.key}</span>, value: x.alerts, sub: `${x.critical} critical · ${x.active} active`, color: x.critical ? 'var(--sev-critical)' : undefined }))} onSelect={(k) => setIp(/^[0-9a-f:.]+$/i.test(k) ? k : (d.top_targets.find((x) => x.key === k)?.ip ?? null))} empty="No targets in this range." /></Panel>
          </div>
          <div className="two-col">
            <Panel title="Most suspicious source IPs" sub="click for correlated activity"><Rank items={d.top_sources.map((x) => ({ key: x.key, label: <span className="mono">{x.key}</span>, value: x.alerts, sub: `${x.critical} critical · ${x.active} active${x.max_risk ? ` · max risk ${Math.round(x.max_risk)}` : ''}`, color: x.critical ? 'var(--sev-critical)' : undefined }))} onSelect={setIp} empty="No sources in this range." /></Panel>
            <Panel title="Top affected applications" sub="medium+ firewall threat events"><Rank items={d.top_applications.map((x) => ({ key: x.application, value: x.events }))} empty="No application is recorded on threat events in this range." /></Panel>
          </div>
          <div className="note">{d.notes.map((n) => <div key={n}>{n}</div>)}</div>
        </div>)}</Async>

      {(openRow || alertId) && <Investigate row={openRow ?? ({ id: alertId!, name: 'Alert', severity: 'critical' } as Row)} onClose={closeAlert} onIp={setIp} onOpen={open} />}
      {ipSel && <IpDrawer ip={ipSel} onClose={() => setIp(null)} onIp={setIp} onOpen={open} />}
    </div>
  )
}

// ---------------------------------------------------------------- header pieces
function LiveBadge({ connected, q }: { connected: boolean; q: { dataUpdatedAt: number; isFetching: boolean } }) {
  const now = useClock()
  const age = q.dataUpdatedAt ? Math.max(0, now - Math.floor(q.dataUpdatedAt / 1000)) : null
  return <span className={`livebadge ${connected ? 'on' : 'off'}`} title={connected ? 'Connected to the live event stream. The page refreshes when new events are ingested.' : 'The live stream is disconnected; the page is polling every 30 s.'}><Radio size={13} />{connected ? 'LIVE' : 'POLLING'}<span className="dim">{q.isFetching ? 'updating…' : age != null ? `updated ${shortDur(age)} ago` : ''}</span></span>
}
function Dot({ ok }: { ok: boolean | null }) { return <i className={`sdot ${ok === true ? 'ok' : ok === false ? 'bad' : 'na'}`} /> }
function StatusBar({ st, ov, live }: { st?: PipelineStatus; ov?: Overview; live: boolean }) {
  const t = st?.telemetry ?? ov?.telemetry
  const age = (a: number | null | undefined) => (a == null ? 'Not available' : `${shortDur(a)} ago`)
  const stale = t?.fresh === false, unknown = t?.fresh === null && !!t
  return (
    <div className="statusbar" role="status">
      <span title="Newest event in the firewall traffic or threat feed"><Dot ok={t ? t.fresh : null} /> Last data received <b>{t?.newest ? fmtTime(t.newest) : 'Not available'}</b> <span className="dim">({age(t?.age_sec)})</span></span>
      <span title={st?.ingestion.error ?? 'Kafka consumers that load firewall logs into ClickHouse'}><Dot ok={st?.ingestion.ok ?? null} /> Sensors / ingestion <b>{st?.ingestion.ok == null ? 'unknown' : st.ingestion.ok ? 'healthy' : 'degraded'}</b>{st && st.ingestion.consumers.length > 0 && <span className="dim"> ({st.ingestion.consumers.filter((c) => c.healthy).length}/{st.ingestion.consumers.length} consumers)</span>}</span>
      <span title={st?.alert_engine.open_issues.map((i) => i.title).join('; ') || 'Notifier / alert engine heartbeat'}><Dot ok={st?.alert_engine.ok ?? null} /> Alert engine <b>{st?.alert_engine.ok == null ? 'unknown' : st.alert_engine.ok ? 'running' : 'not responding'}</b><span className="dim"> ({age(st?.alert_engine.age_sec)})</span></span>
      <span title="Most recent update of any stored alert by the correlation engine"><Dot ok={st?.correlation.last_update_at ? true : null} /> Last correlation update <b>{st?.correlation.last_update_at ? fmtTime(st.correlation.last_update_at) : 'Not available'}</b></span>
      <span><Dot ok={live} /> Event stream <b>{live ? 'connected' : 'disconnected'}</b></span>
      {(stale || unknown) && <div className="stale" role="alert">{stale ? <>Telemetry is delayed: the newest event is {age(t!.age_sec)}. Activity statuses below <b>may be stale</b>; an alert with no recent events is shown as UNKNOWN, not as stopped.</> : <>Telemetry freshness cannot be determined{t?.error ? ` (${t.error})` : ''}. Activity is shown as UNKNOWN.</>}</div>}
    </div>
  )
}

// ---------------------------------------------------------------- swimlane
function Swimlane({ rows, from, to, onOpen, fetchedAt }: { rows: Row[]; from: number; to: number; onOpen: (r: Row) => void; fetchedAt: number }) {
  const now = Math.max(useClock(), Math.floor(fetchedAt / 1000)), end = Math.max(to, now), span = Math.max(1, end - from)
  const pct = (t: number) => `${Math.min(100, Math.max(0, ((t - from) / span) * 100)).toFixed(2)}%`
  if (!rows.length) return <Empty title="No attack is currently active" hint="Activity is only called active when events are recent and the telemetry feed is fresh." />
  return (
    <div className="swim">
      <div className="axis dim"><span>{fmtTime(from)}</span><span>{fmtTime(end)}</span></div>
      {rows.slice(0, 12).map((r) => {
        const l = Math.max(from, r.first_seen), rr = r.life.activity === 'ACTIVE' ? end : r.last_seen
        return <button key={r.id} className="lane" onClick={() => onOpen(r)} title={`${r.name}\n${fmtFull(r.first_seen)} → now`}><span className="lbl">{r.src_ip ?? r.name}</span><span className="track"><i className={`bar sev-${r.severity}`} style={{ left: pct(l), width: `calc(${pct(rr)} - ${pct(l)} + 3px)` }} /></span></button>
      })}
    </div>
  )
}

// ---------------------------------------------------------------- one severity section
const toEpoch = (v: string) => { if (!v) return null; const t = Date.parse(TZ === 'Asia/Kolkata' ? `${v}:00+05:30` : v); return Number.isFinite(t) ? Math.floor(t / 1000) : null }
function SeveritySection({ sev, total, gate, dim, win, onOpen, onIp, defaultOpen }: { sev: Sev; total: number; gate: Gate; dim: boolean; win: number; onOpen: (r: Row) => void; onIp: (ip: string) => void; defaultOpen: boolean }) {
  const { can } = useAuth()
  const { scope } = useScope()
  const [openSec, setOpenSec] = useState(defaultOpen)
  const [f, setF] = useState({ q: '', ip: '', host: '', user: '', application: '', activity: '', assignee: '', from: '', to: '' })
  const [sort, setSort] = useState('recent'), [page, setPage] = useState(0), [size, setSize] = useState(50)
  const [sel, setSel] = useState<Set<string>>(new Set()), [who, setWho] = useState(''), [msg, setMsg] = useState<string | null>(null), [busy, setBusy] = useState(false)
  const set = (k: keyof typeof f, v: string) => { setF((x) => ({ ...x, [k]: v })); setPage(0) }
  const from = toEpoch(f.from) ?? scope.from, to = toEpoch(f.to) ?? scope.to
  const body = useMemo(() => ({ severity: sev, q: f.q, ip: f.ip, host: f.host, user: f.user, application: f.application, activity: f.activity || gate.activity || undefined, state: gate.state, assignee: f.assignee || undefined, sort, page, page_size: size, active_window_sec: win, scope: { from, to, filters: {} } }), [sev, f, gate, sort, page, size, win, from, to])
  const q = useApi<ListData>('/api/v4/command/list', body, { enabled: openSec, stale: 5_000 })
  const users = useApi<{ rows: { login_id: string; full_name: string }[] }>('/api/v4/ml/assignees', {}, { enabled: openSec && can('alert.assign'), stale: 60_000 })
  const bulk = useMlPost<{ results: { id: string; ok: boolean; error?: string }[] }>('/api/v4/command/bulk-assign')
  const fetchedAt = q.dataUpdatedAt || Date.now()
  const rows = q.data?.data.rows ?? []
  const allSel = rows.filter((r) => r.source === 'ml').every((r) => sel.has(r.id)) && rows.some((r) => r.source === 'ml')
  const exportCsv = async (only?: Set<string>) => { setBusy(true); try { const r = await fetchAllRows({ from, to }, { ...body, page: 0 }); const out = only ? r.rows.filter((x) => only.has(x.id)) : r.rows; downloadText(`ndr-${sev}-alerts-${new Date().toISOString().slice(0, 10)}.csv`, rowsToCsv(out)); setMsg(`Exported ${fmtInt(out.length)} alert${out.length === 1 ? '' : 's'}${r.truncated ? ' (capped at 10,000)' : ''}.`) } catch (e) { setMsg((e as Error).message) } finally { setBusy(false) } }
  const assign = async () => { try { const r = await bulk.mutateAsync({ ids: [...sel], assignee: who || null }); const ok = r.data.results.filter((x) => x.ok).length; setMsg(`Assigned ${ok} of ${r.data.results.length}.${r.data.results.find((x) => !x.ok) ? ` ${r.data.results.find((x) => !x.ok)!.error}` : ''}`); setSel(new Set()) } catch (e) { setMsg((e as Error).message) } }
  return (
    <section id={`sec-${sev}`} className={`sevsec sev-${sev} ${dim ? 'dimmed' : ''}`}>
      <header onClick={() => setOpenSec(!openSec)} role="button" tabIndex={0} aria-expanded={openSec} onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && setOpenSec(!openSec)}>
        {openSec ? <ChevronDown size={16} /> : <ChevronRight size={16} />}<h3>{SEV_LABEL[sev]} alerts</h3><span className={`badge ${sev}`}>{fmtInt(total)}</span>
        <span className="dim">{sev === 'critical' ? 'all critical alerts; the Top 10 above are highlighted first' : sev === 'high' ? 'high-priority security alerts' : sev === 'medium' ? 'suspicious activity and potential threats' : 'low-risk events and informational findings'}</span>
      </header>
      {openSec && (
        <div className="body">
          <div className="toolbar">
            <input className="input" placeholder="Search id, name, IP, host, application…" value={f.q} onChange={(e) => set('q', e.target.value)} aria-label="Search" />
            <input className="input" placeholder="IP" value={f.ip} onChange={(e) => set('ip', e.target.value)} aria-label="Filter by IP" style={{ width: 110 }} />
            <input className="input" placeholder="Hostname" value={f.host} onChange={(e) => set('host', e.target.value)} aria-label="Filter by hostname" style={{ width: 110 }} />
            <input className="input" placeholder="Username" value={f.user} onChange={(e) => set('user', e.target.value)} aria-label="Filter by username" style={{ width: 100 }} />
            <input className="input" placeholder="Application" value={f.application} onChange={(e) => set('application', e.target.value)} aria-label="Filter by application" style={{ width: 100 }} />
            <select className="select" value={f.activity} onChange={(e) => set('activity', e.target.value)} aria-label="Activity status"><option value="">Any activity</option><option value="ACTIVE">Active</option><option value="STOPPED">Stopped</option><option value="UNKNOWN">Unknown</option></select>
            <input className="input" type="datetime-local" value={f.from} onChange={(e) => set('from', e.target.value)} aria-label="From date" title={`From (${TZ}); overrides the page time range`} />
            <input className="input" type="datetime-local" value={f.to} onChange={(e) => set('to', e.target.value)} aria-label="To date" title={`To (${TZ})`} />
            <select className="select" value={sort} onChange={(e) => { setSort(e.target.value); setPage(0) }} aria-label="Sort">{[{ id: 'recent', label: 'Most recent' }, ...SORTS.filter((x) => x.id !== 'recent')].map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}</select>
            <button className="btn sm" disabled={busy || !q.data} onClick={() => exportCsv()}><Download size={13} /> Export CSV</button>
          </div>
          {(f.user || f.application) && <div className="note" style={{ margin: '0 0 6px' }}>User and application filters match firewall log lines for the alert's address pair; alerts whose logs carry neither are hidden.</div>}
          {sel.size > 0 && (
            <div className="bulk"><b>{sel.size}</b> selected
              {can('alert.assign') ? <><select className="select" value={who} onChange={(e) => setWho(e.target.value)} aria-label="Assign to"><option value="">Unassigned</option>{users.data?.data.rows.map((u) => <option key={u.login_id} value={u.login_id}>{u.full_name || u.login_id}</option>)}</select><button className="btn sm primary" disabled={bulk.isPending} onClick={assign}><UserPlus size={13} /> Assign</button></> : <span className="dim">Assigning needs the alert.assign permission.</span>}
              <button className="btn sm" onClick={() => exportCsv(sel)}>Export selected</button><button className="btn sm ghost" onClick={() => setSel(new Set())}>Clear</button></div>)}
          {msg && <div className="note" role="status" style={{ margin: '0 0 6px' }}>{msg}</div>}
          <Async q={q} what={`${sev} alerts`} rows={4} isEmpty={(d) => d.rows.length === 0} empty={<Empty title={`No ${sev} alerts match`} hint="Change the filters or widen the time range." />}>{(d) => (
            <>
              <div className="scroll"><table className="alist">
                <thead><tr><th style={{ width: 28 }}><input type="checkbox" checked={allSel} onChange={(e) => setSel(e.target.checked ? new Set(rows.filter((r) => r.source === 'ml').map((r) => r.id)) : new Set())} aria-label="Select all on this page" /></th><th>Alert</th><th>Status</th><th>Risk</th><th>Source</th><th>Destination</th><th>App / user</th><th>Started</th><th>Last activity</th><th>Duration</th><th>Events</th><th>Assignee</th></tr></thead>
                <tbody>{rows.map((r) => <AlertRow key={r.id} r={r} fetchedAt={fetchedAt} onOpen={onOpen} onIp={onIp} checked={sel.has(r.id)} onCheck={(v) => setSel((s) => { const n = new Set(s); v ? n.add(r.id) : n.delete(r.id); return n })} />)}</tbody>
              </table></div>
              <Pager page={d.page} pageSize={d.page_size} total={d.total} hasMore={(d.page + 1) * d.page_size < d.total} onPage={setPage} onSize={(n) => { setSize(n); setPage(0) }} busy={q.isFetching} />
            </>)}</Async>
        </div>
      )}
    </section>
  )
}
