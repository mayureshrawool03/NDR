import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Pager, Panel, SevBadge, type Col } from '@/ui'
import { TimeChart } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'

const SEVS = ['critical', 'high', 'medium', 'low', 'informational']
const sec = <T,>(section: string, extra: Record<string, unknown>) => useScoped<T>('/api/v4/system-logs', { section, ...extra }) // eslint-disable-line react-hooks/rules-of-hooks

// Firewall system events (table system_logs, from topic firewall-system-logs).
export default function SystemLogs() {
  const s = useScope()
  const [sev, setSev] = useState<string[]>([])
  const [device, setDevice] = useState('')
  const [q, setQ] = useState('')
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(50)
  const nav = useNavigate()
  const openRow = (r: any) => nav(`/system-logs/event?${new URLSearchParams({ t: String(r.t), d: r.device ?? '', s: r.seq ?? '0' })}`)
  const f = { severity: sev, device, q }
  const sum = sec<any>('summary', f)
  const ev = sec<{ rows: any[]; has_more: boolean }>('events', { ...f, page, pageSize })
  const t = sum.data?.data.totals
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); setPage(0) }

  const cols: Col<any>[] = [
    { key: 'time', header: 'Time', render: (r) => <span title={`${fmtFull(r.t)} (device offset ${r.event_time_offset || 'unknown'})`}>{fmtTime(r.t)}</span> },
    { key: 'dev', header: 'Device', render: (r) => r.device || '—' },
    { key: 'sev', header: 'Severity', render: (r) => (r.severity ? <SevBadge s={r.severity} /> : <span className="dim">—</span>) },
    { key: 'sub', header: 'Subtype', render: (r) => r.subtype || '—' },
    { key: 'id', header: 'Event', render: (r) => <span className="mono">{r.event_id || '—'}</span> },
    { key: 'mod', header: 'Module', render: (r) => r.module || '—' },
    { key: 'desc', header: 'Description', wrap: true, render: (r) => r.description || '—' },
  ]

  return (
    <div className="page">
      <PageHead title="System Logs" sub="Firewall system events (daemons, modules, severity) received through Kafka. Time is the device's own event time, shown in your time zone; hover a time for the device offset." />
      {sum.data && sum.data.data.available === false && <Panel title="Not available"><div className="note warn">{sum.data.data.reason}</div></Panel>}
      <div className="grid g-kpi" style={{ marginBottom: 12 }}>
        <Kpi loading={sum.isPending} label="System events" value={fmtInt(t?.events)} sub={t?.last_seen ? <span>last {fmtTime(t.last_seen)}</span> : undefined} />
        <Kpi loading={sum.isPending} label="High / critical" tone={t?.critical_high ? 'crit' : undefined} value={fmtInt(t?.critical_high)} onClick={() => reset(setSev)(['critical', 'high'])} />
        <Kpi loading={sum.isPending} label="Distinct events" value={fmtInt(t?.event_ids)} />
        <Kpi loading={sum.isPending} label="Devices" value={fmtInt(t?.devices)} />
        <Kpi loading={sum.isPending} label="Parsed with warnings" hint="Records the shipper accepted but could not fully parse (see the detail view)." value={fmtInt(t?.with_warnings)} />
      </div>

      <Panel title="System events by severity" q={sum}><Async q={sum} rows={5} minH={220}>{(d) => (d.trend ? <TimeChart points={d.trend} series={SEVS.map((k) => ({ key: k, name: k === 'informational' ? 'Info' : k[0].toUpperCase() + k.slice(1), color: (th: any) => th.sev[k], stack: 's' }))} interval={d.interval} from={s.from} to={s.to} label="System events by severity" height={220} /> : null)}</Async></Panel>

      <div style={{ margin: '12px 0' }}>
        <Panel title="Most frequent system events" sub="Click a row to search for it" q={sum} flush><Async q={sum} rows={4} isEmpty={(d) => !d.top_events?.length}>{(d) => <DataTable dense rowKey={(r: any) => r.key} rows={d.top_events} onRow={(r: any) => reset(setQ)(r.key)} cols={[
          { key: 'k', header: 'Event', render: (r: any) => <span className="mono">{r.key}</span> }, { key: 'sub', header: 'Subtype', render: (r: any) => r.subtype || '—' },
          { key: 'sev', header: 'Severity', render: (r: any) => <SevBadge s={r.severity} /> }, { key: 'n', header: 'Events', r: true, render: (r: any) => fmtInt(r.events) }, { key: 'l', header: 'Last seen', render: (r: any) => fmtTime(r.last_seen) },
        ]} />}</Async></Panel>
      </div>

      <Panel title="System log records" flush actions={
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <select value={sev.join('|')} onChange={(e) => reset(setSev)(e.target.value ? e.target.value.split('|') : [])} aria-label="Severity">
            <option value="">Any severity</option>{SEVS.map((v) => <option key={v} value={v}>{v}</option>)}<option value="critical|high">critical + high</option>
          </select>
          <select value={device} onChange={(e) => reset(setDevice)(e.target.value)} aria-label="Device">
            <option value="">All devices</option>{(sum.data?.data.devices ?? []).map((d: any) => <option key={d.key} value={d.key}>{d.key || '(unknown)'}</option>)}
          </select>
          <input value={q} onChange={(e) => reset(setQ)(e.target.value)} placeholder="Search description, event, subtype, module" aria-label="Search" style={{ minWidth: 260 }} />
        </div>
      }>
        <Async q={ev} rows={8} isEmpty={(d) => !d.rows.length} empty={<Empty title="No system logs for this selection" hint="Widen the time range or clear the filters." />}>
          {(d) => <>
            <DataTable dense cols={cols} rows={d.rows} rowKey={(r: any, i: number) => `${r.t}-${r.seq}-${i}`} onRow={openRow} maxHeight={560} />
            <Pager page={page} pageSize={pageSize} hasMore={d.has_more} onPage={setPage} onSize={(n) => { setPageSize(n); setPage(0) }} busy={ev.isFetching} />
          </>}
        </Async>
      </Panel>

    </div>
  )
}
