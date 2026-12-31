import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Pager, Panel, type Col } from '@/ui'
import { TimeChart } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'

const sec = <T,>(section: string, extra: Record<string, unknown>) => useScoped<T>('/api/v4/config-logs', { section, ...extra }) // eslint-disable-line react-hooks/rules-of-hooks

// Firewall configuration records (table config_logs, from topic firewall-config-logs).
export default function ConfigLogs() {
  const s = useScope()
  const [device, setDevice] = useState('')
  const [q, setQ] = useState('')
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(50)
  const nav = useNavigate()
  const openRow = (r: any) => nav(`/config-logs/event?${new URLSearchParams({ t: String(r.t), d: r.device ?? '', s: r.seq ?? '0' })}`)
  const f = { device, q }
  const sum = sec<any>('summary', f)
  const ev = sec<{ rows: any[]; has_more: boolean }>('events', { ...f, page, pageSize })
  const t = sum.data?.data.totals
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); setPage(0) }

  const cols: Col<any>[] = [
    { key: 'time', header: 'Time', render: (r) => <span title={`${fmtFull(r.t)} (device offset ${r.event_time_offset || 'unknown'})`}>{fmtTime(r.t)}</span> },
    { key: 'dev', header: 'Device', render: (r) => r.device || '—' },
    { key: 'obj', header: 'Object', render: (r) => <span className="mono">{r.config_object || '—'}</span> },
    { key: 'path', header: 'Configuration path', wrap: true, render: (r) => <span className="mono" title={r.config_path}>{r.config_path}</span> },
  ]

  return (
    <div className="page">
      <PageHead title="Configuration Logs" sub="Firewall configuration records received through Kafka. The object is the last entry name in the configuration path. Time is the device's own event time, shown in your time zone." />
      {sum.data && sum.data.data.available === false && <Panel title="Not available"><div className="note warn">{sum.data.data.reason}</div></Panel>}
      <div className="grid g-kpi" style={{ marginBottom: 12 }}>
        <Kpi loading={sum.isPending} label="Configuration records" value={fmtInt(t?.events)} sub={t?.last_seen ? <span>last {fmtTime(t.last_seen)}</span> : undefined} />
        <Kpi loading={sum.isPending} label="Objects" value={fmtInt(t?.objects)} />
        <Kpi loading={sum.isPending} label="Distinct paths" value={fmtInt(t?.paths)} />
        <Kpi loading={sum.isPending} label="Devices" value={fmtInt(t?.devices)} />
        <Kpi loading={sum.isPending} label="Parsed with warnings" hint="Records the shipper accepted but could not fully parse (see the detail view)." value={fmtInt(t?.with_warnings)} />
      </div>

      <Panel title="Configuration records over time" q={sum}><Async q={sum} rows={5} minH={220}>{(d) => (d.trend ? <TimeChart points={d.trend} series={[{ key: 'events', name: 'Configuration records', color: (th: any) => th.sev.high }]} interval={d.interval} from={s.from} to={s.to} label="Configuration records" height={220} /> : null)}</Async></Panel>

      <div style={{ margin: '12px 0' }}>
        <Panel title="Most changed configuration objects" sub="Click a row to search for it" q={sum} flush><Async q={sum} rows={4} isEmpty={(d) => !d.top_objects?.length}>{(d) => <DataTable dense rowKey={(r: any) => r.key} rows={d.top_objects} onRow={(r: any) => reset(setQ)(r.key)} cols={[
          { key: 'k', header: 'Object', render: (r: any) => <span className="mono" title={r.sample_path}>{r.key}</span> }, { key: 'd', header: 'Devices', r: true, render: (r: any) => fmtInt(r.devices) },
          { key: 'n', header: 'Records', r: true, render: (r: any) => fmtInt(r.events) }, { key: 'l', header: 'Last seen', render: (r: any) => fmtTime(r.last_seen) },
        ]} />}</Async></Panel>
      </div>

      <Panel title="Configuration log records" flush actions={
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <select value={device} onChange={(e) => reset(setDevice)(e.target.value)} aria-label="Device">
            <option value="">All devices</option>{(sum.data?.data.devices ?? []).map((d: any) => <option key={d.key} value={d.key}>{d.key || '(unknown)'}</option>)}
          </select>
          <input value={q} onChange={(e) => reset(setQ)(e.target.value)} placeholder="Search configuration path or object" aria-label="Search" style={{ minWidth: 260 }} />
        </div>
      }>
        <Async q={ev} rows={8} isEmpty={(d) => !d.rows.length} empty={<Empty title="No configuration logs for this selection" hint="Widen the time range or clear the filters." />}>
          {(d) => <>
            <DataTable dense cols={cols} rows={d.rows} rowKey={(r: any, i: number) => `${r.t}-${r.seq}-${i}`} onRow={openRow} maxHeight={560} />
            <Pager page={page} pageSize={pageSize} hasMore={d.has_more} onPage={setPage} onSize={(n) => { setPageSize(n); setPage(0) }} busy={ev.isFetching} />
          </>}
        </Async>
      </Panel>

    </div>
  )
}
