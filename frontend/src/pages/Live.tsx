import { useEffect, useState } from 'react'
import { Search } from 'lucide-react'
import { PageHead, Panel, Segmented, Empty, ErrorBox } from '@/ui'
import { useDebounced } from '@/ui/entity'
import { tickClock, useGo, useScope } from '@/lib/scope'
import { fmtAge, fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { ColumnMenu, EventTable, evParam, useColumnPrefs, useEvents, useOpenEvent } from './events'
import { ExportButton, NotApplicable } from './shared'
import { SavedSearches } from './saved'
import { useSearchParams } from 'react-router-dom'

export default function Live() {
  const s = useScope({ exact: true }); const go = useGo(); const open = useOpenEvent(); const [sp] = useSearchParams()
  const [connected, setConnected] = useState(false)
  const [page, setPage] = useState(0); const [pageSize, setPageSize] = useState(100)
  const [sort, setSort] = useState<{ field: string; dir: 'asc' | 'desc' }>({ field: 'event_time', dir: 'desc' })
  const [cols, setCols, resetCols] = useColumnPrefs('traffic')
  const [text, setText] = useState(s.sp.get('q') ?? ''); const dtext = useDebounced(text, 400)
  useEffect(() => { if (dtext !== (s.sp.get('q') ?? '')) s.patch({ q: dtext || null }, { replace: true }); setPage(0) }, [dtext]) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => setPage(0), [s.sp.toString().replace(/&?ev=[^&]*/, '')]) // eslint-disable-line react-hooks/exhaustive-deps
  const following = page === 0 && sort.field === 'event_time' && sort.dir === 'desc' && !s.custom
  // Live: the server pushes a tick whenever new rows land in ClickHouse and the table refetches immediately.
  // A slow timer stays as a safety net (stream blocked by a proxy, or dropped) and a refetch happens when the tab regains focus.
  useEffect(() => {
    if (!following) return
    let es: EventSource | null = null
    try {
      es = new EventSource('/api/stream')
      es.addEventListener('hello', () => setConnected(true))
      es.addEventListener('tick', (e) => { setConnected(true); try { const t = JSON.parse((e as MessageEvent).data); if (t.newRows > 0 && !document.hidden) tickClock() } catch { /* ignore a malformed frame */ } })
      es.onerror = () => setConnected(false)
    } catch { setConnected(false) }
    const safety = setInterval(() => { if (!document.hidden) tickClock() }, 10_000)
    const vis = () => { if (!document.hidden) tickClock() }
    document.addEventListener('visibilitychange', vis)
    return () => { es?.close(); setConnected(false); clearInterval(safety); document.removeEventListener('visibilitychange', vis) }
  }, [following])
  const q = useEvents('traffic', { page, pageSize, sort, exact: true })
  const d = q.data?.data
  const newest = d?.rows[0]?.event_time as number | undefined
  const queryMs = q.data?.meta.queries.find((x) => x.label.includes('page'))?.ms
  const nowSec = Math.floor(Date.now() / 1000)
  const quick = s.sp.get('out') === 'allowed' ? 'allowed' : s.sp.get('out') === 'denied' ? 'denied' : s.sp.get('dir') === 'inbound' ? 'inbound' : s.sp.get('dir') === 'outbound' ? 'outbound' : s.sp.get('dir') === 'internal' ? 'internal' : 'all'
  const setQuick = (v: string) => s.patch({ out: v === 'allowed' || v === 'denied' ? v : null, dir: ['inbound', 'outbound', 'internal'].includes(v) ? v : null })
  const evSel = sp.get('ev')

  return (
    <div className="page">
      <PageHead title="Live Traffic" sub="Traffic log events from the firewall, newest first. New events appear as they are ingested." actions={<><SavedSearches page="live" /><ExportButton kind="traffic" filename="traffic-events.csv" /><ColumnMenu kind="traffic" ids={cols} onChange={setCols} onReset={resetCols} /></>} />
      <div className="row wrap" style={{ marginBottom: 10 }}>
        <div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 9, top: 8, color: 'var(--text-3)' }} /><input className="input" style={{ paddingLeft: 28, width: 320 }} placeholder="Search IP, CIDR, port, application, rule, protocol, action…" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search traffic" /></div>
        <Segmented value={quick} onChange={setQuick} items={[{ id: 'all', label: 'All' }, { id: 'allowed', label: 'Allowed' }, { id: 'denied', label: 'Denied' }, { id: 'inbound', label: 'Inbound', title: 'Derived from zones: source zone is WAN, destination is not' }, { id: 'outbound', label: 'Outbound', title: 'Derived from zones: destination zone is WAN, source is not' }, { id: 'internal', label: 'Internal' }]} />
        <div className="grow" />
        <span className="row dim" style={{ gap: 6 }}>
          <span className={`live-dot ${following && connected ? 'pulse' : 'off'}`} /> {following ? (connected ? 'Live: streaming new events' : 'Live: connecting…') : 'Live updates apply on page 1 sorted newest first'}
        </span>
      </div>
      <Panel flush q={q}
        footer={<>
          <span title="Event timestamp of the newest row on screen">Newest event: <b className="num">{newest ? `${fmtTime(newest, false)} (${fmtAge(nowSec - newest)})` : 'Not available'}</b></span>
          <span title="When this table last received data">Last refresh: <b className="num">{q.dataUpdatedAt ? fmtTime(Math.floor(q.dataUpdatedAt / 1000), false) : '—'}</b></span>
          <span title="How long ClickHouse took to answer the page query">Query: <b className="num">{queryMs != null ? `${queryMs} ms` : '—'}</b></span>
          <span>Window: {fmtFull(s.from)} → {s.custom ? fmtFull(s.to) : 'now'}</span>
        </>}>
        {q.isError && !d ? <ErrorBox error={q.error} onRetry={() => void q.refetch()} what="traffic events" /> :
          d && !d.applicable ? <div style={{ padding: 12 }}><NotApplicable what="traffic" /></div> :
            <EventTable kind="traffic" rows={d?.rows ?? []} loading={q.isPending} sort={sort} onSort={(f) => { setSort((c) => (c.field === f ? { field: f, dir: c.dir === 'desc' ? 'asc' : 'desc' } : { field: f, dir: 'desc' })); setPage(0) }}
              page={page} pageSize={pageSize} hasMore={!!d?.hasMore} total={d?.total} capped={d?.totalCapped} onPage={setPage} onSize={(n) => { setPageSize(n); setPage(0) }} busy={q.isFetching && !following} colIds={cols}
              onRow={(r) => open('traffic', r)} selected={evSel} maxHeight="calc(100vh - 330px)"
              empty={<Empty title="No traffic events match" hint={<>Nothing in {fmtFull(s.from)} → now matches the current filters{d?.total === 0 ? '' : ''}. Widen the time range or remove a filter.</>} />} />}
      </Panel>
      {d && <div className="dim" style={{ marginTop: 6, fontSize: 11.5 }}>{fmtInt(d.rows.length)} rows loaded in the browser. Filtering, sorting and paging run in ClickHouse.</div>}
      {void go}{void evParam}
    </div>
  )
}
