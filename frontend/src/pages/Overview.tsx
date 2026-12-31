import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Async, DataTable, Kpi, Panel, PageHead, Rank, Segmented, SevStack, Skel, Empty } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart, Donut } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useScope } from '@/lib/scope'
import { fmtBytes, fmtCompact, fmtInt, fmtPct, fmtDur, fmtFull, fmtTime } from '@/lib/format'
import { NotApplicable, THREAT_SERIES, TRAFFIC_SERIES, TopPanel } from './shared'

interface KpiSet { traffic: any | null; threat: any | null; countries: number; geo_events_resolved: number; geo_events_total: number }
interface Overview { window: { from: number; to: number; span: number }; previous_window: { from: number; to: number }; current: KpiSet; previous: KpiSet | null; targeted_by_threats: any[]; targeted_by_denied: any[] }

export default function Overview() {
  const s = useScope(); const go = useGo()
  const ov = useScoped<Overview>('/api/v4/overview', { compare: true })
  const [view, setView] = useState<'allow_deny' | 'direction' | 'bytes' | 'direction_bytes'>('allow_deny')
  const ts = useScoped<{ points: any[]; interval: number; applicable: boolean }>('/api/v4/timeseries', { kind: 'traffic' })
  const th = useScoped<{ points: any[]; interval: number; applicable: boolean }>('/api/v4/timeseries', { kind: 'threat' })
  const c = ov.data?.data.current, p = ov.data?.data.previous
  const prevLabel = `previous ${fmtDur(s.spanSec)}`
  const L = ov.isPending
  const bucketRange = (t: number, iv: number) => ({ r: 'c', from: t, to: t + iv })
  const sevCounts: Record<string, number> = c?.threat ? { critical: c.threat.critical, high: c.threat.high, medium: c.threat.medium, low: c.threat.low, informational: c.threat.informational } : ({} as Record<string, number>)
  const tr = c?.traffic, tp = p?.traffic, hr = c?.threat, hp = p?.threat

  return (
    <div className="page">
      <PageHead title="Command Center" sub={<>Firewall traffic and threat logs for <b>{s.rangeLabel.toLowerCase()}</b> ({fmtFull(s.from)} → {fmtFull(s.to)}). Comparisons use the {prevLabel}{ov.data ? <> ({fmtTime(ov.data.data.previous_window.from)} → {fmtTime(ov.data.data.previous_window.to)})</> : null}.</>} />
      {ov.isError && !ov.data && <Panel><Async q={ov} what="the overview">{() => null}</Async></Panel>}
      <div style={{ marginBottom: 12 }}><IncidentStrip /></div>
      <div className="grid g-kpi" style={{ marginBottom: 12, gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))' }}>
        <Kpi loading={L} label="Critical + high threats" tone={hr?.critical_high ? 'crit' : undefined} value={fmtInt(hr?.critical_high)} cur={hr?.critical_high} prev={hp?.critical_high} prevLabel={prevLabel} upIsBad sub={hr && <span>{fmtInt(hr.critical)} critical · {fmtInt(hr.high)} high · {fmtInt(hr.events)} threat events</span>} onClick={() => go('/threats', { sev: 'critical|high' }, { keepFilters: true })} />
        <Kpi loading={L} label="Denied connections" hint="Events the firewall denied, dropped or reset (action other than allow)" tone={tr?.denied ? 'warn' : undefined} value={fmtCompact(tr?.denied)} cur={tr?.denied} prev={tp?.denied} prevLabel={prevLabel} upIsBad sub={tr && <span>{fmtPct(tr.events ? (tr.denied / tr.events) * 100 : null)} of events</span>} onClick={() => go('/live', { out: 'denied' }, { keepFilters: true })} />
        <Kpi loading={L} label="Traffic log events" hint="Number of traffic log lines (one per session end or drop). Not the same as unique connections or bytes." value={fmtCompact(tr?.events)} cur={tr?.events} prev={tp?.events} prevLabel={prevLabel} sub={tr && <span title="Distinct (firewall, session ID, start time); approximate">≈{fmtCompact(tr.sessions)} sessions · {fmtCompact(tr.packets)} packets</span>} onClick={() => go('/live', {}, { keepFilters: true })} />
        <Kpi loading={L} label="Bytes transferred" hint="Sum of bytes over traffic log events" value={fmtBytes(tr?.bytes)} cur={tr?.bytes} prev={tp?.bytes} prevLabel={prevLabel} sub={tr && <span>{fmtBytes(tr.bytes_sent, 0)} sent · {fmtBytes(tr.bytes_received, 0)} recv</span>} />
        <Kpi loading={L} label="Unique IPs" value={fmtCompact(tr?.src_ips)} cur={tr?.src_ips} prev={tp?.src_ips} prevLabel={prevLabel} sub={tr && <span>{fmtCompact(tr.dst_ips)} destinations · {fmtInt(hr?.src_ips)} sources in threats</span>} onClick={() => go('/analytics', {}, { keepFilters: true })} />
      </div>

      <div className="grid g-main" style={{ marginBottom: 12 }}>
        <Panel title="Traffic over time" sub="Click a bar to investigate that time bucket" q={ts} actions={<Segmented value={view} onChange={setView} items={[{ id: 'allow_deny', label: 'Allowed vs denied' }, { id: 'direction', label: 'Inbound vs outbound' }, { id: 'bytes', label: 'Bytes' }]} />}
          footer={view === 'direction' || view === 'direction_bytes' ? 'Direction is derived from firewall zones (WAN = outside). Events with no zone are not counted as inbound or outbound.' : undefined}>
          <Async q={ts} rows={6} minH={250} isEmpty={(d) => d.applicable && !d.points.length} empty={<Empty title="No traffic events in this window" hint="Widen the time range or clear a filter." />}>
            {(d) => !d.applicable ? <NotApplicable what="traffic" /> : <TimeChart points={d.points} series={TRAFFIC_SERIES[view]} interval={d.interval} from={s.from} to={s.to} yFmt={view === 'bytes' || view === 'direction_bytes' ? 'bytes' : 'int'} label="Traffic volume over time" onBucket={(t) => go('/live', bucketRange(t, d.interval), { keepFilters: true })} />}
          </Async>
        </Panel>
        <Panel title="Threat events over time" sub="By severity" q={th}>
          <Async q={th} rows={6} minH={250} isEmpty={(d) => d.applicable && !d.points.length} empty={<Empty title="No threat events in this window" hint="This is an observation about the stored threat logs, not a statement that the network is safe." />}>
            {(d) => !d.applicable ? <NotApplicable what="threat" /> : <TimeChart points={d.points} series={THREAT_SERIES} interval={d.interval} from={s.from} to={s.to} label="Threat events over time" onBucket={(t) => go('/threats', bucketRange(t, d.interval), { keepFilters: true })} />}
          </Async>
        </Panel>
      </div>

      <div className="grid g-3" style={{ marginBottom: 12 }}>
        <TopPanel title="Top source IPs" kind="traffic" dim="src_ip" metrics={['events', 'bytes']} onPick={(k) => go('/live', { src: k }, { keepFilters: true })} label={(r) => <Ent type="ip" value={r.key} />} />
        <TopPanel title="Top destination IPs" kind="traffic" dim="dst_ip" metrics={['events', 'bytes']} onPick={(k) => go('/live', { dst: k }, { keepFilters: true })} label={(r) => <Ent type="ip" value={r.key} />} />
        <TopPanel title="Top destination ports" kind="traffic" dim="dst_port" metrics={['events', 'bytes']} onPick={(k) => go('/live', { dport: k }, { keepFilters: true })} />
      </div>

      <div className="grid g-3">
        <Panel title="Threat severity" sub="Click to filter threats" q={ov}>
          {L ? <Skel h={60} /> : hr ? <SevStack counts={sevCounts} onSelect={(sv) => go('/threats', { sev: sv }, { keepFilters: true })} /> : <div className="dim">No threat data.</div>}
        </Panel>
        <TopPanel title="Firewall rules generating denies" kind="traffic" dim="rule" metrics={['denied']} onPick={(k) => go('/live', { rule: k, out: 'denied' }, { keepFilters: true })} color="var(--sev-medium)" hint="Rules ranked by the number of denied events they produced" />
        <Panel title="Most targeted destinations" sub="Threat events by destination (as logged)" q={ov}>
          <Async q={ov} rows={6} isEmpty={(d) => !d.targeted_by_threats.length && !d.targeted_by_denied.length} empty={<div className="dim">No threat or denied events.</div>}>
            {(d) => <div className="stack" style={{ gap: 10 }}>
              <Rank format={fmtInt} onSelect={(k) => go('/threats', { dst: k }, { keepFilters: true })} items={d.targeted_by_threats.slice(0, 6).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.events, color: 'var(--sev-critical)', sub: `${r.sources} src` }))} empty="No threat events." />
              {d.targeted_by_denied.length > 0 && <><div className="dim" style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: '.07em' }}>By denied traffic</div><Rank format={fmtInt} onSelect={(k) => go('/live', { dst: k, out: 'denied' }, { keepFilters: true })} items={d.targeted_by_denied.slice(0, 4).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.events, color: 'var(--sev-medium)' }))} /></>}
            </div>}
          </Async>
        </Panel>
      </div>
    </div>
  )
}

/** Incident summary from the existing /api/v4/attacks/overview endpoint (stored incidents, not raw events). Replaces the separate Attack Overview nav page. */
function IncidentStrip() {
  const nav = useNavigate()
  const q = useScoped<{ incidents: number; open: number; by_level: Record<string, number>; top_sources: { ip: string; incidents: number; max_risk: number; level: string; last_seen: number }[]; top_servers: { name: string | null; address: string; incidents: number; level: string }[] }>('/api/v4/attacks/overview', {}, { refetchMs: 30_000 })
  return (
    <Panel title="Active incidents" sub="Stored incidents in this range, highest priority first" q={q} flush actions={<span className="row"><Link className="btn sm" to="/ml/incidents">All incidents</Link><Link className="btn sm" to="/attacks">Attack summary</Link></span>}>
      <Async q={q} what="incidents" rows={4} isEmpty={(d) => !d.incidents} empty={<Empty title="No incidents in this window" hint="This describes stored incidents for the selected range, not a statement that the network is safe." />}>
        {(d) => <div>
          <div className="row wrap" style={{ gap: 16, padding: '10px 12px' }}>
            <span><b className="num">{fmtInt(d.incidents)}</b> <span className="dim">incidents · {fmtInt(d.open)} open</span></span>
            <SevStack counts={d.by_level} onSelect={() => nav('/ml/incidents')} />
          </div>
          <DataTable dense cols={[
            { key: 'ip', header: 'Source', render: (x: any) => <Ent type="ip" value={x.ip} /> },
            { key: 'lvl', header: 'Priority', render: (x: any) => <span className={`badge ${x.level}`}>{x.level}</span> },
            { key: 'inc', header: 'Incidents', r: true, render: (x: any) => fmtInt(x.incidents) },
            { key: 'risk', header: 'Max risk', r: true, render: (x: any) => Math.round(x.max_risk) },
            { key: 'last', header: 'Last seen', render: (x: any) => fmtTime(x.last_seen) },
          ]} rows={d.top_sources.slice(0, 5)} rowKey={(x: any) => x.ip} onRow={(x: any) => nav(`/attackers/${encodeURIComponent(x.ip)}`)} />
        </div>}
      </Async>
    </Panel>
  )
}

function ProtocolPanel() {
  const go = useGo()
  const q = useScoped<{ rows: { key: string; events: number }[]; applicable: boolean }>('/api/v4/top', { kind: 'traffic', dim: 'protocol', metric: 'events', limit: 8 })
  return (
    <Panel title="Protocol distribution" q={q}>
      <Async q={q} rows={5} minH={190} isEmpty={(d) => !d.rows.length}>
        {(d) => <Donut label="Protocol distribution" data={d.rows.map((r) => ({ name: r.key.toUpperCase(), value: r.events }))} onSelect={(n) => go('/live', { proto: n.toLowerCase() }, { keepFilters: true })} />}
      </Async>
    </Panel>
  )
}
