// IP-based correlation: every alert, connection direction, user, application and firewall outcome the platform holds for one address, with a relationship graph.
import { Link } from 'react-router-dom'
import { Drawer, Async, Tag } from '@/ui'
import { EChart, TOOLTIP } from '@/charts/EChart'
import { useApi } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { fmtAxis, fmtBytes, fmtFull, fmtInt } from '@/lib/format'
import type { Row } from '@/lib/command'
import { AlertRow, NA, StateBadge, orNA } from './parts'
import { Graph, type GraphData } from './Graph'

const KV = ({ k, children }: { k: string; children: React.ReactNode }) => <div className="kv"><span className="k">{k}</span><span>{children}</span></div>
const Sec = ({ title, children, hint }: { title: string; children: React.ReactNode; hint?: string }) => <section className="isec"><h4>{title}{hint && <span className="dim"> · {hint}</span>}</h4>{children}</section>

function Peers({ rows, onIp }: { rows: { ip: string; events: number; denied: number; country: string | null; class: string }[]; onIp: (ip: string) => void }) {
  if (!rows.length) return <span className="dim">None observed in this time range.</span>
  return <div className="scroll"><table className="mini"><thead><tr><th>Peer</th><th>Events</th><th>Denied</th><th>Country</th></tr></thead><tbody>{rows.slice(0, 10).map((r) => <tr key={r.ip}><td><button className="ent mono" onClick={() => onIp(r.ip)}>{r.ip}</button></td><td className="num">{fmtInt(r.events)}</td><td className="num">{fmtInt(r.denied)}</td><td>{orNA(r.country)}</td></tr>)}</tbody></table></div>
}

export default function IpDrawer({ ip, onClose, onIp, onOpen }: { ip: string; onClose: () => void; onIp: (ip: string) => void; onOpen: (r: Row) => void }) {
  const { scope } = useScope()
  const q = useApi<any>('/api/v4/command/ip', { ip, scope: { from: scope.from, to: scope.to, filters: {} } }, { stale: 10_000 })
  const fetchedAt = q.dataUpdatedAt || Date.now()
  return (
    <Drawer title={<div><b className="mono" style={{ fontSize: 14 }}>{ip}</b><div className="dim" style={{ fontSize: 11.5 }}>IP correlation across all telemetry in the selected time range</div></div>} onClose={onClose} full
      actions={<Link className="btn sm" to={`/ip/${encodeURIComponent(ip)}`}>Full IP intelligence</Link>}>
      <Async q={q} what="the address" rows={8}>{(d) => {
        const p = d.profile, tl = p.timeline
        return (
          <div className="stack">
            {!p.seen && d.alerts.length === 0 && <div className="note warn">No traffic or alert in the selected range mentions this address. Widen the time range; this is not proof it is harmless.</div>}
            <Sec title="Summary">
              <KV k="Address scope">{orNA(p.address_scope)} · {p.family}{p.classification?.internal ? ' · internal' : ' · external'}</KV>
              <KV k="First seen / last seen">{p.first_seen ? `${fmtFull(p.first_seen)} → ${fmtFull(p.last_seen)}` : NA}</KV>
              <KV k="Total connections">{fmtInt(d.totals.connections)} <span className="dim">({fmtInt(d.totals.as_source)} as source, {fmtInt(d.totals.as_destination)} as destination)</span></KV>
              <KV k="Alerts">{fmtInt(d.alert_counts.total)} <span className="dim">({fmtInt(d.alert_counts.active)} active, {fmtInt(d.alert_counts.resolved)} resolved)</span></KV>
              <KV k="Location"><span>{p.location?.country ?? 'Not available'} <span className="dim">firewall-recorded</span></span></KV>
              <KV k="Firewall zones">{p.classification?.zones_observed?.length ? p.classification.zones_observed.join(', ') : NA}</KV>
            </Sec>
            {d.patterns.length > 0 && <Sec title="Suspicious communication patterns">{<ul className="plain">{d.patterns.map((x: any, i: number) => <li key={i}><Tag kind="rule">Rule-based</Tag> {x.text}</li>)}</ul>}<p className="dim" style={{ margin: 0 }}>Patterns are fixed thresholds on observed counts, not a verdict.</p></Sec>}
            <Sec title="Historical activity"><EChart height={130} ariaLabel="Connections over time" deps={[tl]} build={(t) => ({ grid: { left: 40, right: 10, top: 10, bottom: 22 }, tooltip: { ...TOOLTIP(t), trigger: 'axis' }, xAxis: { type: 'time', axisLabel: { color: t.text3, formatter: (v: number) => fmtAxis(v, p.window.to - p.window.from) } }, yAxis: { type: 'value', axisLabel: { color: t.text3 }, splitLine: { lineStyle: { color: t.line } } },
              series: [{ name: 'Connections', type: 'line', showSymbol: false, areaStyle: { opacity: 0.15 }, lineStyle: { color: t.accent, width: 1.5 }, itemStyle: { color: t.accent }, data: tl.traffic.map((x: any) => [x.t * 1000, x.events]) }, { name: 'Denied', type: 'line', showSymbol: false, lineStyle: { color: t.sev.high, width: 1.5 }, itemStyle: { color: t.sev.high }, data: tl.traffic.map((x: any) => [x.t * 1000, x.denied]) }, { name: 'Threat events', type: 'bar', itemStyle: { color: t.sev.critical }, data: tl.threats.map((x: any) => [x.t * 1000, x.events]) }] })} /></Sec>
            <div className="two">
              <Sec title="Inbound connections" hint="peers that connected to it"><Peers rows={d.inbound.filter((r: any) => r.class === 'inbound')} onIp={onIp} /></Sec>
              <Sec title="Outbound connections" hint="peers it connected to"><Peers rows={d.outbound.filter((r: any) => r.class === 'outbound')} onIp={onIp} /></Sec>
            </div>
            <Sec title="East-west communication" hint="internal ↔ internal"><Peers rows={d.east_west} onIp={onIp} /></Sec>
            <Sec title="Firewall activity">
              {[['As source', p.traffic_as_source], ['As destination', p.traffic_as_destination]].map(([l, x]: any) => <KV key={l} k={l}>{x ? <span>{fmtInt(x.events)} events · <b>{fmtInt(x.allowed)}</b> allowed · <b>{fmtInt(x.denied)}</b> denied/reset/dropped · {fmtBytes(x.bytes)}</span> : <span className="dim">none</span>}</KV>)}
              <KV k="Threat events">{p.threats_as_source || p.threats_as_target ? <span>{fmtInt(p.threats_as_source?.events ?? 0)} as source · {fmtInt(p.threats_as_target?.events ?? 0)} as target</span> : <span className="dim">none</span>}</KV>
              <KV k="Rules">{p.top.rules.length ? p.top.rules.slice(0, 5).map((r: any) => r.key).join(', ') : NA}</KV>
              <KV k="Top destination ports">{p.top.ports_contacted.length ? p.top.ports_contacted.slice(0, 6).map((r: any) => r.key).join(', ') : NA}</KV>
            </Sec>
            <div className="two">
              <Sec title="Related users" hint="same log records">{d.users.length ? <ul className="plain">{d.users.map((u: any) => <li key={u.user}>{u.user} <span className="dim num">{fmtInt(u.events)}</span></li>)}</ul> : <span className="dim">None recorded.</span>}</Sec>
              <Sec title="Related applications">{[...p.top.apps_as_source, ...p.top.apps_as_destination].length ? <ul className="plain">{[...new Map([...p.top.apps_as_source, ...p.top.apps_as_destination].map((a: any) => [a.key, a])).values()].slice(0, 8).map((a: any) => <li key={a.key}>{a.key} <span className="dim num">{fmtInt(a.events)}</span></li>)}</ul> : <span className="dim">None recorded.</span>}</Sec>
            </div>
            <Sec title={`Alerts involving this address (${d.alert_counts.total})`}>
              {d.alerts.length ? <div className="scroll"><table className="alist compact"><tbody>{d.alerts.slice(0, 30).map((r: Row) => <AlertRow key={r.id} r={r} fetchedAt={fetchedAt} onOpen={onOpen} onIp={onIp} checked={false} onCheck={() => {}} />)}</tbody></table></div> : <span className="dim">No alerts in the last 30 days.</span>}
            </Sec>
            <Sec title="Relationship graph" hint="IP → Host → User → Application → Alert → Incident"><Graph data={d.graph as GraphData} onIp={onIp} /></Sec>
            <span className="dim">{d.alerts.some((r: Row) => r.life.state === 'RESOLVED') && <><StateBadge state="RESOLVED" small /> alerts remain listed after resolution as history.</>}</span>
          </div>
        )
      }}</Async>
    </Drawer>
  )
}
