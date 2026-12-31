import { useState, type FormEvent } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Search } from 'lucide-react'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Rank, SevBadge, Tag, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useScope } from '@/lib/scope'
import { copy, fmtBytes, fmtFull, fmtInt, fmtTime, NA } from '@/lib/format'
import { IpBehaviour } from './IpBehaviour'
import { NdrIncidents, ReputationPanel } from './Reputation'
import { repSummary, type Reputation } from '@/lib/intel'
import { useApi } from '@/lib/queries'
import { colsFor, CountryCell, evParam, threatLinkParams, useOpenEvent, type Row } from './events'

interface Role { events: number; peers: number; bytes: number; bytes_sent: number; bytes_received: number; allowed: number; denied: number; first_seen: number; last_seen: number; country: string; zone: string }
interface Prof {
  ip: string; family: string; address_scope: string; seen: boolean
  classification: { basis: string; internal: boolean; zones_observed: string[]; destination_nat: string | null }
  location: { raw: string | null; country?: string; kind?: string; region: null; city: null; asn: null; organization: null }
  reputation: Reputation | null
  first_seen: number | null; last_seen: number | null
  traffic_as_source: Role | null; traffic_as_destination: Role | null
  threats_as_source: any | null; threats_as_target: any | null
  top: Record<string, any[]>
  timeline: { interval: number; traffic: any[]; threats: any[] }
  recent: { traffic: Row[]; threats: Row[] }
}

export default function IpIntel() {
  const { ip } = useParams(); const nav = useNavigate(); const [v, setV] = useState(ip ?? '')
  const submit = (e: FormEvent) => { e.preventDefault(); if (v.trim()) nav(`/ip/${encodeURIComponent(v.trim())}${location.search}`) }
  return (
    <div className="page">
      <PageHead title="IP Intelligence" sub="Everything the firewall logs say about one address, plus its AbuseIPDB reputation when lookups are enabled. A missing or failed lookup is shown as such; it never means the address is safe." actions={
        <form onSubmit={submit} className="row"><div style={{ position: 'relative' }}><Search size={14} style={{ position: 'absolute', left: 9, top: 8, color: 'var(--text-3)' }} /><input className="input" style={{ width: 280, paddingLeft: 28 }} placeholder="IPv4 or IPv6 address" value={v} onChange={(e) => setV(e.target.value)} aria-label="IP address" /></div><button className="btn primary">Investigate</button></form>} />
      {ip ? <Profile key={ip} ip={ip} /> : <Empty title="Enter an IP address" hint="Or click any IP address anywhere in the console and choose “Open IP intelligence”." />}
    </div>
  )
}

function Profile({ ip }: { ip: string }) {
  const s = useScope(); const go = useGo(); const nav = useNavigate(); const open = useOpenEvent()
  const q = useScoped<Prof>('/api/v4/ip', { ip })
  const trafficCols = colsFor('traffic', ['event_time', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'application', 'action', 'bytes', 'dst_country'])
  const threatCols = colsFor('threat', ['event_time', 'severity', 'threat_name', 'src_ip', 'dst_ip', 'dst_port', 'action'])
  return (
    <Async q={q} what="this IP" rows={10}>{(p) => {
      const ts = p.traffic_as_source, td = p.traffic_as_destination, hs = p.threats_as_source, hd = p.threats_as_target
      const events = (ts?.events ?? 0) + (td?.events ?? 0), bytes = (ts?.bytes ?? 0) + (td?.bytes ?? 0)
      const allowed = (ts?.allowed ?? 0) + (td?.allowed ?? 0), denied = (ts?.denied ?? 0) + (td?.denied ?? 0)
      const threats = (hs?.events ?? 0) + (hd?.events ?? 0)
      const peers = Math.max(ts?.peers ?? 0, 0) + (td?.peers ?? 0)
      const flavour = p.classification.internal ? 'Internal (private address space)' : p.address_scope === 'public' ? 'External (public address)' : `Non-routable (${p.address_scope})`
      return (
        <div className="stack">
          <Panel>
            <div className="row wrap" style={{ gap: 12 }}>
              <h2 className="mono" style={{ fontSize: 22 }}>{p.ip}</h2><span className="tag">{p.family}</span>
              <span className={`badge ${p.classification.internal ? 'neutral' : 'medium'}`} title={p.classification.basis}>{flavour}</span>
              {!p.seen && <span className="badge warn">Not seen in this time range</span>}
              <div className="grow" /><button className="btn sm" onClick={() => copy(p.ip)}>Copy</button>
            </div>
            <div className="grid g-3" style={{ marginTop: 12, gap: 14 }}>
              <div><div className="dim" style={{ fontSize: 11 }}>LOCATION <Tag kind="evidence">Firewall GeoIP</Tag></div>
                <div>{p.location.kind === 'internal' ? 'Internal network (no geolocation)' : p.location.country ? <Ent type="country" value={p.location.country} mono={false} /> : NA}</div>
                <div className="dim">Region {NA} · City {NA}</div><div className="dim">ASN {NA} · Organisation {NA}</div>
                <div className="dim" style={{ fontSize: 11.5, marginTop: 4 }}>Country is what the firewall recorded; it is not where a person is.</div></div>
              <div><div className="dim" style={{ fontSize: 11 }}>REPUTATION <Tag kind="evidence">AbuseIPDB</Tag></div><div>{repSummary(p.reputation)}</div><div className="dim" style={{ fontSize: 11.5, marginTop: 4 }}>Provider context, not NDR risk and not proof. Details below.</div></div>
              <div><div className="dim" style={{ fontSize: 11 }}>OBSERVED</div><div className="num">First: {fmtFull(p.first_seen)}</div><div className="num">Last: {fmtFull(p.last_seen)}</div><div className="dim">Within the selected range only.</div>
                {p.classification.zones_observed.length > 0 && <div className="dim">Zones: {p.classification.zones_observed.join(', ')}</div>}{p.classification.destination_nat && <div className="dim">{p.classification.destination_nat}</div>}</div>
            </div>
            <div className="row wrap" style={{ marginTop: 12 }}>
              <button className="btn" onClick={() => go('/live', { ip: p.ip })}>Traffic (src or dst)</button>
              <button className="btn" onClick={() => go('/threats', { ip: p.ip })}>Threats</button>
              <button className="btn" onClick={() => go('/live', { src: p.ip, out: 'denied' })}>Denied as source</button>
              <button className="btn" onClick={() => go('/explorer', { ip: p.ip }, { extra: { node: `ip:${p.ip}` } })}>Connection graph</button>
              <button className="btn" onClick={() => go('/hunt', {}, { extra: { ip: p.ip } })}>Hunt</button>
            </div>
          </Panel>

          <ReputationPanel ip={p.ip} />

          <div className="grid g-kpi">
            <Kpi label="Traffic events" value={fmtInt(events)} sub={<span>{fmtInt(ts?.events)} as source · {fmtInt(td?.events)} as dest</span>} />
            <Kpi label="Bytes" value={fmtBytes(bytes)} sub={<span>{fmtBytes(ts?.bytes, 0)} as src · {fmtBytes(td?.bytes, 0)} as dst</span>} />
            <Kpi label="Allowed / denied" value={`${fmtInt(allowed)} / ${fmtInt(denied)}`} tone={denied ? 'warn' : undefined} />
            <Kpi label="Threat events" value={fmtInt(threats)} tone={threats ? 'crit' : undefined} sub={<span>{fmtInt(hs?.events)} as source · {fmtInt(hd?.events)} as target</span>} />
            <Kpi label="Unique peers" hint="Distinct counterpart addresses (as source plus as destination)" value={fmtInt(peers)} />
            <Kpi label="Signatures" value={fmtInt((hs?.signatures ?? 0) + (hd?.signatures ?? 0))} />
          </div>

          <IpBehaviour ip={p.ip} />

          <Panel title="Activity over time" sub="Traffic events and threat events involving this address">
            {p.timeline.traffic.length || p.timeline.threats.length ? (
              <TimeChart interval={p.timeline.interval} from={s.from} to={s.to} label="Activity of this IP over time" height={220}
                points={mergeTimeline(p.timeline)} series={[{ key: 'events', name: 'Traffic (not denied)', color: (t) => t.allow, stack: 's' }, { key: 'denied', name: 'Traffic denied', color: (t) => t.sev.medium, stack: 's' }, { key: 'threats', name: 'Threat events', color: (t) => t.sev.critical, type: 'line' }]}
                onBucket={(t) => go('/live', { r: 'c', from: t, to: t + p.timeline.interval, ip: p.ip })} />) : <Empty title="No activity in this range" />}
          </Panel>

          <div className="grid g-3">
            <Panel title="Destination ports contacted" sub="As source"><Rank items={(p.top.ports_contacted ?? []).map((r) => ({ key: r.key, label: <Ent type="port" value={r.key} />, value: r.events }))} onSelect={(k) => go('/live', { src: p.ip, dport: k })} empty="Not seen as a source." /></Panel>
            <Panel title="Ports reached on it" sub="As destination"><Rank items={(p.top.ports_reached ?? []).map((r) => ({ key: r.key, label: <Ent type="port" value={r.key} />, value: r.events, color: 'var(--c4)' }))} onSelect={(k) => go('/live', { dst: p.ip, dport: k })} empty="Not seen as a destination." /></Panel>
            <Panel title="Protocols"><Rank items={(p.top.protocols ?? []).map((r) => ({ key: r.key, value: r.events, color: 'var(--c2)' }))} empty="No protocol data." /></Panel>
            <Panel title="Applications" sub="As source"><Rank items={(p.top.apps_as_source ?? []).map((r) => ({ key: r.key, value: r.events, color: 'var(--c3)' }))} onSelect={(k) => go('/live', { src: p.ip, app: k })} empty="None" /></Panel>
            <Panel title="Applications" sub="As destination"><Rank items={(p.top.apps_as_destination ?? []).map((r) => ({ key: r.key, value: r.events, color: 'var(--c3)' }))} onSelect={(k) => go('/live', { dst: p.ip, app: k })} empty="None" /></Panel>
            <Panel title="Firewall rules matched"><Rank items={(p.top.rules ?? []).map((r) => ({ key: r.key, value: r.events, color: 'var(--c7)' }))} onSelect={(k) => go('/live', { src: p.ip, rule: k })} empty="None" /></Panel>
          </div>

          <div className="grid g-3">
            <Panel title="Related IPs it connected to"><Rank items={(p.top.peers_as_source ?? []).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.events, sub: r.country_kind === 'country' ? r.country : undefined }))} empty="None" /></Panel>
            <Panel title="Related IPs that connected to it"><Rank items={(p.top.peers_as_destination ?? []).map((r) => ({ key: r.key, label: <Ent type="ip" value={r.key} />, value: r.events, sub: r.country_kind === 'country' ? r.country : undefined }))} empty="None" /></Panel>
            <Panel title="Threat signatures" sub="As source / as target"><Rank items={[...(p.top.signatures_as_source ?? []), ...(p.top.signatures_as_target ?? [])].map((r, i) => ({ key: r.key + i, label: <span>{r.key}</span>, value: r.events, color: 'var(--sev-high)', sub: r.severity }))} empty="No threat events involve this address." /></Panel>
          </div>
          <Countries p={p} />
          <Incidents ip={p.ip} />

          <Panel title="Recent traffic" sub="Latest 15 events involving this address" flush>
            <DataTable dense cols={trafficCols} rows={p.recent.traffic} rowKey={(r, i) => evParam('traffic', r) + i} onRow={(r) => open('traffic', r)} empty={<Empty title="No traffic events" />} />
          </Panel>
          <Panel title="Recent threats" sub="Latest 15 events involving this address" flush>
            <DataTable dense cols={threatCols} rows={p.recent.threats} rowKey={(r, i) => evParam('threat', r) + i} onRow={(r) => nav(`/threats/detail?${new URLSearchParams(threatLinkParams(r))}`)} empty={<Empty title="No threat events" />} />
          </Panel>
          <div className="dim" style={{ fontSize: 11.5 }}>Last seen {fmtTime(p.last_seen)}. Queries ran against ClickHouse for {fmtFull(s.from)} → {fmtFull(s.to)}.</div>
        </div>
      )
    }}</Async>
  )
}

function Incidents({ ip }: { ip: string }) {
  const q = useApi<import('@/lib/intel').IntelReply>('/api/v4/intel/ip', { ip }, { stale: 60_000 })
  return <NdrIncidents data={q.data?.data} />
}

function Countries({ p }: { p: Prof }) {
  const m = new Map<string, number>()
  for (const r of [...(p.top.peers_as_source ?? []), ...(p.top.peers_as_destination ?? [])]) if (r.country_kind === 'country') m.set(r.country, (m.get(r.country) ?? 0) + r.events)
  const items = [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => ({ key: k, value: v, color: 'var(--c5)' }))
  const go = useGo()
  return <Panel title="Associated countries" sub="Locations of the peer addresses (top peers only)"><Rank items={items} onSelect={(k) => go('/map', { sel: k })} empty="No peers with a country (internal-only or none)." /></Panel>
}

function mergeTimeline(t: Prof['timeline']) {
  const m = new Map<number, Record<string, number>>()
  for (const r of t.traffic) m.set(r.t, { t: r.t, events: r.events - r.denied, denied: r.denied, threats: 0 })
  for (const r of t.threats) { const c = m.get(r.t) ?? { t: r.t, events: 0, denied: 0, threats: 0 }; c.threats = r.events; m.set(r.t, c) }
  return [...m.values()].sort((a, b) => a.t - b.t)
}
void SevBadge; void CountryCell
export type { Col }
