import { useState } from 'react'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Rank, StatusBadge, Tabs, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { TimeChart } from '@/charts'
import { useScoped } from '@/lib/queries'
import { useGo, useScope } from '@/lib/scope'
import { fmtAge, fmtBytes, fmtDur, fmtFull, fmtInt, fmtTime } from '@/lib/format'

const sec = <T,>(section: string, extra: Record<string, unknown> = {}) => useScoped<T>('/api/v4/firewall', { section, ...extra }) // eslint-disable-line react-hooks/rules-of-hooks

export default function Firewall() {
  const [tab, setTab] = useState<'devices' | 'rules' | 'apps' | 'network' | 'fresh' | 'audit'>('devices')
  return (
    <div className="page">
      <PageHead title="Firewall Analysis" sub="Policy, device and ingestion views built from traffic and threat logs. The console is read-only: it never changes firewall policy or blocks an address." />
      <Tabs value={tab} onChange={setTab} items={[{ id: 'devices', label: 'Devices & trends' }, { id: 'rules', label: 'Rules' }, { id: 'apps', label: 'Applications & ports' }, { id: 'network', label: 'Zones, interfaces & NAT' }, { id: 'fresh', label: 'Log freshness' }, { id: 'audit', label: 'Configuration audit' }]} />
      {tab === 'devices' && <Devices />}{tab === 'rules' && <Rules />}{tab === 'apps' && <Apps />}{tab === 'network' && <Network />}{tab === 'fresh' && <Fresh />}{tab === 'audit' && <Audit />}
    </div>
  )
}

function Devices() {
  const s = useScope(); const go = useGo()
  const dev = sec<{ rows: any[] }>('devices'); const tr = sec<{ interval: number; traffic: any[]; threats: any[] }>('trend')
  const cols: Col<any>[] = [
    { key: 'fw', header: 'Firewall', render: (r) => <Ent type="firewall" value={r.firewall_host} mono={false} /> }, { key: 'sn', header: 'Serial', render: (r) => <span className="mono">{r.serial_number}</span> }, { key: 'v', header: 'VSYS', render: (r) => r.vsys },
    { key: 'ev', header: 'Traffic events', r: true, render: (r) => fmtInt(r.events) }, { key: 'b', header: 'Bytes', r: true, render: (r) => fmtBytes(r.bytes) }, { key: 'al', header: 'Allowed', r: true, render: (r) => fmtInt(r.allowed) }, { key: 'de', header: 'Denied', r: true, render: (r) => fmtInt(r.denied) },
    { key: 'th', header: 'Threat events', r: true, render: (r) => fmtInt(r.threats) }, { key: 'ch', header: 'Crit+High', r: true, render: (r) => fmtInt(r.critical_high) }, { key: 'ru', header: 'Rules hit', r: true, render: (r) => fmtInt(r.rules) }, { key: 'ls', header: 'Last event', render: (r) => fmtTime(r.last_seen) },
  ]
  const merged = (() => { if (!tr.data) return []; const m = new Map<number, any>(); for (const r of tr.data.data.traffic) { const c = m.get(r.t) ?? { t: r.t, allowed: 0, denied: 0, threats: 0 }; c.allowed += r.allowed; c.denied += r.denied; m.set(r.t, c) } for (const r of tr.data.data.threats) { const c = m.get(r.t) ?? { t: r.t, allowed: 0, denied: 0, threats: 0 }; c.threats += r.threats; m.set(r.t, c) } return [...m.values()].sort((a, b) => a.t - b.t) })()
  return <div className="stack">
    <Panel title="Firewall devices" q={dev} flush><Async q={dev} rows={3} isEmpty={(d) => !d.rows.length}>{(d) => <DataTable dense cols={cols} rows={d.rows} rowKey={(r, i) => r.serial_number + r.vsys + r.device_name + i} onRow={(r) => go('/live', { fw: r.firewall_host })} />}</Async></Panel>
    <div className="grid g-main">
      <Panel title="Allowed and denied events" q={tr}><Async q={tr} rows={5} minH={240}>{(d) => <TimeChart points={merged} series={[{ key: 'allowed', name: 'Allowed', color: (t) => t.allow, stack: 's' }, { key: 'denied', name: 'Denied', color: (t) => t.sev.medium, stack: 's' }]} interval={d.interval} from={s.from} to={s.to} label="Allowed and denied events" onBucket={(t) => go('/live', { r: 'c', from: t, to: t + d.interval }, { keepFilters: true })} />}</Async></Panel>
      <Panel title="Threat events by firewall" q={tr}><Async q={tr} rows={5} minH={240}>{(d) => <TimeChart points={merged} series={[{ key: 'threats', name: 'Threat events', color: (t) => t.sev.high }]} interval={d.interval} from={s.from} to={s.to} label="Threat events" onBucket={(t) => go('/threats', { r: 'c', from: t, to: t + d.interval }, { keepFilters: true })} />}</Async></Panel>
    </div>
  </div>
}

function Rules() {
  const go = useGo(); const s = useScope(); const q = sec<{ by_volume: any[]; by_deny: any[]; trend: any[]; trend_interval: number; trend_keys: string[] }>('rules')
  const cols = (denyView: boolean): Col<any>[] => [
    { key: 'k', header: 'Rule', render: (r) => <Ent type="rule" value={r.key} mono={false} /> }, { key: 'ev', header: 'Events', r: true, render: (r) => fmtInt(r.events) }, { key: 'b', header: 'Bytes', r: true, render: (r) => fmtBytes(r.bytes) },
    ...(denyView ? [{ key: 'de', header: 'Denied', r: true, render: (r: any) => fmtInt(r.denied) }, { key: 'tp', header: 'Top port', r: true, render: (r: any) => <Ent type="port" value={r.top_port} /> }] : [{ key: 'al', header: 'Allowed', r: true, render: (r: any) => fmtInt(r.allowed) }, { key: 'de', header: 'Denied', r: true, render: (r: any) => fmtInt(r.denied) }]),
    { key: 'sr', header: 'Sources', r: true, render: (r) => fmtInt(r.sources) }, { key: 'tg', header: 'Targets', r: true, render: (r) => fmtInt(r.targets) }, { key: 'ls', header: 'Last hit', render: (r) => fmtTime(r.last_seen) },
  ]
  const series = (q.data?.data.trend_keys ?? []).map((k, i) => ({ key: k, name: k.length > 26 ? k.slice(0, 25) + '…' : k, color: (t: any) => t.cat[i % 8], type: 'line' as const }))
  const pts = (() => { const m = new Map<number, any>(); for (const r of q.data?.data.trend ?? []) { const c = m.get(r.t) ?? { t: r.t }; c[r.key] = r.events; m.set(r.t, c) } return [...m.values()].sort((a, b) => a.t - b.t) })()
  return <div className="stack">
    <Panel title="Rule usage trend" sub="Busiest rules by bytes" q={q}><Async q={q} rows={5} minH={230} isEmpty={(d) => !d.trend.length}>{(d) => <TimeChart points={pts} series={series} interval={d.trend_interval} from={s.from} to={s.to} height={230} label="Rule usage over time" />}</Async></Panel>
    <Panel title="Top rules by traffic volume" q={q} flush><Async q={q} rows={5}>{(d) => <DataTable dense cols={cols(false)} rows={d.by_volume} rowKey={(r) => r.key} onRow={(r) => go('/live', { rule: r.key })} maxHeight={380} />}</Async></Panel>
    <Panel title="Top rules by deny count" q={q} flush><Async q={q} rows={5} isEmpty={(d) => !d.by_deny.length}>{(d) => <DataTable dense cols={cols(true)} rows={d.by_deny} rowKey={(r) => r.key} onRow={(r) => go('/live', { rule: r.key, out: 'denied' })} maxHeight={380} />}</Async></Panel>
  </div>
}

function Apps() {
  const go = useGo(); const q = sec<{ apps_allowed: any[]; apps_denied: any[]; denied_ports: any[] }>('apps_ports')
  return <div className="grid g-3">
    <Panel title="Applications allowed" q={q}><Async q={q} rows={6}>{(d) => <Rank items={d.apps_allowed.map((r) => ({ key: r.key, value: r.events, sub: fmtBytes(r.bytes, 0), color: 'var(--allow)' }))} onSelect={(k) => go('/live', { app: k, out: 'allowed' })} />}</Async></Panel>
    <Panel title="Applications denied" q={q}><Async q={q} rows={6}>{(d) => <Rank items={d.apps_denied.map((r) => ({ key: r.key, value: r.events, color: 'var(--sev-medium)' }))} onSelect={(k) => go('/live', { app: k, out: 'denied' })} empty="No denied events." />}</Async></Panel>
    <Panel title="Destination ports frequently denied" q={q}><Async q={q} rows={6}>{(d) => <Rank items={d.denied_ports.map((r) => ({ key: String(r.port), label: <Ent type="port" value={r.port} />, value: r.events, sub: `${r.protocol} · ${fmtInt(r.sources)} src`, color: 'var(--sev-medium)' }))} onSelect={(k) => go('/live', { dport: k, out: 'denied' })} empty="No denied events." />}</Async></Panel>
  </div>
}

function Network() {
  const go = useGo(); const z = sec<{ zones: any[]; interfaces: any[]; addresses: any }>('zones'); const n = sec<{ totals: any; source_nat: any[]; destination_nat: any[] }>('nat')
  return <div className="stack">
    <div className="grid g-kpi">
      <Kpi loading={z.isPending} label="Unique source IPs" value={fmtInt(z.data?.data.addresses?.sources)} /><Kpi loading={z.isPending} label="Unique destination IPs" value={fmtInt(z.data?.data.addresses?.destinations)} /><Kpi loading={z.isPending} label="Unique src→dst pairs" value={fmtInt(z.data?.data.addresses?.pairs)} />
      <Kpi loading={n.isPending} label="Source-NAT events" value={fmtInt(n.data?.data.totals?.src_nat)} /><Kpi loading={n.isPending} label="Destination-NAT events" value={fmtInt(n.data?.data.totals?.dst_nat)} />
    </div>
    <div className="grid g-2">
      <Panel title="Zone to zone" q={z} flush><Async q={z} rows={4}>{(d) => <DataTable dense cols={[{ key: 's', header: 'Source zone', render: (r) => r.src_zone || '—' }, { key: 'd', header: 'Destination zone', render: (r) => r.dst_zone || '—' }, { key: 'e', header: 'Events', r: true, render: (r) => fmtInt(r.events) }, { key: 'b', header: 'Bytes', r: true, render: (r) => fmtBytes(r.bytes) }, { key: 'x', header: 'Denied', r: true, render: (r) => fmtInt(r.denied) }]} rows={d.zones} rowKey={(r) => r.src_zone + r.dst_zone} onRow={(r) => go('/live', { zone: r.src_zone === r.dst_zone ? r.src_zone : null }, { extra: {} })} maxHeight={320} />}</Async></Panel>
      <Panel title="Interfaces" q={z} flush><Async q={z} rows={4}>{(d) => <DataTable dense cols={[{ key: 'i', header: 'Ingress', render: (r) => r.in_interface || '—' }, { key: 'o', header: 'Egress', render: (r) => r.out_interface || <span className="dim" title="Empty on dropped sessions">—</span> }, { key: 'e', header: 'Events', r: true, render: (r) => fmtInt(r.events) }, { key: 'b', header: 'Bytes', r: true, render: (r) => fmtBytes(r.bytes) }]} rows={d.interfaces} rowKey={(r) => r.in_interface + r.out_interface} maxHeight={320} />}</Async></Panel>
    </div>
    <div className="grid g-2">
      <Panel title="Source NAT translations" sub="Internal address → address seen on the wire" q={n} flush><Async q={n} rows={4} isEmpty={(d) => !d.source_nat.length}>{(d) => <DataTable dense cols={[{ key: 'a', header: 'Original', render: (r) => <Ent type="ip" value={r.src_ip} /> }, { key: 'b', header: 'Translated', render: (r) => <Ent type="ip" value={r.nat_src_ip} /> }, { key: 'e', header: 'Events', r: true, render: (r) => fmtInt(r.events) }, { key: 'y', header: 'Bytes', r: true, render: (r) => fmtBytes(r.bytes) }]} rows={d.source_nat} rowKey={(r) => r.src_ip + r.nat_src_ip} maxHeight={320} />}</Async></Panel>
      <Panel title="Destination NAT translations" sub="Public address → internal host" q={n} flush><Async q={n} rows={4} isEmpty={(d) => !d.destination_nat.length}>{(d) => <DataTable dense cols={[{ key: 'a', header: 'Public destination', render: (r) => <Ent type="ip" value={r.dst_ip} /> }, { key: 'b', header: 'Internal host', render: (r) => <Ent type="ip" value={r.nat_dst_ip} /> }, { key: 'p', header: 'Port', r: true, render: (r) => r.nat_dst_port }, { key: 'e', header: 'Events', r: true, render: (r) => fmtInt(r.events) }]} rows={d.destination_nat} rowKey={(r) => r.dst_ip + r.nat_dst_ip} maxHeight={320} />}</Async></Panel>
    </div>
  </div>
}

function Fresh() {
  const q = sec<{ devices: any[]; gaps: any[]; gap_threshold_minutes: number; lookback_seconds: number; note: string }>('freshness')
  return <div className="stack">
    <Panel title="Ingestion freshness per firewall" q={q} flush><Async q={q} rows={3}>{(d) => <DataTable dense rows={d.devices} rowKey={(r) => r.serial_number} cols={[{ key: 'f', header: 'Firewall', render: (r) => r.firewall_host }, { key: 'e', header: 'Newest event', render: (r) => fmtFull(r.latest_event) }, { key: 'a', header: 'Event age', render: (r) => fmtAge(r.server_now - r.latest_event) }, { key: 'i', header: 'Newest ingest', render: (r) => fmtFull(Math.floor(r.latest_ingest)) }, { key: 'l', header: 'Ingest lag', r: true, render: (r) => fmtDur(Math.max(0, r.latest_ingest - r.latest_event)) }, { key: 's', header: 'Status', render: (r) => <StatusBadge s={r.server_now - r.latest_event <= 120 ? 'flowing' : 'unknown'} /> }]} />}</Async></Panel>
    <Panel title="Silent gaps" sub={`Periods with no events for more than ${q.data?.data.gap_threshold_minutes ?? 3} minutes (last ${fmtDur(q.data?.data.lookback_seconds)})`} q={q} flush>
      <Async q={q} rows={3} isEmpty={(d) => !d.gaps.length} empty={<Empty title="No gaps detected" hint="Every minute in the lookback window had at least one event." />}>
        {(d) => <><DataTable dense rows={d.gaps} rowKey={(r) => r.firewall_host + r.from} cols={[{ key: 'f', header: 'Firewall', render: (r) => r.firewall_host }, { key: 'a', header: 'From', render: (r) => fmtFull(r.from) }, { key: 'b', header: 'To', render: (r) => fmtFull(r.to) }, { key: 'm', header: 'Minutes without events', r: true, render: (r) => fmtInt(r.minutes) }]} /><div className="note" style={{ margin: 10 }}>{d.note}</div></>}
      </Async>
    </Panel>
  </div>
}

function Audit() {
  const q = sec<{ traffic_log_types: any[]; threat_log_types: any[]; config_logs_available: boolean; reason: string }>('audit')
  return <Panel title="Administrator and configuration events" q={q}>
    <Async q={q} rows={3}>{(d) => <div className="stack">
      <div className="note warn"><b>Not available.</b> {d.reason}</div>
      <div className="grid g-2"><div><div className="dim" style={{ marginBottom: 4 }}>Log types stored in the traffic table (24 h)</div><Rank items={d.traffic_log_types.map((r) => ({ key: r.key, value: r.events }))} /></div><div><div className="dim" style={{ marginBottom: 4 }}>Log types stored in the threat table (30 d)</div><Rank items={d.threat_log_types.map((r) => ({ key: `${r.key} / ${r.subtype}`, value: r.events }))} /></div></div>
      <div className="dim">To enable this view, forward the firewall's CONFIG and SYSTEM logs to Kafka and ClickHouse; the console does not infer configuration changes from traffic.</div>
    </div>}</Async>
  </Panel>
}
