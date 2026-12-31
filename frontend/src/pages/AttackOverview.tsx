import { Link, useNavigate } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Panel, Rank, SevStack, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { catLabel } from '@/lib/ml'
import { cap, critTone } from '@/lib/inventory'
import { fmtInt, fmtTime } from '@/lib/format'

interface O {
  incidents: number; open: number; truncated: boolean; by_level: Record<string, number>; outcomes: Record<string, number>; unique_sources: number; affected_servers: number; unmapped_target_entries: number; incidents_with_unmapped_targets: number; delivery_failed: number
  top_sources: { ip: string; incidents: number; max_risk: number; servers: number; last_seen: number; level: string }[]
  top_servers: { name: string | null; address: string; environment: string | null; criticality: string | null; incidents: number; sources: number; level: string; last_seen: number }[]
  categories: { category: string; n: number }[]; note: string
}

/** The live picture: how many incidents at which priority, who is attacking, which servers are hit, what the firewall did, and what is not yet mapped. */
export default function AttackOverview() {
  const nav = useNavigate(); const s = useScope()
  const q = useScoped<O>('/api/v4/attacks/overview', {}, { refetchMs: 30_000 })
  return (
    <div className="page">
      <PageHead title="Attack overview" sub="Incidents in the selected range, with the servers they target (from the server inventory) and what the firewall did. Counts are stored incidents, not raw events." actions={<span className="row"><Link className="btn sm" to="/attackers">Investigate an IP</Link><Link className="btn sm" to="/servers">Servers</Link></span>} />
      <Async q={q} what="the attack overview" rows={8}>{(d) => {
        const sources: Col<O['top_sources'][number]>[] = [{ key: 'ip', header: 'Attacking source', render: (x) => <Ent type="ip" value={x.ip} /> }, { key: 'lvl', header: 'Priority', render: (x) => <span className={`badge ${x.level}`}>{x.level}</span> }, { key: 'inc', header: 'Incidents', r: true, render: (x) => fmtInt(x.incidents) },
          { key: 'srv', header: 'Servers', r: true, render: (x) => fmtInt(x.servers) }, { key: 'risk', header: 'Max risk', r: true, render: (x) => Math.round(x.max_risk) }, { key: 'last', header: 'Last', render: (x) => fmtTime(x.last_seen) }]
        const servers: Col<O['top_servers'][number]>[] = [{ key: 'name', header: 'Targeted server', render: (x) => (x.name ? <b>{x.name}</b> : <span className="dim" title="Not in the server inventory">{x.address} (unmapped)</span>) },
          { key: 'env', header: 'Environment', render: (x) => (x.environment ? <span className={`pill ${x.environment === 'production' ? 'warn' : ''}`}>{cap(x.environment)}</span> : <span className="dim">Unknown</span>) },
          { key: 'crit', header: 'Criticality', render: (x) => (x.criticality ? <span className={`pill ${critTone(x.criticality) ?? ''}`}>{cap(x.criticality)}</span> : <span className="dim">Unknown</span>) },
          { key: 'lvl', header: 'Priority', render: (x) => <span className={`badge ${x.level}`}>{x.level}</span> }, { key: 'inc', header: 'Incidents', r: true, render: (x) => fmtInt(x.incidents) }, { key: 'src', header: 'Sources', r: true, render: (x) => fmtInt(x.sources) }]
        const blocked = d.outcomes.blocked_or_reset ?? 0, allowed = (d.outcomes.attempt_observed ?? 0) + (d.outcomes.possible_exploitation ?? 0)
        return (
          <div className="stack">
            <div className="grid g-kpi">
              <Kpi label="Incidents" value={fmtInt(d.incidents)} sub={<span>{fmtInt(d.open)} open</span>} />
              <Kpi label="Critical / High" value={`${fmtInt(d.by_level.critical)} / ${fmtInt(d.by_level.high)}`} tone={d.by_level.critical ? 'crit' : d.by_level.high ? 'warn' : undefined} sub={<span>{fmtInt(d.by_level.medium)} medium · {fmtInt(d.by_level.low)} low</span>} />
              <Kpi label="Attacking sources" value={fmtInt(d.unique_sources)} sub={<span>unique source addresses</span>} />
              <Kpi label="Servers affected" value={fmtInt(d.affected_servers)} sub={<span>{fmtInt(d.incidents_with_unmapped_targets)} incident(s) with unmapped targets</span>} tone={d.incidents_with_unmapped_targets ? 'warn' : undefined} />
              <Kpi label="Blocked vs allowed" value={`${fmtInt(blocked)} / ${fmtInt(allowed)}`} sub={<span>reset or dropped · allowed or not reset</span>} hint="The firewall's recorded outcome per incident. A block does not prove the attack failed and an allow does not prove it succeeded." />
              <Kpi label="Delivery failures" value={fmtInt(d.delivery_failed)} tone={d.delivery_failed ? 'crit' : undefined} sub={<span>incidents whose notification failed</span>} onClick={() => nav('/ml/alerts')} />
            </div>
            {d.truncated && <div className="note warn">More than 2,000 incidents overlap this range; only the newest 2,000 are counted. Narrow the range for exact figures.</div>}
            {d.incidents_with_unmapped_targets > 0 && <div className="note warn" role="note">{d.incidents_with_unmapped_targets} incident(s) target addresses that are not in the server inventory and are shown as Unknown. <Link to="/servers">Complete the inventory</Link>.</div>}
            <div className="grid g-2" style={{ alignItems: 'start' }}>
              <Panel title="Incidents by priority" sub="Notification priority: never below the detection severity, raised for important targets"><div className="stack" style={{ gap: 14 }}><SevStack counts={d.by_level} onSelect={() => nav('/ml/alerts')} /><ul className="fact-list">{(['critical', 'high', 'medium', 'low', 'info'] as const).map((l) => <li key={l}><span className="k"><span className={`badge ${l}`}>{l}</span></span><span className="num">{fmtInt(d.by_level[l] ?? 0)}</span></li>)}</ul></div></Panel>
              <Panel title="Recent attack categories"><Rank items={d.categories.map((c) => ({ key: c.category, label: catLabel(c.category), value: c.n }))} /></Panel>
            </div>
            <div className="grid g-2">
              <Panel flush title="Attacking source IPs" sub="Highest priority first"><DataTable dense cols={sources} rows={d.top_sources} rowKey={(x) => x.ip} onRow={(x) => nav(`/attackers/${encodeURIComponent(x.ip)}`)} empty={<Empty title="No incidents in this range" />} /></Panel>
              <Panel flush title="Targeted servers" sub="Most critical first"><DataTable dense cols={servers} rows={d.top_servers} rowKey={(x) => `${x.name}|${x.address}`} onRow={(x) => nav(x.name ? `/servers?q=${encodeURIComponent(x.name)}` : `/assets/${encodeURIComponent(x.address)}`)} empty={<Empty title="No targeted servers in this range" />} /></Panel>
            </div>
            <div className="dim">{d.note} {s.rangeLabel}</div>
          </div>)
      }}</Async>
    </div>
  )
}
