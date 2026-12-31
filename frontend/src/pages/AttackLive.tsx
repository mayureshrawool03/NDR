import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { DataTable, Empty, ErrorBox, PageHead, Panel, SevBadge, Segmented, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useScoped } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { fmtAge, fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { REASON, techniqueUrl, useLiveTicks, type AttackFeed, type AttackRow } from '@/lib/attack'
import { threatLinkParams, type Row } from './events'

const TACTICS = [['TA0043', 'Reconnaissance'], ['TA0001', 'Initial Access'], ['TA0002', 'Execution'], ['TA0003', 'Persistence'], ['TA0006', 'Credential Access'], ['TA0007', 'Discovery'], ['TA0011', 'Command and Control'], ['TA0010', 'Exfiltration'], ['TA0040', 'Impact']]
const rowId = (r: AttackRow) => `${r.serial_number}|${r.session_id}|${r.sequence_number}|${r.event_time}`

/** Recent firewall threat events with the ATT&CK technique each signature indicates. The mapping is derived on the server when the page loads. */
export default function AttackLive() {
  const s = useScope({ exact: true }); const nav = useNavigate()
  const [tactic, setTactic] = useState(''); const [view, setView] = useState<'all' | 'unmapped'>('all'); const [conf, setConf] = useState('')
  const following = !s.custom
  const connected = useLiveTicks(following)
  const q = useScoped<AttackFeed>('/api/v4/attack/events', { limit: 100, tactic: tactic || undefined, confidence: conf || undefined, unmapped: view === 'unmapped' || undefined }, { exact: true })
  const d = q.data?.data
  const newest = d?.rows[0]?.event_time
  const nowSec = Math.floor(Date.now() / 1000)

  const cols: Col<AttackRow>[] = [
    { key: 'time', header: 'Time', render: (r) => <span className="num" title={fmtFull(r.event_time)}>{fmtTime(r.event_time)}</span> },
    { key: 'tactic', header: 'Tactic', render: (r) => (r.attack.status === 'mapped' ? <span>{r.attack.mappings[0].tactic} <span className="dim mono">{r.attack.mappings[0].tactic_id}</span></span> : <span className="pill warn" title={REASON[r.attack.reason]}>Unmapped</span>) },
    { key: 'tech', header: 'Technique', render: (r) => {
      if (r.attack.status !== 'mapped') return <span className="dim">{REASON[r.attack.reason]}</span>
      const m = r.attack.mappings[0], extra = r.attack.mappings.length - 1, url = techniqueUrl(m.technique_id)
      return <span>{m.technique} {url ? <a className="mono" href={url} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()}>{m.technique_id}</a> : <span className="mono">{m.technique_id}</span>}
        {extra > 0 && <span className="pill" style={{ marginLeft: 6 }} title={r.attack.mappings.slice(1).map((x) => `${x.technique_id} ${x.technique} (${x.confidence})`).join('\n')}>+{extra}</span>}</span>
    } },
    { key: 'conf', header: 'Confidence', render: (r) => (r.attack.status === 'mapped' ? <span className={`pill ${r.attack.mappings[0].confidence === 'low' ? '' : 'ok'}`} title="How directly the signature names this technique. Every mapping is an attempt: the logs do not show that it succeeded.">{r.attack.mappings[0].confidence}</span> : <span className="dim">—</span>) },
    { key: 'ev', header: 'Evidence', wrap: true, render: (r) => (r.attack.status === 'mapped'
      ? <span title={r.attack.mappings[0].basis}>{r.attack.mappings[0].evidence.map((e) => <span key={e.field} className="pill mono" style={{ marginRight: 4 }}>{e.field}={e.value}</span>)}</span>
      : <span className="dim mono">{r.threat_category || '(no category)'}</span>) },
    { key: 'sig', header: 'Signature', wrap: true, render: (r) => <span title={r.threat_name}>{r.threat_name || '—'}</span> },
    { key: 'sev', header: 'Severity', render: (r) => <SevBadge s={r.severity} /> },
    { key: 'act', header: 'Action', render: (r) => r.action || '—' },
    { key: 'path', header: 'Source → Destination', render: (r) => <span onClick={(e) => e.stopPropagation()}><Ent type="ip" value={r.src_ip} /> → <Ent type="ip" value={r.dst_ip} />{r.dst_port ? <span className="dim">:{r.dst_port}</span> : null}</span> },
  ]

  return (
    <div className="page">
      <PageHead title="ATT&CK live" sub="Firewall threat events newest first, each with the MITRE ATT&CK technique its signature indicates. Mappings are rule-based attempts, not confirmed activity." />
      <div className="row wrap" style={{ marginBottom: 10 }}>
        <select className="input" value={tactic} onChange={(e) => setTactic(e.target.value)} aria-label="Tactic filter"><option value="">All tactics</option>{TACTICS.map(([id, n]) => <option key={id} value={id}>{n}</option>)}</select>
        <Segmented value={conf || 'any'} onChange={(v) => setConf(v === 'any' ? '' : v)} items={[{ id: 'any', label: 'Any confidence' }, { id: 'high', label: 'High' }, { id: 'medium', label: 'Medium' }, { id: 'low', label: 'Low' }]} />
        <Segmented value={view} onChange={setView} items={[{ id: 'all', label: 'All events' }, { id: 'unmapped', label: 'Unmapped only', title: 'Events no rule covers. Review these to find missing rules.' }]} />
        <div className="grow" />
        <span className="row dim" style={{ gap: 6 }}><span className={`live-dot ${following && connected ? 'pulse' : 'off'}`} /> {following ? (connected ? 'Live: streaming new events' : 'Live: connecting…') : 'Fixed time range: not live'}</span>
      </div>
      <Panel flush q={q}
        footer={d && <>
          <span>Mapped: <b className="num">{fmtInt(d.stats.mapped)}</b> of <b className="num">{fmtInt(d.stats.rows)}</b> loaded</span>
          <span title="Events no rule covers. Never given a default technique.">Unmapped: <b className="num">{fmtInt(d.stats.unmapped)}</b>{d.stats.unmapped_by_category.length ? ` (${d.stats.unmapped_by_category.slice(0, 3).map((c) => `${c.category} ×${c.n}`).join(', ')})` : ''}</span>
          <span>Newest: <b className="num">{newest ? fmtAge(nowSec - newest) : 'Not available'}</b></span>
          <span title={d.catalog.generatedAt ?? undefined}>ATT&CK data: <b>{d.catalog.attackVersion ?? 'version not recorded'}</b> · mapper v{d.mapper_version}</span>
        </>}>
        {q.isError && !d ? <ErrorBox error={q.error} onRetry={() => void q.refetch()} what="ATT&CK events" /> :
          d && !d.applicable ? <div style={{ padding: 12 }}><Empty title="Not applicable" hint="The current filters cannot match any threat events." /></div> :
            <DataTable dense cols={cols} rows={d?.rows ?? []} loading={q.isPending} rowKey={rowId} onRow={(r) => nav(`/threats/detail?${new URLSearchParams(threatLinkParams(r as unknown as Row))}`)} maxHeight="calc(100vh - 330px)"
              empty={<Empty title="No threat events match" hint={<>Nothing in {fmtFull(s.from)} → {s.custom ? fmtFull(s.to) : 'now'} matches. Widen the time range or clear a filter.</>} />} />}
      </Panel>
      {d && <div className="dim" style={{ marginTop: 6, fontSize: 11.5 }}>{d.note} {d.hasMore ? 'Only the newest 100 events are shown; narrow the time range for older ones.' : ''} Filters apply to the loaded events. See also <Link to="/attacks">Attack overview</Link>.</div>}
    </div>
  )
}
