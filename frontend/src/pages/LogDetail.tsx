import { useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowLeft } from 'lucide-react'
import { Async, Panel, PageHead, SevBadge } from '@/ui'
import { useApi } from '@/lib/queries'
import { fmtDur, fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { analyzeConfig, analyzeSystem } from '@/lib/logKnowledge'

// Full-page, plain-text view of one system or configuration log record (opened from the System Logs / Configuration Logs lists).
// The record is looked up by device + event time + sequence number. The raw log line is deliberately not shown.
// Analysis = built-in reference text (src/lib/logKnowledge.ts) + live counts and neighbouring events from ClickHouse.
export default function LogDetail({ kind }: { kind: 'system' | 'config' }) {
  const [sp] = useSearchParams(); const nav = useNavigate()
  const t = Number(sp.get('t')); const d = sp.get('d') ?? ''; const seq = sp.get('s') ?? '0'
  const q = useApi<{ available?: boolean; reason?: string; row: any | null; matches: number; stats: any; near_system: any[]; near_config: any[] }>(`/api/v4/${kind}-logs`, { section: 'analysis', t, device: d, seq }, { enabled: t > 0, stale: 60_000 })
  const listPath = kind === 'system' ? '/system-logs' : '/config-logs'
  const back = () => (window.history.length > 1 ? nav(-1) : nav(listPath))
  const title = kind === 'system' ? 'System log' : 'Configuration log'

  return (
    <div className="page">
      <PageHead title={<><button className="btn sm ghost icon" onClick={back} aria-label="Back"><ArrowLeft size={15} /></button> {title}</>} sub={t > 0 ? `Event at ${fmtFull(t)}${d ? ` · ${d}` : ''}` : 'Missing event reference'} />
      {t > 0 && (
        <Async q={q} rows={8} isEmpty={(x) => !x.row} empty={<Panel><p style={{ margin: 0 }}>This record was not found. It may have been removed, or the reference in the address is incomplete.</p></Panel>}>
          {(x) => {
            const r = x.row
            const rows: [string, React.ReactNode][] = (kind === 'system' ? [
              ['Time', `${fmtFull(r.t)} (device offset ${r.event_time_offset || 'unknown'})`], ['Device', r.device], ['Serial number', r.serial_number],
              ['Severity', r.severity ? <SevBadge s={r.severity} /> : ''], ['Subtype', r.subtype], ['Event', r.event_id], ['Module', r.module], ['Object', r.object], ['Virtual system', r.vsys],
              ['Sequence number', r.seq !== '0' ? r.seq : ''], ['Action flags', r.action_flags], ['Received from', r.host], ['Stored at', fmtFull(r.ingested)], ['Notes', (r.parse_warnings ?? []).join('; ')],
            ] : [
              ['Time', `${fmtFull(r.t)} (device offset ${r.event_time_offset || 'unknown'})`], ['Device', r.device], ['Object', r.config_object], ['Record name', r.record_name],
              ['Sequence number', r.seq !== '0' ? r.seq : ''], ['Action flags', r.action_flags], ['Received from', r.host], ['Stored at', fmtFull(r.ingested)], ['Notes', (r.parse_warnings ?? []).join('; ')],
            ]) as [string, React.ReactNode][]
            const a = kind === 'system' ? analyzeSystem(r) : analyzeConfig(r)
            const st = x.stats
            const segs = kind === 'config' ? String(r.config_path || '').split('/').filter(Boolean) : []
            return (
              <>
                {x.matches > 1 && <div className="note warn" style={{ marginBottom: 12 }}>{x.matches} records share this time, device and sequence number; the first is shown.</div>}
                <Panel title="What this is" sub={a.basis === 'reference' ? 'Explanation from the built-in reference' : 'Built only from the fields of this record'}>
                  <p style={{ margin: '0 0 8px', fontSize: 16, fontWeight: 600 }}>{a.title}</p>
                  <p style={{ margin: 0, lineHeight: 1.6 }}>{a.what}</p>
                  {kind === 'system' && r.description && <p style={{ margin: '12px 0 0', lineHeight: 1.6 }}><span className="dim">Firewall message: </span>{r.description}</p>}
                </Panel>
                <Panel title="What it means"><p style={{ margin: 0, lineHeight: 1.6 }}>{kind === 'system' && r.severity && <><SevBadge s={r.severity} />{' '}</>}{a.meaning}</p></Panel>
                {kind === 'config' && (
                  <Panel title="Configuration path" sub="From the top of the configuration tree down to the object">
                    <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.8 }}>{segs.map((sg, i) => <li key={i} className="mono" style={{ wordBreak: 'break-all' }}>{sg}</li>)}</ol>
                  </Panel>
                )}
                {a.extracted.length > 0 && <Panel title="Found in the record"><dl style={{ margin: 0 }}>{a.extracted.map(([k, v]) => <div key={k} style={{ display: 'flex', gap: 12, padding: '4px 0' }}><dt style={{ width: 240, color: 'var(--text-2)' }}>{k}</dt><dd className="mono" style={{ margin: 0 }}>{v}</dd></div>)}</dl></Panel>}
                {a.causes.length > 0 && <Panel title="Likely causes"><ul style={{ margin: 0, paddingLeft: 20, lineHeight: 1.7 }}>{a.causes.map((c) => <li key={c}>{c}</li>)}</ul></Panel>}
                <Panel title="What to check"><ul style={{ margin: 0, paddingLeft: 20, lineHeight: 1.7 }}>{a.checks.map((c) => <li key={c}>{c}</li>)}</ul></Panel>
                <Panel title="How often this happens" sub={kind === 'system' ? 'Same event on this device, 24 h either side' : 'Same object, 7 days either side'} q={q}>
                  {st && st.count > 0 ? (
                    <ul style={{ margin: 0, paddingLeft: 20, lineHeight: 1.7 }}>
                      <li><b>{fmtInt(st.count)}</b> time{st.count === 1 ? '' : 's'} in this window, first at {fmtFull(st.first_seen)}, last at {fmtFull(st.last_seen)}.</li>
                      {kind === 'system' && st.median_gap_seconds != null && st.count > 2 && <li>Typical gap between occurrences: <b>{fmtDur(st.median_gap_seconds)}</b>{st.median_gap_seconds <= 600 && st.count >= 5 ? ' — it keeps repeating at a steady pace, which points to an automatic retry or a standing condition rather than a one-off.' : '.'}</li>}
                      {kind === 'system' && st.objects > 1 && <li>It involves {fmtInt(st.objects)} different objects.</li>}
                      {st.devices_with_event > 1 ? <li>Seen on <b>{fmtInt(st.devices_with_event)}</b> devices, so it is not specific to one firewall.</li> : <li>Seen on this device only.</li>}
                      {st.count === 1 && <li>This is the only occurrence, so there is no pattern yet.</li>}
                    </ul>
                  ) : <p style={{ margin: 0 }} className="dim">No other occurrences found in this window.</p>}
                </Panel>
                <Panel title="Around the same time" sub="Same device, 5 minutes either side" flush>
                  {[...(x.near_config ?? []).map((n: any) => ({ t: n.t, kind: 'Configuration', text: n.config_path })), ...(x.near_system ?? []).map((n: any) => ({ t: n.t, kind: 'System', text: `${n.severity ? n.severity + ' · ' : ''}${[n.subtype, n.event_id].filter(Boolean).join(' / ')}${n.description ? ': ' + n.description : ''}` }))].sort((p, z) => p.t - z.t).map((n, i) => (
                    <div key={i} style={{ display: 'flex', gap: 12, padding: '8px 16px', borderTop: i ? '1px solid var(--line)' : undefined }}>
                      <span className="dim" style={{ width: 150, flex: 'none' }}>{fmtTime(n.t)}</span><span style={{ width: 100, flex: 'none' }}>{n.kind}</span><span style={{ wordBreak: 'break-word' }}>{n.text}</span>
                    </div>
                  ))}
                  {!(x.near_config?.length || x.near_system?.length) && <p style={{ margin: 0, padding: 16 }} className="dim">Nothing else was logged for this device in that window.</p>}
                </Panel>
                <Panel title="Limits of this analysis"><ul style={{ margin: 0, paddingLeft: 20, lineHeight: 1.7 }} className="dim">{a.limits.map((l) => <li key={l}>{l}</li>)}</ul></Panel>
                <Panel title="Details">
                  <table style={{ width: '100%', borderCollapse: 'collapse' }}><tbody>
                    {rows.filter(([, v]) => v !== '' && v != null).map(([k, v]) => (
                      <tr key={k} style={{ borderBottom: '1px solid var(--line)' }}>
                        <th scope="row" style={{ textAlign: 'left', fontWeight: 500, padding: '8px 16px 8px 0', width: 200, verticalAlign: 'top', color: 'var(--text-2)' }}>{k}</th>
                        <td style={{ padding: '8px 0', wordBreak: 'break-word' }}>{v}</td>
                      </tr>
                    ))}
                  </tbody></table>
                </Panel>
              </>
            )
          }}
        </Async>
      )}
    </div>
  )
}
