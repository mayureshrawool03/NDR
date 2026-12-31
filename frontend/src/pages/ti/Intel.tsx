import { useRef, useState } from 'react'
import { Async, DataTable, Drawer, Empty, Kpi, Panel, Pager, type Col } from '@/ui'
import { useDebounced } from '@/ui/entity'
import { useAuth } from '@/lib/auth'
import { ageText, expiresText, EFFECTIVE_TONE, REVIEW_LABEL, REVIEW_TONE, label, useTi, useTiPost } from '@/lib/ti'
import { fmtFull, fmtInt, fmtTime } from '@/lib/format'
import { Act, ErrorNote, Facts, Pill, TiHead, FindingBody } from './parts'

const TYPES = ['ip', 'cidr', 'domain', 'sha256', 'file_name', 'file_name_pattern', 'ja3s', 'tls_cert_subject', 'http_header', 'http_uri_path', 'user_agent', 'tcp_magic', 'sni_domain', 'body_sha256']

export default function Intel() {
  const { can } = useAuth()
  const ov = useTi<any>('overview', {}, { stale: 15_000, refetchMs: 30_000 })
  return (
    <div className="page">
      <TiHead title="Threat Intelligence" sub="Indicators from the two CSIRT-Fin advisories and your own lists. An imported indicator is only data for detection and review: it never blocks anything." />
      <Async q={ov} what="the threat-intelligence overview" rows={4}>{(d) => (
        <div className="stack">
          <div className="grid g-kpi">
            <Kpi label="Active indicators" value={fmtInt(d.indicators.counts.active)} sub={<span>{fmtInt(d.indicators.counts.total)} stored · {fmtInt(d.indicators.counts.revoked)} revoked</span>} />
            <Kpi label="Not yet reviewed" value={fmtInt(d.indicators.counts.pending_review)} sub={<span>{fmtInt(d.indicators.counts.needs_attention)} need attention</span>} tone={d.indicators.counts.needs_attention ? 'warn' : undefined} />
            <Kpi label="Expiring within 14 days" value={fmtInt(d.indicators.counts.expiring_14d)} sub={<span>review or extend them</span>} tone={d.indicators.counts.expiring_14d ? 'warn' : undefined} />
            <Kpi label="Open findings" value={fmtInt(d.detections.open)} sub={<span>{fmtInt(d.detections.high_open)} high or critical · {fmtInt(d.detections.affected_hosts)} hosts</span>} tone={d.detections.high_open ? 'crit' : undefined} />
            <Kpi label="Last scan" value={d.scan ? ageText(Math.floor(Date.now() / 1000) - d.scan.finished) : 'Never'} sub={<span>{d.scan_enabled ? `every ${Math.round(d.scan_interval_sec / 60)} min` : 'scanning is switched off'}{d.scan?.running ? ' · running' : ''}</span>} tone={!d.scan_enabled ? 'warn' : undefined} />
            <Kpi label="Firewall feed" value={d.telemetry?.fresh ? 'Current' : 'STALE'} sub={<span>{d.telemetry?.span_hours != null ? `${d.telemetry.span_hours} h of history` : (d.telemetry?.error ?? 'unknown')}</span>} tone={d.telemetry?.fresh ? undefined : 'warn'} hint="When the feed is stale, an absence of findings is not evidence of safety." />
          </div>
          {d.telemetry && !d.telemetry.fresh && <div className="note warn" role="alert">{d.telemetry.note}</div>}
          <Sources rows={d.indicators.sources} byType={d.indicators.by_type} />
          {can('threat_intel.manage') ? <ImportPanel /> : <div className="dim">Importing and reviewing indicators needs the threat_intel.manage permission.</div>}
          <IocList />
          <Imports />
        </div>)}</Async>
    </div>
  )
}

function Sources({ rows, byType }: { rows: any[]; byType: any[] }) {
  return (
    <div className="grid g-2">
      <Panel flush title="Sources" sub="Where each indicator came from. Advisory metadata is kept exactly as published; nothing is invented.">
        <DataTable dense rows={rows} rowKey={(x: any) => x.id} empty={<Empty title="No source yet" hint="Import the bundled advisories below." />} cols={[
          { key: 'ref', header: 'Advisory', render: (x: any) => <span><b>{x.reference || x.id}</b><div className="dim" style={{ fontSize: 12 }}>{x.title}</div></span>, wrap: true },
          { key: 'issued', header: 'Issued', render: (x: any) => x.issued ?? '—' }, { key: 'tlp', header: 'TLP', render: (x: any) => x.tlp ?? '—' }, { key: 'n', header: 'Indicators', r: true, render: (x: any) => fmtInt(x.indicators) },
          { key: 'last', header: 'Last import', render: (x: any) => (x.last_import ? fmtTime(x.last_import) : '—') }] as Col<any>[]} />
      </Panel>
      <Panel flush title="By type" sub="Types the firewall telemetry can match are marked; the rest are stored for reference and can never produce a detection.">
        <DataTable dense rows={byType} rowKey={(x: any) => x.type} cols={[
          { key: 'label', header: 'Type', render: (x: any) => x.label }, { key: 'total', header: 'Stored', r: true, render: (x: any) => fmtInt(x.total) }, { key: 'active', header: 'Active', r: true, render: (x: any) => fmtInt(x.active) },
          { key: 'm', header: 'Can match here', render: (x: any) => <Pill tone={x.matchable ? 'ok' : 'neutral'}>{x.matchable ? 'Yes' : 'Needs other telemetry'}</Pill> }] as Col<any>[]} />
      </Panel>
    </div>
  )
}

function ImportPanel() {
  const [mode, setMode] = useState<'bundled' | 'custom'>('bundled')
  const [text, setText] = useState(''), [fmt, setFmt] = useState<'text' | 'csv' | 'json'>('text'), [sid, setSid] = useState(''), [title, setTitle] = useState(''), [ref, setRef] = useState(''), [ttl, setTtl] = useState('90')
  const [report, setReport] = useState<any>(null), [err, setErr] = useState<string | null>(null), file = useRef<HTMLInputElement>(null)
  const imp = useTiPost('ioc/import')
  const body = (dry: boolean) => (mode === 'bundled' ? { format: 'bundled', dry_run: dry } : { format: fmt, content: text, dry_run: dry, ttl_days: Number(ttl), source: { id: sid, title, reference: ref } })
  const send = (dry: boolean) => { setErr(null); imp.mutate(body(dry), { onSuccess: (r: any) => setReport(r.data), onError: (e) => { setReport(null); setErr((e as Error).message) } }) }
  const onFile = async (f?: File) => { if (!f) return; setFmt(f.name.endsWith('.json') ? 'json' : f.name.endsWith('.csv') ? 'csv' : 'text'); setText(await f.text()); setReport(null) }
  return (
    <Panel title="Import indicators" sub="Validation runs first and nothing is stored until you apply. Defanged text (1[.]2[.]3[.]4, hxxp) is restored; every address, domain, hash and network is checked; malformed entries are rejected and listed.">
      <div className="row wrap" style={{ marginBottom: 8 }}>
        <button className={`btn sm ${mode === 'bundled' ? 'on' : ''}`} onClick={() => { setMode('bundled'); setReport(null) }}>The two CSIRT-Fin advisories</button>
        <button className={`btn sm ${mode === 'custom' ? 'on' : ''}`} onClick={() => { setMode('custom'); setReport(null) }}>My own list</button>
      </div>
      {mode === 'bundled' ? <div className="dim" style={{ marginBottom: 8 }}>Advisory 261830103401 (1 Oct 2026) and ADD.1 (15 Oct 2026), extracted from the supplied PDFs with every indicator kept as printed (defanged, shorthand lists included). Re-importing is safe: duplicates are detected.</div> : (
        <div className="stack" style={{ marginBottom: 8 }}>
          <div className="row wrap">
            <input className="input" placeholder="Source id (e.g. PARTNER-FEED-1)" value={sid} onChange={(e) => setSid(e.target.value)} aria-label="Source id" />
            <input className="input" style={{ minWidth: 240 }} placeholder="Source title" value={title} onChange={(e) => setTitle(e.target.value)} aria-label="Source title" />
            <input className="input" placeholder="Reference (optional)" value={ref} onChange={(e) => setRef(e.target.value)} aria-label="Reference" />
            <select className="input" value={fmt} onChange={(e) => setFmt(e.target.value as any)} aria-label="Format"><option value="text">One per line</option><option value="csv">CSV (indicator,type,classification,confidence,expires,notes)</option><option value="json">JSON</option></select>
            <label className="row dim">Expire after <input className="input" style={{ width: 64 }} value={ttl} onChange={(e) => setTtl(e.target.value)} aria-label="Days to expiry" /> days</label>
            <input ref={file} type="file" accept=".txt,.csv,.json" onChange={(e) => void onFile(e.target.files?.[0])} aria-label="Indicator file" />
          </div>
          <textarea className="input mono" rows={6} style={{ width: '100%', height: 'auto', padding: 8 }} placeholder={'1[.]2[.]3[.]4\n193[.]37[.]32[.]72, .90, .103\nexample[.]org\n0123…sha256…'} value={text} onChange={(e) => { setText(e.target.value); setReport(null) }} aria-label="Indicators" />
        </div>)}
      <div className="row wrap">
        <button className="btn sm" disabled={imp.isPending || (mode === 'custom' && (!text.trim() || !sid || !title))} onClick={() => send(true)}>Validate (preview)</button>
        <button className="btn sm primary" disabled={imp.isPending || !report || report.applied || (report?.report?.indicators.unique ?? 0) === 0} onClick={() => send(false)}>Apply</button>
      </div>
      <ErrorNote e={err ? new Error(err) : null} />
      {report && <Report r={report} />}
    </Panel>
  )
}

export function Report({ r }: { r: any }) {
  const x = r.report, i = x.indicators
  return (
    <div style={{ marginTop: 10 }} data-testid="ioc-report">
      <div className={`note ${x.rejected_total ? 'warn' : ''}`} role="status">
        {r.applied ? 'Applied. ' : 'Preview: nothing has been stored yet. '}{fmtInt(x.total_entries)} entries read · {fmtInt(i.unique)} unique valid indicators ({fmtInt(i.new)} new, {fmtInt(i.already_stored)} already stored, {fmtInt(i.cross_source)} also listed by another source) · {fmtInt(i.duplicates_in_file)} duplicates inside the file · {fmtInt(x.entries_expanded)} shorthand list(s) expanded · {fmtInt(x.rejected_total)} rejected token(s)
      </div>
      <Facts rows={[['By type', Object.entries(x.by_type).map(([t, v]: any) => `${label(t)} ${v.unique}`).join(' · ')]]} />
      {x.rejected_total > 0 && (
        <table className="tbl dense" style={{ marginTop: 6 }} aria-label="Rejected tokens"><thead><tr><th>Rejected (not used for detection or enforcement)</th><th>Entry</th><th>Why</th></tr></thead>
          <tbody>{x.rejected.slice(0, 40).map((q: any, k: number) => <tr key={k}><td className="mono">{q.token || '(empty)'}</td><td className="r">{q.row}</td><td className="wrap">{q.message}</td></tr>)}</tbody></table>)}
      {x.unsupported_matching.length > 0 && <div className="dim" style={{ marginTop: 6, fontSize: 12 }}>Stored for reference, cannot be matched with the current telemetry: {x.unsupported_matching.map((u: any) => `${u.label} (${u.count}, needs ${u.needs})`).join('; ')}.</div>}
      {x.notes.map((n: string, k: number) => <div key={k} className="dim" style={{ fontSize: 12 }}>{n}</div>)}
    </div>
  )
}

function IocList() {
  const [f, setF] = useState({ q: '', type: '', status: '', review_status: '', source_id: '', matchable: '' }), [page, setPage] = useState(0), size = 50, [open, setOpen] = useState<number | null>(null)
  const dq = useDebounced(f.q, 350)
  const list = useTi<any>('iocs', { q: dq || undefined, type: f.type || undefined, status: f.status || undefined, review_status: f.review_status || undefined, source_id: f.source_id || undefined, matchable: f.matchable === '' ? undefined : f.matchable === 'yes', limit: size, offset: page * size })
  const set = (k: string, v: string) => { setF((s) => ({ ...s, [k]: v })); setPage(0) }
  const cols: Col<any>[] = [
    { key: 'v', header: 'Indicator', render: (x) => <span className="mono" title={x.original}>{x.normalized.length > 56 ? `${x.normalized.slice(0, 56)}…` : x.normalized}</span> },
    { key: 't', header: 'Type', render: (x) => label(x.type) },
    { key: 's', header: 'Source', render: (x) => (x.sources ?? []).map((s: string) => s.replace('CSIRT-FIN-261830103401', 'CSIRT-Fin').replace('-ADD1', ' ADD.1')).join(', ') },
    { key: 'e', header: 'State', render: (x) => <Pill tone={EFFECTIVE_TONE[x.effective_status]}>{label(x.effective_status)}</Pill> },
    { key: 'r', header: 'Review', render: (x) => <Pill tone={REVIEW_TONE[x.review_status]}>{REVIEW_LABEL[x.review_status]}</Pill> },
    { key: 'x', header: 'Expiry', render: (x) => expiresText(x.expires_at) },
    { key: 'd', header: 'Matches', r: true, render: (x) => (x.detections ? fmtInt(x.detections) : '—') },
  ]
  return (
    <Panel flush title="Indicators" sub={list.data ? `${fmtInt(list.data.data.total)} match the filters` : undefined}
      actions={<span className="row wrap">
        <input className="input" style={{ width: 200 }} placeholder="Search indicator or original text" value={f.q} onChange={(e) => set('q', e.target.value)} aria-label="Search indicators" />
        <select className="input" value={f.type} onChange={(e) => set('type', e.target.value)} aria-label="Type"><option value="">Any type</option>{TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}</select>
        <select className="input" value={f.status} onChange={(e) => set('status', e.target.value)} aria-label="State"><option value="">Any state</option><option value="active">Active</option><option value="expired">Expired</option><option value="revoked">Revoked</option></select>
        <select className="input" value={f.review_status} onChange={(e) => set('review_status', e.target.value)} aria-label="Review"><option value="">Any review</option>{Object.entries(REVIEW_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <select className="input" value={f.matchable} onChange={(e) => set('matchable', e.target.value)} aria-label="Matchable"><option value="">Matchable or not</option><option value="yes">Can be matched</option><option value="no">Reference only</option></select>
      </span>}>
      <Async q={list} what="indicators" rows={6}>{(d) => (
        <>
          <DataTable dense cols={cols} rows={d.rows} rowKey={(x: any) => x.id} onRow={(x: any) => setOpen(x.id)} selected={open != null ? String(open) : null} maxHeight="calc(100vh - 380px)" empty={<Empty title="No indicator matches" hint="Change the filters, or import a list above." />} />
          <Pager page={page} pageSize={size} hasMore={(page + 1) * size < d.total} total={d.total} onPage={setPage} />
        </>)}</Async>
      {open != null && <IocDrawer id={open} onClose={() => setOpen(null)} />}
    </Panel>
  )
}

function IocDrawer({ id, onClose }: { id: number; onClose: () => void }) {
  const { can } = useAuth()
  const r = useTi<any>('ioc', { id })
  const rev = useTiPost('ioc/review'), [note, setNote] = useState(''), [days, setDays] = useState('30')
  const go = (action: string) => rev.mutate({ id, action, note, days: Number(days) })
  return (
    <Drawer title="Indicator" onClose={onClose}>
      <Async q={r} what="the indicator" rows={6}>{(d) => (
        <div className="stack">
          <Facts rows={[['Indicator', <span className="mono">{d.normalized}</span>], ['Type', `${d.type_info?.label ?? label(d.type)}${d.matchable ? '' : ' (reference only: needs ' + (d.type_info?.needs ?? 'other telemetry') + ')'}`], ['State', <Pill tone={EFFECTIVE_TONE[d.effective_status]}>{label(d.effective_status)}</Pill>],
            ['Review', `${REVIEW_LABEL[d.review_status]}${d.reviewed_by ? ` by ${d.reviewed_by}, ${fmtTime(d.reviewed_at)}` : ''}${d.review_note ? `: ${d.review_note}` : ''}`], ['Threat classification', d.classification ? `${d.classification} (from the advisory subject)` : 'Not provided by the source'],
            ['Source confidence', d.source_confidence != null ? String(d.source_confidence) : 'Not provided by the source'], ['Imported', `${fmtFull(d.first_imported_at)} by ${d.imported_by ?? 'unknown'}`], ['Expiry', `${d.expires_at ? fmtFull(d.expires_at) : 'none'} (${d.expiry_basis})`],
            ['Matches', d.detections ? `${fmtInt(d.detections)} finding(s), last ${fmtFull(d.last_detection_at)}` : 'No finding yet']]} />
          <div><h4 style={{ margin: '4px 0' }}>Where it was listed</h4>
            <table className="tbl dense"><thead><tr><th>Source</th><th>Original text</th><th>Section</th></tr></thead><tbody>{d.sources.map((s: any, i: number) => <tr key={i}><td>{s.reference || s.source_id}</td><td className="mono wrap">{s.original}{s.expanded_from ? <div className="dim">expanded from a shorthand list</div> : null}{s.file_name ? <div className="dim">file: {s.file_name}</div> : null}{s.note ? <div className="dim">{s.note}</div> : null}</td><td className="wrap">{s.section}</td></tr>)}</tbody></table></div>
          {can('threat_intel.manage') && (
            <div className="callout"><b>Review</b>
              <div className="row wrap" style={{ marginTop: 6 }}>
                <input className="input" style={{ flex: 1, minWidth: 220 }} placeholder="Reason (10+ characters for false positive, revoke, extend)" value={note} onChange={(e) => setNote(e.target.value)} aria-label="Reason" />
                <button className="btn sm" disabled={rev.isPending} onClick={() => go('confirm')}>Confirm</button>
                <button className="btn sm" disabled={rev.isPending} onClick={() => go('needs_attention')}>Needs attention</button>
                <button className="btn sm" disabled={rev.isPending || note.trim().length < 10} onClick={() => go('false_positive')}>False positive</button>
                <Act confirm="Revoke this indicator? It stops matching immediately." run={() => go('revoke')} disabled={rev.isPending || note.trim().length < 10}>Revoke</Act>
                {d.effective_status !== 'active' && <button className="btn sm" disabled={rev.isPending} onClick={() => go('reactivate')}>Reactivate</button>}
                <span className="row dim">Extend by <input className="input" style={{ width: 56 }} value={days} onChange={(e) => setDays(e.target.value)} aria-label="Days" /> d <button className="btn sm" disabled={rev.isPending || note.trim().length < 10} onClick={() => go('extend')}>Extend</button></span>
              </div>
              <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>None of these actions touches a firewall. A false-positive or revoked indicator stops producing findings.</div>
              <ErrorNote e={rev.error} />
            </div>)}
          <div><h4 style={{ margin: '4px 0' }}>History</h4>
            <table className="tbl dense"><tbody>{d.history.map((h: any) => <tr key={h.id}><td>{fmtTime(h.ts)}</td><td>{h.actor ?? '—'}</td><td>{label(h.event)}</td><td className="wrap dim">{h.detail?.note ?? ''}</td></tr>)}</tbody></table></div>
          <div><h4 style={{ margin: '4px 0' }}>Findings for this indicator</h4>
            {d.detections_list.length ? d.detections_list.map((x: any) => <details key={x.id}><summary>#{x.id} {label(x.rule)} · {x.host_ip ?? x.peer_ip} · {x.severity} · {x.events} event(s)</summary><FindingBody d={x} /></details>) : <div className="dim">None.</div>}</div>
        </div>)}</Async>
    </Drawer>
  )
}

function Imports() {
  const r = useTi<any>('imports', {}, { stale: 30_000 }), [open, setOpen] = useState<number | null>(null)
  const one = useTi<any>('import', { id: open }, { enabled: open != null })
  return (
    <Panel flush title="Import history and validation reports" sub="Every applied import keeps its report.">
      <Async q={r} what="import history" rows={2} isEmpty={(d) => !d.rows.length} empty={<Empty title="Nothing imported yet" />}>{(d) => (
        <DataTable dense rows={d.rows} rowKey={(x: any) => x.id} onRow={(x: any) => setOpen(open === x.id ? null : x.id)} cols={[{ key: 'ts', header: 'When', render: (x: any) => fmtTime(x.ts) }, { key: 'a', header: 'By', render: (x: any) => x.actor }, { key: 'l', header: 'Label', render: (x: any) => x.label ?? '—' },
          { key: 'n', header: 'New / stored / rejected', render: (x: any) => `${x.counts.new} / ${x.counts.already_stored} / ${x.counts.cross_source} cross-source` }] as Col<any>[]} />)}</Async>
      {open != null && <div style={{ padding: 12 }}><Async q={one} what="the report" rows={2}>{(d) => <Report r={{ applied: true, report: d.report }} />}</Async></div>}
    </Panel>
  )
}
