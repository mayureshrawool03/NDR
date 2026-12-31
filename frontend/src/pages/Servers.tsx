import { useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Async, DataTable, Empty, Kpi, PageHead, Pager, Panel, type Col } from '@/ui'
import { Ent, useDebounced } from '@/ui/entity'
import { useApi, useScoped } from '@/lib/queries'
import { useAuth } from '@/lib/auth'
import { useMlPost } from '@/lib/ml'
import { CRITICALITIES, CSV_TEMPLATE, ENVIRONMENTS, cap, critTone, fileKind, type ImportReport, type InvAsset } from '@/lib/inventory'
import { fmtInt, fmtTime } from '@/lib/format'

interface List { rows: InvAsset[]; total: number; counts: { servers: number; addresses: number; by_environment: Record<string, number>; by_criticality: Record<string, number> }; last_import: any; integrity: { row: number; message: string }[]; limits: { max_assets: number; max_bytes: number } }
interface Unresolved { unresolved: { published_ip: string; internal_ip: string; sessions: number; denied: number; sources: number; ports: number[]; last_seen: number; reason: string; reason_code: string; candidates: string[] }[]; mapped_destinations: number; destinations_checked: number; note: string }

/** Server inventory: what the NDR calls each address. Imported by an administrator; the only source of server names, environments and criticality. */
export default function Servers() {
  const { can } = useAuth(); const [sp] = useSearchParams()
  const [q, setQ] = useState(sp.get('q') ?? ''); const dq = useDebounced(q, 350); const [env, setEnv] = useState(''); const [crit, setCrit] = useState(''); const [page, setPage] = useState(0); const size = 50
  const list = useApi<List>('/api/v4/inventory', { q: dq || undefined, environment: env || undefined, criticality: crit || undefined, limit: size, offset: page * size })
  const [open, setOpen] = useState<string | null>(null)
  const cols: Col<InvAsset>[] = [
    { key: 'name', header: 'Server', render: (x) => <span><b>{x.name}</b>{x.hostname && <div className="dim mono" style={{ fontSize: 12 }}>{x.hostname}</div>}</span> },
    { key: 'environment', header: 'Environment', render: (x) => <span className={`pill ${x.environment === 'production' ? 'warn' : ''}`}>{cap(x.environment)}</span> },
    { key: 'criticality', header: 'Criticality', render: (x) => <span className={`pill ${critTone(x.criticality) ?? ''}`}>{cap(x.criticality)}</span> },
    { key: 'role', header: 'Role', render: (x) => x.role || <span className="dim">Not provided</span> },
    { key: 'pub', header: 'Public IP', render: (x) => <span className="mono">{x.ips.filter((i) => i.scope === 'public').map((i) => i.ip).join(', ') || '—'}</span> },
    { key: 'priv', header: 'Private IP', render: (x) => <span className="mono">{x.ips.filter((i) => i.scope === 'private').map((i) => i.ip).join(', ') || '—'}</span> },
    { key: 'svc', header: 'Services', render: (x) => (x.services.length ? x.services.slice(0, 4).map((s) => `${s.port}/${s.protocol}`).join(', ') + (x.services.length > 4 ? ` +${x.services.length - 4}` : '') : <span className="dim">—</span>) },
    { key: 'owner', header: 'Owner', render: (x) => x.owner || <span className="dim">Not provided</span> },
  ]
  return (
    <div className="page">
      <PageHead title="Servers" sub="The server inventory is the only source of server names, environments, roles and criticality in this console. Nothing is inferred from hostnames or address ranges; a destination that is not listed is shown as Unknown."
        actions={<span className="row"><Link className="btn sm" to="/attacks">Attack overview</Link></span>} />
      <Async q={list} what="the server inventory" rows={6}>{(d) => (
        <div className="stack">
          <div className="grid g-kpi">
            <Kpi label="Servers" value={fmtInt(d.counts.servers)} sub={<span>{fmtInt(d.counts.addresses)} addresses</span>} />
            <Kpi label="Production" value={fmtInt(d.counts.by_environment.production ?? 0)} sub={<span>{fmtInt(d.counts.by_environment.staging ?? 0)} staging · {fmtInt(d.counts.by_environment.development ?? 0)} development</span>} />
            <Kpi label="Critical" value={fmtInt(d.counts.by_criticality.critical ?? 0)} sub={<span>{fmtInt(d.counts.by_criticality.high ?? 0)} high · {fmtInt(d.counts.by_criticality.unknown ?? 0)} unset</span>} tone={(d.counts.by_criticality.unknown ?? 0) > 0 ? 'warn' : undefined} />
            <Kpi label="Last import" value={d.last_import ? fmtTime(d.last_import.ts) : 'Never'} sub={<span>{d.last_import ? `${d.last_import.actor} · ${d.last_import.added} added, ${d.last_import.updated} updated` : 'import a CSV or JSON file below'}</span>} />
          </div>
          {d.integrity.length > 0 && <div className="note warn" role="alert">The stored inventory has {d.integrity.length} conflicting address assignment(s): {d.integrity.slice(0, 2).map((x) => x.message).join(' | ')}. Destinations on those addresses are shown as Unknown until corrected.</div>}
          {d.counts.servers === 0 && <div className="note warn" role="note">No server inventory has been imported. Every alert will name its target as Unknown until one is.</div>}
          <Panel flush title="Inventory" sub={`${fmtInt(d.total)} server${d.total === 1 ? '' : 's'}`}
            actions={<span className="row wrap"><input className="input" style={{ width: 200 }} placeholder="Name, host name, role or IP" value={q} onChange={(e) => { setQ(e.target.value); setPage(0) }} aria-label="Search servers" />
              <select className="input" value={env} onChange={(e) => { setEnv(e.target.value); setPage(0) }} aria-label="Environment"><option value="">Any environment</option>{ENVIRONMENTS.map((x) => <option key={x} value={x}>{cap(x)}</option>)}</select>
              <select className="input" value={crit} onChange={(e) => { setCrit(e.target.value); setPage(0) }} aria-label="Criticality"><option value="">Any criticality</option>{CRITICALITIES.map((x) => <option key={x} value={x}>{cap(x)}</option>)}</select></span>}>
            <DataTable dense cols={cols} rows={d.rows} rowKey={(x) => String(x.id)} onRow={(x) => setOpen(open === x.name ? null : x.name)} maxHeight="calc(100vh - 520px)" empty={<Empty title="No servers match" hint={d.counts.servers ? 'Change the filters.' : 'Import an inventory below.'} />} />
            {open && <Detail a={d.rows.find((x) => x.name === open)} can={can('assets.manage')} onClose={() => setOpen(null)} />}
            <Pager page={page} pageSize={size} hasMore={(page + 1) * size < d.total} total={d.total} onPage={setPage} />
          </Panel>
        </div>)}</Async>
      {can('assets.manage') ? <ImportPanel max={900_000} /> : <div className="dim" style={{ margin: '12px 0' }}>Importing needs the assets.manage permission.</div>}
      <Unresolved />
    </div>
  )
}

function Detail({ a, can, onClose }: { a: InvAsset | undefined; can: boolean; onClose: () => void }) {
  const del = useMlPost('/api/v4/inventory/delete'); const [err, setErr] = useState<string | null>(null)
  if (!a) return null
  return (
    <div className="callout" style={{ margin: 12 }}>
      <div className="row wrap" style={{ gap: 12, justifyContent: 'space-between' }}><b>{a.name}</b><span className="row"><button className="btn sm ghost" onClick={onClose}>Close</button></span></div>
      <ul className="fact-list">
        <li><span className="k">Addresses</span><span>{a.ips.map((i) => <span key={i.ip} className="mono" style={{ marginRight: 10 }}><Ent type="ip" value={i.ip} /> <span className="dim">{i.scope}{i.kind === 'shared' ? ', shared' : ''}</span></span>)}</span></li>
        <li><span className="k">Services</span>{a.services.length ? a.services.map((s) => `${s.port}/${s.protocol}${s.name ? ` (${s.name})` : ''}`).join(', ') : <span className="dim">None listed</span>}</li>
        {a.k8s && <li><span className="k">Kubernetes</span>{Object.entries(a.k8s).map(([k, v]) => `${k}: ${v}`).join(' · ')}</li>}
        {a.notes && <li><span className="k">Notes</span>{a.notes}</li>}
        <li><span className="k">Updated</span>{fmtTime(a.updated_at)} {a.updated_by ? `by ${a.updated_by}` : ''}</li>
      </ul>
      <div className="row wrap">
        {a.ips.filter((i) => i.scope === 'private').slice(0, 1).map((i) => <Link key={i.ip} className="btn sm" to={`/assets/${encodeURIComponent(i.ip)}`}>Traffic to this server</Link>)}
        <Link className="btn sm" to={`/ml/alerts?server=${encodeURIComponent(a.name)}`}>Alerts for this server</Link>
        {can && <button className="btn sm" disabled={del.isPending} onClick={() => { if (window.confirm(`Remove ${a.name} from the inventory? Past alerts keep what they recorded; new ones will show its addresses as Unknown.`)) del.mutate({ name: a.name }, { onSuccess: onClose, onError: (e) => setErr((e as Error).message) }) }}>Remove</button>}
      </div>
      {err && <div className="note warn" role="alert">{err}</div>}
    </div>
  )
}

/** Choose a file (or paste), PREVIEW the validation, then apply. Applying is all-or-nothing on the server. */
function ImportPanel({ max }: { max: number }) {
  const [text, setText] = useState(''); const [kind, setKind] = useState<'csv' | 'json'>('csv'); const [mode, setMode] = useState<'merge' | 'replace'>('merge'); const [confirm, setConfirm] = useState(false)
  const [report, setReport] = useState<ImportReport | null>(null); const [err, setErr] = useState<string | null>(null); const file = useRef<HTMLInputElement>(null)
  const imp = useMlPost<ImportReport>('/api/v4/inventory/import')
  const send = (dry: boolean) => { setErr(null); imp.mutate({ format: kind, content: text, mode, dry_run: dry, confirm_replace: !dry && mode === 'replace' && confirm }, { onSuccess: (r: any) => setReport(r.data), onError: (e) => { setReport(null); setErr((e as Error).message) } }) }
  const onFile = async (f: File | undefined) => { if (!f) return; if (f.size > max) { setErr(`The file is ${Math.round(f.size / 1000)} KB; the limit is ${Math.round(max / 1000)} KB.`); return } setKind(fileKind(f.name)); setText(await f.text()); setReport(null); setErr(null) }
  const download = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([CSV_TEMPLATE], { type: 'text/csv' })); a.download = 'ndr-server-inventory-template.csv'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 3000) }
  return (
    <Panel title="Import or update the inventory" sub="CSV or JSON. Validation runs first and nothing is stored until you apply; if any row is invalid the whole import is refused.">
      <div className="row wrap" style={{ marginBottom: 8 }}>
        <input ref={file} type="file" accept=".csv,.json,text/csv,application/json" onChange={(e) => void onFile(e.target.files?.[0])} aria-label="Inventory file" />
        <select className="input" value={kind} onChange={(e) => setKind(e.target.value as 'csv' | 'json')} aria-label="Format"><option value="csv">CSV</option><option value="json">JSON</option></select>
        <select className="input" value={mode} onChange={(e) => { setMode(e.target.value as 'merge' | 'replace'); setConfirm(false) }} aria-label="Mode"><option value="merge">Merge (add and update by name)</option><option value="replace">Replace everything</option></select>
        <button className="btn sm ghost" onClick={download}>Download CSV template</button>
      </div>
      <textarea className="input mono" rows={6} style={{ width: '100%' }} placeholder="…or paste the file here" value={text} onChange={(e) => { setText(e.target.value); setReport(null) }} aria-label="Inventory content" />
      <div className="dim" style={{ fontSize: 12, margin: '4px 0 8px' }}>Columns: name, hostname, environment (production|staging|development|other), role, criticality (critical|high|medium|low), public_ip, private_ip, shared_ip (load balancer, reverse proxy or NAT front), services (22/tcp;443/tcp:https), owner, k8s_namespace, k8s_service, notes. Several addresses: separate with semicolons.</div>
      <div className="row wrap">
        <button className="btn sm" disabled={!text.trim() || imp.isPending} onClick={() => send(true)}>Validate (preview)</button>
        {mode === 'replace' && <label className="row" style={{ gap: 4 }}><input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} /> I understand servers not in the file will be removed</label>}
        <button className="btn sm primary" disabled={!report?.ok || report.applied || imp.isPending || (mode === 'replace' && !confirm)} onClick={() => send(false)}>Apply</button>
      </div>
      {err && <div className="note warn" role="alert" style={{ marginTop: 8 }}>{err}</div>}
      {report && <Report r={report} />}
    </Panel>
  )
}

function Report({ r }: { r: ImportReport }) {
  return (
    <div style={{ marginTop: 10 }} data-testid="import-report">
      <div className={`note ${r.ok ? '' : 'warn'}`} role={r.ok ? 'status' : 'alert'}>
        {r.applied ? 'Applied. ' : r.ok ? 'Valid: nothing has been stored yet. ' : 'Refused: nothing was stored. '}
        {r.total_rows} row(s) read · {r.added.length} to add · {r.updated.length} to update · {r.unchanged.length} unchanged{r.removed.length ? ` · ${r.removed.length} to remove` : ''} · {r.errors.length} error(s) · {r.warnings.length} warning(s)
      </div>
      {r.errors.length > 0 && <Issues title="Errors (fix these first)" items={r.errors} tone="bad" />}
      {r.warnings.length > 0 && <Issues title="Warnings" items={r.warnings} tone="warn" />}
      {r.removed.length > 0 && <div className="dim" style={{ marginTop: 6 }}>Would remove: {r.removed.slice(0, 20).join(', ')}{r.removed.length > 20 ? ` +${r.removed.length - 20} more` : ''}</div>}
    </div>
  )
}
const Issues = ({ title, items, tone }: { title: string; items: { row: number; field: string; message: string }[]; tone: string }) => (
  <table className="tbl dense" style={{ marginTop: 6 }} aria-label={title}><thead><tr><th>{title}</th><th>Row</th><th>Field</th></tr></thead>
    <tbody>{items.slice(0, 50).map((x, k) => <tr key={k}><td><span className={`badge ${tone}`}>{tone === 'bad' ? 'error' : 'warning'}</span> {x.message}</td><td className="r">{x.row || '—'}</td><td className="mono">{x.field}</td></tr>)}</tbody></table>
)

/** Inbound destinations that the inventory cannot name: the work list for completing the inventory. */
function Unresolved() {
  const r = useScoped<Unresolved>('/api/v4/inventory/unresolved', {}, { stale: 60_000 })
  const cols: Col<Unresolved['unresolved'][number]>[] = [
    { key: 'pub', header: 'Published address', render: (x) => <Ent type="ip" value={x.published_ip} /> },
    { key: 'int', header: 'Translated (private) address', render: (x) => (x.internal_ip ? <Ent type="ip" value={x.internal_ip} /> : <span className="dim">none logged</span>) },
    { key: 'sessions', header: 'Inbound sessions', r: true, render: (x) => fmtInt(x.sessions) }, { key: 'denied', header: 'Denied', r: true, render: (x) => fmtInt(x.denied) }, { key: 'sources', header: 'Sources', r: true, render: (x) => fmtInt(x.sources) },
    { key: 'ports', header: 'Ports', render: (x) => x.ports.join(', ') },
    { key: 'reason', header: 'Why it cannot be named', wrap: true, render: (x) => <span title={x.reason_code}>{x.reason}</span> },
  ]
  return (
    <Panel flush title="Destinations the inventory cannot name" sub="Inbound destinations in the selected range, busiest first. Add or correct them in the inventory; nothing is guessed.">
      <Async q={r} what="unmapped destinations" rows={4}>{(d) => (
        <>
          <DataTable dense cols={cols} rows={d.unresolved} rowKey={(x) => `${x.published_ip}>${x.internal_ip}`} maxHeight={360} empty={<Empty title="Every inbound destination in this range maps to a server" hint={`${d.mapped_destinations} of ${d.destinations_checked} destinations checked.`} />} />
          <div className="dim" style={{ padding: '6px 12px' }}>{d.note}</div>
        </>)}</Async>
    </Panel>
  )
}
