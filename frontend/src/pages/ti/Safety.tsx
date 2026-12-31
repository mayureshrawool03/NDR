import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Async, DataTable, Drawer, Empty, Panel, type Col } from '@/ui'
import { Ent } from '@/ui/entity'
import { useAuth } from '@/lib/auth'
import { FACTOR_LABEL, FACTOR_TONE, IMPACT_TONE, REQ_LABEL, REQ_TONE, VERDICT_LABEL, VERDICT_TONE, label, parsePorts, splitList, useTi, useTiPost } from '@/lib/ti'
import { fmtFull, fmtTime } from '@/lib/format'
import { Act, ErrorNote, Facts, Pill, TiHead } from './parts'

export default function Safety() {
  const cfg = useTi<any>('safety/config', {}, { stale: 15_000 })
  return (
    <div className="page">
      <TiHead title="Block Safety and Impact Assessment" sub="Before anyone proposes a block: is there real evidence, is the rule narrow, could it take the website down? Cloud, CDN and hosting ownership is never evidence of malice, and nothing here ever blocks automatically." />
      <Async q={cfg} what="the safety configuration" rows={3}>{(c) => (
        <div className="stack">
          <div className="callout"><b>Policy enforced by the software</b><ul style={{ margin: '4px 0 0 18px' }}>{c.policy.map((p: string) => <li key={p}>{p}</li>)}</ul></div>
          <Assess enforcement={c.enforcement} />
          <Requests enforcement={c.enforcement} />
          <Lists rows={c.protected} />
          <Health targets={c.health_targets} />
          <Providers p={c.provider_ranges} />
        </div>)}</Async>
    </div>
  )
}

export function FactorTable({ a }: { a: any }) {
  return (
    <div className="stack">
      <div className="callout" style={{ borderLeft: `4px solid var(--${VERDICT_TONE[a.verdict] === 'ok' ? 'ok' : VERDICT_TONE[a.verdict] === 'warn' ? 'warn' : 'bad'})` }}>
        <div className="row wrap" style={{ gap: 10 }}><b style={{ fontSize: 15 }}>{VERDICT_LABEL[a.verdict].toUpperCase()}</b><Pill tone={VERDICT_TONE[a.verdict]}>{a.target.text}</Pill></div>
        <div>{a.verdict_text}</div><div className="dim" style={{ marginTop: 4 }}>{a.summary}</div>
        <div style={{ marginTop: 8 }}><b>Impact on website traffic:</b> <Pill tone={IMPACT_TONE[a.impact.level]}>{a.impact.level.toUpperCase()}</Pill> {a.impact.summary}</div>
      </div>
      <table className="tbl dense" aria-label="Assessment factors"><thead><tr><th>Check</th><th>Result</th><th>Why</th></tr></thead>
        <tbody>{a.factors.map((f: any) => <tr key={f.id}><td>{f.label}{f.blocking && f.status === 'fail' ? <span className="dim"> (blocking)</span> : ''}</td><td><Pill tone={FACTOR_TONE[f.status]}>{FACTOR_LABEL[f.status]}</Pill></td><td className="wrap">{f.detail}</td></tr>)}</tbody></table>
      <div className="grid g-2">
        <div className="callout"><b>Rollback readiness</b> <Pill tone={a.rollback.ready ? 'ok' : 'warn'}>{a.rollback.ready ? 'ready' : 'not ready'}</Pill><ol style={{ margin: '4px 0 0 18px' }}>{a.rollback.steps.map((s: string, i: number) => <li key={i}>{s}</li>)}</ol></div>
        <div className="callout"><b>Unknown or needs review</b>{[...a.unknown, ...a.needs_review].length ? <ul style={{ margin: '4px 0 0 18px' }}>{[...a.unknown, ...a.needs_review].map((s: string, i: number) => <li key={i}>{s}</li>)}</ul> : <div className="dim">Nothing outstanding.</div>}</div>
      </div>
    </div>
  )
}

function Assess({ enforcement }: { enforcement: any }) {
  const { can } = useAuth(); const [sp] = useSearchParams()
  const [f, setF] = useState({ target: sp.get('target') ?? '', direction: 'both', ports: '', ttl: '24', attest: '', reason: '' })
  const as = useTiPost('safety/assess'), create = useTiPost('enforce/create')
  const ports = parsePorts(f.ports)
  const body = { target: f.target, direction: f.direction, ports: ports ?? undefined, ttl_hours: Number(f.ttl), attest_not_shared: f.attest.trim() || undefined }
  const a = as.data?.data
  return (
    <Panel title="Assess a target" sub="Assessment only: nothing is saved until you create a request, and a request is only a recommendation until it is approved, applied and verified.">
      <div className="row wrap">
        <input className="input" style={{ width: 200 }} placeholder="Address (one IP, e.g. 45.115.124.42)" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} aria-label="Target" />
        <select className="input" value={f.direction} onChange={(e) => setF({ ...f, direction: e.target.value })} aria-label="Direction"><option value="both">Both directions</option><option value="inbound">Inbound from it</option><option value="outbound">Outbound to it</option></select>
        <input className="input" style={{ width: 150 }} placeholder="Ports (optional)" value={f.ports} onChange={(e) => setF({ ...f, ports: e.target.value })} aria-label="Ports" />
        <label className="row dim">Expires after <input className="input" style={{ width: 56 }} value={f.ttl} onChange={(e) => setF({ ...f, ttl: e.target.value })} aria-label="Hours until the rule expires" /> h</label>
        <button className="btn sm primary" disabled={as.isPending || !f.target.trim() || ports === null} onClick={() => as.mutate(body)}>{as.isPending ? 'Assessing…' : 'Assess'}</button>
      </div>
      <details style={{ margin: '8px 0' }}><summary className="dim">Shared-infrastructure attestation (optional)</summary>
        <div className="row" style={{ marginTop: 6 }}><input className="input" style={{ flex: 1 }} placeholder="Only if you have verified the address is dedicated, not shared (20+ characters): who confirmed it, how" value={f.attest} onChange={(e) => setF({ ...f, attest: e.target.value })} aria-label="Attestation" /></div>
        <div className="dim" style={{ fontSize: 12 }}>An attestation is your statement, recorded on the request. It cannot override a CDN or proxy range, a broad range, an allow-list or one of our own servers.</div></details>
      <ErrorNote e={as.error} />
      {a && (
        <div style={{ marginTop: 10 }}>
          <FactorTable a={a} />
          {can('threat_intel.manage') && (
            <div className="callout" style={{ marginTop: 10 }}><b>Save as a recommendation</b>
              <div className="dim" style={{ fontSize: 12 }}>{enforcement.enabled ? 'It can then be submitted for a second person to approve.' : 'Alert-only mode: the request stays a saved recommendation.'}{a.verdict === 'prohibited' ? ' A prohibited target cannot be saved.' : ''}</div>
              <div className="row" style={{ marginTop: 6 }}><input className="input" style={{ flex: 1 }} placeholder="Why a block is justified: what was observed (20+ characters)" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} aria-label="Reason" />
                <button className="btn sm" disabled={create.isPending || a.verdict === 'prohibited' || f.reason.trim().length < 20} onClick={() => create.mutate({ ...body, reason: f.reason })}>Save recommendation</button></div>
              {create.data && <div className="note" role="status" style={{ marginTop: 6 }}>Saved as {(create.data as any).data.id}. Find it under Block requests below.</div>}
              <ErrorNote e={create.error} />
            </div>)}
        </div>)}
    </Panel>
  )
}

function Requests({ enforcement }: { enforcement: any }) {
  const r = useTi<any>('enforce/requests', { limit: 50 }, { stale: 5_000, refetchMs: 15_000 }), [open, setOpen] = useState<string | null>(null)
  return (
    <Panel flush title="Block requests" sub="Each one moves through assess, approve (a different person), pre-change health, applied by a person, post-change health, and expiry. A person applies every change on the firewall.">
      <Async q={r} what="requests" rows={3} isEmpty={(d) => !d.rows.length} empty={<Empty title="No block request yet" hint="Assess a target above and save it as a recommendation." />}>{(d) => (
        <DataTable dense rows={d.rows} rowKey={(x: any) => x.id} onRow={(x: any) => setOpen(x.id)} selected={open} cols={[
          { key: 'id', header: 'Request', render: (x: any) => x.id }, { key: 't', header: 'Target', render: (x: any) => <Ent type="ip" value={x.target} /> }, { key: 'd', header: 'Direction', render: (x: any) => x.direction },
          { key: 's', header: 'Status', render: (x: any) => <Pill tone={REQ_TONE[x.status]}>{REQ_LABEL[x.status] ?? x.status}</Pill> }, { key: 'v', header: 'Assessment', render: (x: any) => <Pill tone={VERDICT_TONE[x.verdict]}>{VERDICT_LABEL[x.verdict]}</Pill> },
          { key: 'by', header: 'By', render: (x: any) => x.requested_by }, { key: 'e', header: 'Expires', render: (x: any) => fmtTime(x.expires_at) }, { key: 'h', header: 'Health after', render: (x: any) => (x.health_verdict ? label(x.health_verdict) : '—') }] as Col<any>[]} />)}</Async>
      {open && <RequestDrawer id={open} enforcement={enforcement} onClose={() => setOpen(null)} />}
    </Panel>
  )
}

function RequestDrawer({ id, enforcement, onClose }: { id: string; enforcement: any; onClose: () => void }) {
  const { can, state } = useAuth()
  const r = useTi<any>('enforce/request', { id }, { stale: 2_000, refetchMs: 8_000 })
  const act = useTiPost('enforce/submit'), approve = useTiPost('enforce/approve'), reject = useTiPost('enforce/reject'), cancel = useTiPost('enforce/cancel'), exp = useTiPost('enforce/export'), pre = useTiPost('enforce/precheck'), apply = useTiPost('enforce/apply'), post = useTiPost('enforce/postcheck'), rb = useTiPost('enforce/rollback')
  const [note, setNote] = useState(''), [ref, setRef] = useState('')
  const me = state.status === 'ready' ? state.me.user.login_id : ''
  const err = act.error ?? approve.error ?? reject.error ?? cancel.error ?? exp.error ?? pre.error ?? apply.error ?? post.error ?? rb.error
  return (
    <Drawer title={`Block request ${id}`} onClose={onClose}>
      <Async q={r} what="the request" rows={6}>{(d) => {
        const st = d.status, contain = can('response.contain'), manage = can('threat_intel.manage')
        const spec = exp.data?.data
        return (
          <div className="stack">
            <Facts rows={[['Target', <Ent type="ip" value={d.target} />], ['Direction', d.direction], ['Ports', d.scope.ports?.length ? d.scope.ports.join(', ') : 'any'], ['Status', <Pill tone={REQ_TONE[st]}>{REQ_LABEL[st]}</Pill>], ['Reason', d.reason],
              ['Requested', `${d.requested_by}, ${fmtFull(d.requested_at)}`], ['Approved', d.approved_by ? `${d.approved_by}, ${fmtFull(d.approved_at)}: ${d.approval_note ?? ''}` : null], ['Applied', d.applied_by ? `${d.applied_by}, ${fmtFull(d.applied_at)}, change ${d.firewall_change_ref}` : null],
              ['Rule expires', `${fmtFull(d.expires_at)}${['applied', 'verified', 'unhealthy'].includes(st) ? ' (REMOVE the rule by then)' : ''}`], ['Health after change', d.health_verdict ? label(d.health_verdict) : null], ['Incident', d.incident_id]]} />
            {d.rollback?.reason && <div className={`note ${d.rollback.recommended ? 'warn' : ''}`} role={d.rollback.recommended ? 'alert' : 'status'}><b>Rollback evaluation: {d.rollback.recommended ? 'RECOMMENDED' : label(d.rollback.decision)}.</b> {d.rollback.reason} <span className="dim">({d.rollback.policy})</span></div>}
            <details open={!['verified', 'rolled_back', 'expired', 'cancelled', 'rejected'].includes(st)}><summary><b>Assessment</b> at {fmtTime(d.assessment_at)}</summary><FactorsLite a={d.assessment} /></details>
            {!enforcement.enabled && st === 'draft' && <div className="note">Alert-only mode: this stays a saved recommendation. Submitting and approving are switched off by an administrator.</div>}
            {enforcement.enabled && (
              <div className="callout"><b>Next step</b>
                <div className="row wrap" style={{ marginTop: 6 }}>
                  <input className="input" style={{ flex: 1, minWidth: 220 }} placeholder="Note (approval: what you checked; others: a reason)" value={note} onChange={(e) => setNote(e.target.value)} aria-label="Note" />
                  {st === 'draft' && manage && <Act primary run={() => act.mutate({ id })} disabled={act.isPending}>Submit for approval</Act>}
                  {st === 'pending_approval' && contain && <Act primary confirm={`Approve the block of ${d.target}? A person must still apply it on the firewall.`} run={() => approve.mutate({ id, note })} disabled={approve.isPending || d.requested_by === me} title={d.requested_by === me ? 'A different person must approve' : undefined}>Approve</Act>}
                  {st === 'pending_approval' && contain && <Act run={() => reject.mutate({ id, note })} disabled={reject.isPending || note.trim().length < 5}>Reject</Act>}
                  {['draft', 'pending_approval', 'approved'].includes(st) && (manage || contain) && <Act confirm="Cancel this request?" run={() => cancel.mutate({ id, note })} disabled={cancel.isPending || note.trim().length < 5}>Cancel</Act>}
                  {['approved', 'applied', 'verified', 'unhealthy'].includes(st) && contain && <button className="btn sm" disabled={exp.isPending} onClick={() => exp.mutate({ id })}>Show the change to apply</button>}
                  {st === 'approved' && contain && <button className="btn sm" disabled={pre.isPending} onClick={() => pre.mutate({ id })}>1. Record health BEFORE the change</button>}
                  {['applied', 'verified', 'unhealthy'].includes(st) && contain && <button className="btn sm" disabled={post.isPending} onClick={() => post.mutate({ id })}>Check health now</button>}
                  {['applied', 'verified', 'unhealthy'].includes(st) && contain && <Act confirm="Confirm that the rule has been REMOVED from the firewall?" run={() => rb.mutate({ id, note })} disabled={rb.isPending || note.trim().length < 10}>Confirm rollback done</Act>}
                </div>
                {st === 'approved' && contain && (
                  <div className="row wrap" style={{ marginTop: 6 }}><input className="input" style={{ width: 260 }} placeholder="2. Firewall change reference (ticket or job id)" value={ref} onChange={(e) => setRef(e.target.value)} aria-label="Change reference" />
                    <Act primary confirm="Record that YOU applied this change on the firewall just now? The NDR does not apply it; it will measure website health afterwards." run={() => apply.mutate({ id, change_ref: ref, note })} disabled={apply.isPending || ref.trim().length < 3}>3. I applied the change</Act></div>)}
                <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>The software never writes to the firewall. It records, validates and measures; a person applies and removes every rule.</div>
              </div>)}
            <ErrorNote e={err} />
            {spec && <div className="callout"><b>Change specification</b> <span className="dim">(a template: review it against your rulebase; the NDR never executes it)</span><pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: 12 }}>{spec.cli_template}</pre><div className="dim" style={{ fontSize: 12 }}>Rollback: {spec.rollback.join(' ')}</div></div>}
            {d.checks.length > 0 && <div><h4 style={{ margin: '4px 0' }}>Website health checks</h4>
              <table className="tbl dense"><thead><tr><th>Time</th><th>Phase</th><th>Target</th><th>Result</th><th>HTTP</th><th>Latency</th><th>Error</th></tr></thead><tbody>{d.checks.map((c: any, i: number) => <tr key={i}><td>{fmtTime(c.ts)}</td><td>{c.phase}</td><td>{c.target_name}</td><td><Pill tone={c.ok ? 'ok' : 'bad'}>{c.ok ? 'OK' : 'FAIL'}</Pill></td><td>{c.status_code ?? '—'}</td><td>{c.latency_ms != null ? `${c.latency_ms} ms` : '—'}</td><td className="wrap">{c.error ?? ''}</td></tr>)}</tbody></table></div>}
            {d.incident && <div className="callout"><b>Critical incident {d.incident.id}</b> opened {fmtFull(d.incident.ts)} ({d.incident.status}). Firewall logs for the blocked address were preserved ({d.evidence.reduce((n: number, e: any) => n + e.row_count, 0)} rows); application logs are not available to this module and should be preserved on the servers.</div>}
            <div><h4 style={{ margin: '4px 0' }}>Audit trail for this request</h4>
              <table className="tbl dense"><tbody>{d.audit.map((a: any) => <tr key={a.id}><td>{fmtTime(a.ts)}</td><td>{a.actor}</td><td>{label(a.action)}</td><td>{a.from_status ? `${a.from_status} → ${a.to_status}` : ''}</td></tr>)}</tbody></table></div>
          </div>)
      }}</Async>
    </Drawer>
  )
}

const FactorsLite = ({ a }: { a: any }) => (
  <table className="tbl dense"><tbody>{a.factors.map((f: any) => <tr key={f.id}><td>{f.label}</td><td><Pill tone={FACTOR_TONE[f.status]}>{FACTOR_LABEL[f.status]}</Pill></td><td className="wrap">{f.detail}</td></tr>)}</tbody></table>
)

function Lists({ rows }: { rows: any[] }) {
  const { can } = useAuth(); const add = useTiPost('safety/protected/add'), del = useTiPost('safety/protected/remove')
  const [f, setF] = useState({ kind: 'never_block', name: '', cidr: '', ports: '', reason: '' })
  return (
    <Panel flush title="Never-block list and protected services" sub="Never-block: addresses or networks that must never be blocked (a payment partner, a monitoring service). Protected service: a service whose traffic a block must not disturb; the website-impact estimate is measured against these and your production servers.">
      <DataTable dense rows={rows} rowKey={(x: any) => String(x.id)} empty={<Empty title="Nothing configured" hint="Without protected services (or production servers in the inventory) website impact is reported as UNKNOWN." />} cols={[
        { key: 'k', header: 'List', render: (x: any) => (x.kind === 'never_block' ? 'Never block' : 'Protected service') }, { key: 'n', header: 'Name', render: (x: any) => x.name }, { key: 'c', header: 'Network', render: (x: any) => <span className="mono">{x.cidr}</span> },
        { key: 'p', header: 'Ports', render: (x: any) => (x.ports.length ? x.ports.join(', ') : 'any') }, { key: 'r', header: 'Why', wrap: true, render: (x: any) => x.reason }, { key: 'b', header: 'Added', render: (x: any) => `${x.created_by}, ${fmtTime(x.created_at)}` },
        { key: 'x', header: '', render: (x: any) => (can('threat_intel.manage') ? <Act confirm="Remove this entry?" run={() => del.mutate({ id: x.id })}>Remove</Act> : null) }] as Col<any>[]} />
      {can('threat_intel.manage') && (
        <div className="row wrap" style={{ padding: 12 }}>
          <select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })} aria-label="List"><option value="never_block">Never block</option><option value="protected_service">Protected service</option></select>
          <input className="input" placeholder="Name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} aria-label="Name" />
          <input className="input" placeholder="Address or network" value={f.cidr} onChange={(e) => setF({ ...f, cidr: e.target.value })} aria-label="Network" />
          <input className="input" style={{ width: 130 }} placeholder="Ports (optional)" value={f.ports} onChange={(e) => setF({ ...f, ports: e.target.value })} aria-label="Ports" />
          <input className="input" style={{ minWidth: 220 }} placeholder="Why" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} aria-label="Reason" />
          <button className="btn sm" disabled={add.isPending || !f.name || !f.cidr || f.reason.length < 5 || parsePorts(f.ports) === null} onClick={() => add.mutate({ ...f, ports: parsePorts(f.ports) ?? [] }, { onSuccess: () => setF({ ...f, name: '', cidr: '', ports: '', reason: '' }) })}>Add</button>
        </div>)}
      <div style={{ padding: '0 12px 8px' }}><ErrorNote e={add.error ?? del.error} /></div>
    </Panel>
  )
}

function Health({ targets }: { targets: any[] }) {
  const { can } = useAuth(); const save = useTiPost('health/targets/save'), del = useTiPost('health/targets/delete'), run = useTiPost('health/run')
  const recent = useTi<any>('health/targets', {}, { stale: 10_000 })
  const [f, setF] = useState({ id: '', name: '', url: '', codes: '200', latency: '3000', critical: true, kind: 'http', host: '', port: '' })
  const codes = splitList(f.codes).map(Number)
  const result = run.data?.data
  return (
    <Panel flush title="Website and API health checks" sub="Measured before and after every approved change. With none configured, the effect of a change cannot be measured, and the assessment says so.">
      <DataTable dense rows={targets} rowKey={(x: any) => x.id} empty={<Empty title="No health check configured" hint="Add at least the website over HTTP and HTTPS, and the payment API health endpoint." />} cols={[
        { key: 'n', header: 'Name', render: (x: any) => x.name }, { key: 't', header: 'Target', render: (x: any) => <span className="mono">{x.kind === 'tcp' ? `${x.host}:${x.port}` : x.url}</span> }, { key: 'c', header: 'Expect', render: (x: any) => (x.kind === 'tcp' ? 'connect' : x.expected_codes.join('/')) },
        { key: 'l', header: 'Max latency', render: (x: any) => `${x.max_latency_ms} ms` }, { key: 'cr', header: 'Critical', render: (x: any) => (x.critical ? 'yes' : 'no') }, { key: 'e', header: 'Enabled', render: (x: any) => (x.enabled ? 'yes' : 'no') },
        { key: 'x', header: '', render: (x: any) => (can('settings.edit') ? <Act confirm="Delete this health check?" run={() => del.mutate({ id: x.id })}>Delete</Act> : null) }] as Col<any>[]} />
      <div className="row wrap" style={{ padding: 12 }}>
        {can('threat_intel.manage') && <button className="btn sm" disabled={run.isPending || !targets.length} onClick={() => run.mutate({})}>Run all checks now</button>}
        {result && <Pill tone={!result.configured ? 'neutral' : result.healthy ? 'ok' : 'bad'}>{!result.configured ? 'Not configured' : result.healthy ? `Healthy (${result.total} checks)` : `Failing: ${result.failed.map((x: any) => x.target_name).join(', ')}`}</Pill>}
      </div>
      {can('settings.edit') && (
        <div className="row wrap" style={{ padding: '0 12px 12px' }}>
          <select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })} aria-label="Kind"><option value="http">HTTP(S)</option><option value="tcp">TCP dependency</option></select>
          <input className="input" style={{ width: 120 }} placeholder="id (site-https)" value={f.id} onChange={(e) => setF({ ...f, id: e.target.value })} aria-label="Id" />
          <input className="input" placeholder="Name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} aria-label="Name" />
          {f.kind === 'http' ? <input className="input" style={{ minWidth: 260 }} placeholder="https://www.example.com/health" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} aria-label="URL" /> : <><input className="input" placeholder="host" value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })} aria-label="Host" /><input className="input" style={{ width: 80 }} placeholder="port" value={f.port} onChange={(e) => setF({ ...f, port: e.target.value })} aria-label="Port" /></>}
          {f.kind === 'http' && <input className="input" style={{ width: 100 }} placeholder="codes" value={f.codes} onChange={(e) => setF({ ...f, codes: e.target.value })} aria-label="Expected codes" />}
          <input className="input" style={{ width: 90 }} placeholder="max ms" value={f.latency} onChange={(e) => setF({ ...f, latency: e.target.value })} aria-label="Max latency" />
          <label className="row dim"><input type="checkbox" checked={f.critical} onChange={(e) => setF({ ...f, critical: e.target.checked })} /> critical</label>
          <button className="btn sm" disabled={save.isPending || !f.id || !f.name} onClick={() => save.mutate({ id: f.id, name: f.name, kind: f.kind, url: f.url, host: f.host, port: Number(f.port), expected_codes: codes, max_latency_ms: Number(f.latency), critical: f.critical })}>Save check</button>
        </div>)}
      <div style={{ padding: '0 12px 8px' }}><ErrorNote e={save.error ?? del.error ?? run.error} /></div>
      <Async q={recent} what="recent checks" rows={1}>{(d) => (d.recent.length ? (
        <DataTable dense rows={d.recent.slice(0, 12)} rowKey={(x: any, i) => `${x.ts}${x.target_id}${i}`} cols={[{ key: 't', header: 'Time', render: (x: any) => fmtTime(x.ts) }, { key: 'p', header: 'Phase', render: (x: any) => `${x.phase}${x.request_id ? ` (${x.request_id})` : ''}` }, { key: 'n', header: 'Target', render: (x: any) => x.target_name }, { key: 'o', header: 'Result', render: (x: any) => <Pill tone={x.ok ? 'ok' : 'bad'}>{x.ok ? 'OK' : 'FAIL'}</Pill> }, { key: 'h', header: 'HTTP', render: (x: any) => x.status_code ?? '—' }, { key: 'l', header: 'Latency', render: (x: any) => (x.latency_ms != null ? `${x.latency_ms} ms` : '—') }] as Col<any>[]} />) : <div className="dim" style={{ padding: '0 12px 12px' }}>No check has run yet.</div>)}</Async>
    </Panel>
  )
}

function Providers({ p }: { p: any }) {
  const { can } = useAuth(); const reload = useTiPost('providers/reload')
  return (
    <Panel title="Shared-infrastructure knowledge" sub="Used only to make blocking safer. A match never makes an address malicious; not finding an address here never proves it is dedicated.">
      <Facts rows={[['Ranges loaded', `${p.loaded} (${p.operator_ranges} from your file${p.file ? `: ${p.file}` : ', none configured'}; the rest built in: Cloudflare)`], ['Providers', p.providers.join(', ')], ['Problem', p.error]]} />
      <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>To recognise cloud providers (AWS, Azure, Google Cloud ...) mount a range file and set TI_PROVIDER_RANGES_FILE (see docs/CSIRT_FIN.md). Until then, provider ownership of an address is shown as UNKNOWN.</div>
      {can('settings.edit') && <div style={{ marginTop: 6 }}><button className="btn sm" onClick={() => reload.mutate({})} disabled={reload.isPending}>Reload ranges</button></div>}
      <ErrorNote e={reload.error} />
    </Panel>
  )
}
