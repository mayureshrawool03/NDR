import { useMemo, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Copy, Plus, Trash2 } from 'lucide-react'
import { Async, DataTable, Drawer, Empty, PageHead, Panel, Tabs, type Col } from '@/ui'
import { useGet } from '@/lib/queries'
import { del, post, put } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { fmtFull, fmtInt } from '@/lib/format'

interface User { id: string; login_id: string; full_name: string; email: string; department: string; role: string; status: string; password_change_required: boolean; last_login_at: number | null; last_login_ip: string | null; locked_until: number | null; created_at: number }
interface Role { key: string; label: string; description: string; builtin: boolean; permissions: string[]; users: number }
interface Link { setup_url: string; expires_at: number; delivery?: unknown }

const STATUS_TONE: Record<string, string> = { ACTIVE: 'ok', PENDING: 'warn', DISABLED: 'neutral', LOCKED: 'bad' }
const StatusPill = ({ s }: { s: string }) => <span className={`badge ${STATUS_TONE[s] ?? 'neutral'}`}>{s.toLowerCase()}</span>

export default function Users() {
  const { can } = useAuth()
  const [tab, setTab] = useState<'users' | 'roles'>('users')
  const roles = useGet<Role[]>('/api/roles', { stale: 15_000 })
  return (
    <div className="page">
      <PageHead title="User Management" sub="Create and remove accounts and assign each person a role. A role decides which pages and actions the account can use. Every change is written to the audit log." />
      <Tabs value={tab} onChange={setTab} items={[{ id: 'users', label: 'Users' }, ...(can('roles.view') ? [{ id: 'roles' as const, label: 'Roles & permissions', count: roles.data?.data.length }] : [])]} />
      <div style={{ height: 12 }} />
      {tab === 'users' ? <UsersTab roles={roles.data?.data ?? []} /> : <RolesTab roles={roles.data?.data ?? []} q={roles} />}
    </div>
  )
}

// ------------------------------------------------------------------ users
function UsersTab({ roles }: { roles: Role[] }) {
  const { can, state } = useAuth()
  const [q, setQ] = useState(''); const [status, setStatus] = useState(''); const [sel, setSel] = useState<string | null>(null); const [creating, setCreating] = useState(false)
  const path = `/api/users?q=${encodeURIComponent(q)}&status=${status}`
  const users = useGet<User[]>(path, { stale: 5_000 })
  const roleLabel = (k: string) => roles.find((r) => r.key === k)?.label ?? k
  const selected = users.data?.data.find((u) => u.id === sel)
  const meLogin = state.status === 'ready' ? state.me.user.login_id : ''
  const cols: Col<User>[] = [
    { key: 'login', header: 'Login ID', render: (u) => <span><b>{u.login_id}</b>{u.login_id === meLogin && <span className="dim"> (you)</span>}</span> },
    { key: 'name', header: 'Name', render: (u) => u.full_name },
    { key: 'email', header: 'Email', render: (u) => <span className="muted">{u.email}</span> },
    { key: 'dept', header: 'Department', render: (u) => u.department || <span className="dim">—</span> },
    { key: 'role', header: 'Role', render: (u) => roleLabel(u.role) },
    { key: 'status', header: 'Status', render: (u) => <StatusPill s={u.status} /> },
    { key: 'last', header: 'Last sign-in', render: (u) => (u.last_login_at ? fmtFull(u.last_login_at) : <span className="dim">Never</span>) },
  ]
  return (
    <>
      <Panel title="Accounts" sub={users.data ? `${fmtInt(users.data.data.length)} shown` : undefined}
        actions={<>
          <input className="input" placeholder="Search name, login, email, department" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 260 }} aria-label="Search users" />
          <select className="select" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status"><option value="">All statuses</option><option value="active">Active</option><option value="pending">Pending</option><option value="disabled">Disabled</option><option value="locked">Locked</option></select>
          {can('users.create') && <button className="btn primary" onClick={() => setCreating(true)}><Plus size={14} />Create user</button>}
        </>} q={users} flush>
        <Async q={users} rows={6} isEmpty={(d) => !d.length} empty={<Empty title="No users match" hint="Clear the search or status filter." />}>
          {(d) => <DataTable cols={cols} rows={d} rowKey={(u) => u.id} selected={sel} onRow={(u) => setSel(u.id)} maxHeight={560} />}
        </Async>
      </Panel>
      {creating && <CreateUser roles={roles} onClose={() => setCreating(false)} />}
      {selected && <UserDetail user={selected} roles={roles} isSelf={selected.login_id === meLogin} onClose={() => setSel(null)} />}
    </>
  )
}

function useRefresh() { const qc = useQueryClient(); return () => qc.invalidateQueries({ queryKey: ['v4get'] }) }

function LinkBox({ link, what }: { link: Link; what: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="stack" style={{ gap: 6 }}>
      <div className="note">{what} Give this one-time link to the person. It expires {fmtFull(link.expires_at)} and is shown only now.</div>
      <div className="row"><input className="input" readOnly value={link.setup_url} style={{ flex: 1, fontFamily: 'var(--mono)', fontSize: 11.5 }} onFocus={(e) => e.currentTarget.select()} aria-label="One-time link" />
        <button type="button" className="btn" onClick={() => { void navigator.clipboard?.writeText(link.setup_url); setCopied(true) }}><Copy size={13} />{copied ? 'Copied' : 'Copy'}</button></div>
    </div>
  )
}

function CreateUser({ roles, onClose }: { roles: Role[]; onClose: () => void }) {
  const refresh = useRefresh()
  const [f, setF] = useState({ login_id: '', full_name: '', email: '', department: '', role: 'soc_analyst', password: '' })
  const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false); const [done, setDone] = useState<{ login: string; link?: Link } | null>(null)
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((x) => ({ ...x, [k]: e.target.value }))
  const role = roles.find((r) => r.key === f.role)
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null)
    try {
      const r = await post<{ data: { user: User; setup_url?: string; expires_at?: number } }>('/api/users', { ...f, password: f.password || undefined })
      setDone({ login: r.data.user.login_id, link: r.data.setup_url ? { setup_url: r.data.setup_url, expires_at: r.data.expires_at! } : undefined }); void refresh()
    } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  return (
    <Drawer title={<b>Create user</b>} onClose={onClose}>
      {done ? (
        <div className="stack">
          <div className="note">Account <b>{done.login}</b> was created.</div>
          {done.link ? <LinkBox link={done.link} what="No password was set, so the account is pending until the person chooses one." /> : <div className="note">The person must change the initial password at first sign-in.</div>}
          <button className="btn primary" onClick={onClose} style={{ justifyContent: 'center' }}>Done</button>
        </div>
      ) : (
        <form className="stack" onSubmit={submit}>
          <div className="field"><label htmlFor="nl">Login ID</label><input id="nl" className="input" autoFocus value={f.login_id} onChange={set('login_id')} placeholder="first.last" /><span className="dim" style={{ fontSize: 11 }}>3-64 characters: lower-case letters, digits, dot, underscore, hyphen, @. Cannot be changed later.</span></div>
          <div className="field"><label htmlFor="nn">Full name</label><input id="nn" className="input" value={f.full_name} onChange={set('full_name')} /></div>
          <div className="field"><label htmlFor="ne">Email</label><input id="ne" className="input" type="email" value={f.email} onChange={set('email')} /></div>
          <div className="field"><label htmlFor="nd">Department</label><input id="nd" className="input" value={f.department} onChange={set('department')} /></div>
          <div className="field"><label htmlFor="nr">Role</label>
            <select id="nr" className="select" value={f.role} onChange={set('role')}>{roles.map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}</select>
            {role && <span className="dim" style={{ fontSize: 11.5 }}>{role.description} · {role.permissions.length} permissions</span>}</div>
          <div className="field"><label htmlFor="np">Initial password <span className="dim">(optional)</span></label><input id="np" className="input" type="password" autoComplete="new-password" value={f.password} onChange={set('password')} /><span className="dim" style={{ fontSize: 11 }}>Leave empty to generate a one-time setup link instead. A password set here must be changed at first sign-in.</span></div>
          {err && <div className="note warn" role="alert">{err}</div>}
          <div className="row"><button className="btn primary" disabled={busy || !f.login_id || !f.email || !f.role}>{busy ? 'Creating…' : 'Create user'}</button><button type="button" className="btn ghost" onClick={onClose}>Cancel</button></div>
        </form>
      )}
    </Drawer>
  )
}

function UserDetail({ user, roles, isSelf, onClose }: { user: User; roles: Role[]; isSelf: boolean; onClose: () => void }) {
  const { can } = useAuth(); const refresh = useRefresh()
  const [f, setF] = useState({ full_name: user.full_name, email: user.email, department: user.department, role: user.role })
  const [busy, setBusy] = useState<string | null>(null); const [msg, setMsg] = useState<string | null>(null); const [err, setErr] = useState<string | null>(null); const [link, setLink] = useState<Link | null>(null); const [confirmDel, setConfirmDel] = useState(false)
  const dirty = f.full_name !== user.full_name || f.email !== user.email || f.department !== user.department || f.role !== user.role
  const act = async (name: string, fn: () => Promise<unknown>, ok: string) => {
    setBusy(name); setErr(null); setMsg(null)
    try { await fn(); setMsg(ok); await refresh() } catch (x) { setErr((x as Error).message) } finally { setBusy(null) }
  }
  const p = (suffix: string) => post(`/api/users/${encodeURIComponent(user.id)}/${suffix}`, {})
  return (
    <Drawer title={<div><b>{user.full_name}</b> <StatusPill s={user.status} /><div className="dim" style={{ fontSize: 12 }}>{user.login_id}</div></div>} onClose={onClose}>
      <div className="stack">
        <div className="stack" style={{ gap: 10 }}>
          <div className="field"><label>Full name</label><input className="input" value={f.full_name} disabled={!can('users.update')} onChange={(e) => setF({ ...f, full_name: e.target.value })} /></div>
          <div className="field"><label>Email</label><input className="input" value={f.email} disabled={!can('users.update')} onChange={(e) => setF({ ...f, email: e.target.value })} /></div>
          <div className="field"><label>Department</label><input className="input" value={f.department} disabled={!can('users.update')} onChange={(e) => setF({ ...f, department: e.target.value })} /></div>
          <div className="field"><label>Role</label>
            <select className="select" value={f.role} disabled={!can('users.update') || isSelf} onChange={(e) => setF({ ...f, role: e.target.value })}>{roles.map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}</select>
            <span className="dim" style={{ fontSize: 11.5 }}>{isSelf ? 'You cannot change your own role.' : (roles.find((r) => r.key === f.role)?.description ?? '')}{f.role !== user.role && ' Changing the role signs the user out of every session.'}</span></div>
          {can('users.update') && <div className="row"><button className="btn primary" disabled={!dirty || busy === 'save'} onClick={() => void act('save', () => put(`/api/users/${encodeURIComponent(user.id)}`, f), 'Changes saved.')}>Save changes</button>{dirty && <button className="btn ghost" onClick={() => setF({ full_name: user.full_name, email: user.email, department: user.department, role: user.role })}>Reset</button>}</div>}
        </div>

        <div className="note" style={{ fontSize: 12 }}>
          Last sign-in: {user.last_login_at ? `${fmtFull(user.last_login_at)}${user.last_login_ip ? ` from ${user.last_login_ip}` : ''}` : 'never'} · Created {fmtFull(user.created_at)}{user.password_change_required && ' · must change password at next sign-in'}
        </div>

        {(msg || err) && <div className={`note ${err ? 'warn' : ''}`} role={err ? 'alert' : 'status'}>{err ?? msg}</div>}
        {link && <LinkBox link={link} what="Password reset." />}

        <div>
          <div className="dim" style={{ fontSize: 11, marginBottom: 6 }}>ACCOUNT ACTIONS</div>
          <div className="row wrap">
            {can('users.disable') && !isSelf && (user.status === 'DISABLED' ? <button className="btn" disabled={!!busy} onClick={() => void act('en', () => p('enable'), 'Account enabled.')}>Enable</button> : <button className="btn" disabled={!!busy} onClick={() => void act('dis', () => p('disable'), 'Account disabled and signed out.')}>Disable</button>)}
            {can('users.update') && user.status === 'LOCKED' && <button className="btn" disabled={!!busy} onClick={() => void act('un', () => p('unlock'), 'Account unlocked.')}>Unlock</button>}
            {can('users.reset_password') && !isSelf && <button className="btn" disabled={!!busy} onClick={() => void act('rp', async () => { const r = await p('reset-password') as { data: Link }; setLink(r.data) }, 'Password reset link created.')}>Reset password</button>}
            {can('users.force_password_change') && !user.password_change_required && <button className="btn" disabled={!!busy} onClick={() => void act('fc', () => p('force-password-change'), 'The user must change the password at next sign-in.')}>Force password change</button>}
            {can('users.revoke_sessions') && <button className="btn" disabled={!!busy} onClick={() => void act('rs', () => p('revoke-sessions'), 'All sessions revoked.')}>Revoke sessions</button>}
          </div>
        </div>

        {can('users.delete') && !isSelf && (
          <div style={{ borderTop: '1px solid var(--line)', paddingTop: 12 }}>
            <div className="dim" style={{ fontSize: 11, marginBottom: 6 }}>DANGER ZONE</div>
            {!confirmDel ? <button className="btn" onClick={() => setConfirmDel(true)}><Trash2 size={13} />Delete user…</button> : (
              <div className="stack" style={{ gap: 8 }}>
                <div className="note warn">Permanently delete <b>{user.login_id}</b>? Their sessions end immediately and the account cannot be recovered. Their past activity stays in the audit log. To keep the account but block access, use Disable instead.</div>
                <div className="row"><button className="btn primary" disabled={busy === 'del'} onClick={() => void act('del', async () => { await del(`/api/users/${encodeURIComponent(user.id)}`); onClose() }, 'User deleted.')}>Yes, delete</button><button className="btn ghost" onClick={() => setConfirmDel(false)}>Cancel</button></div>
              </div>
            )}
          </div>
        )}
      </div>
    </Drawer>
  )
}

// ------------------------------------------------------------------ roles
const GROUP_LABEL: Record<string, string> = { dashboard: 'Dashboard', alerts: 'Alerts', alert: 'Alerts', incidents: 'Incidents', incident: 'Incidents', investigation: 'Investigation', hunt: 'Investigation', network: 'Network', pcap: 'Packet capture', threat_intel: 'Threat intelligence', assets: 'Assets', detection: 'Detections', reports: 'Reports', report: 'Reports', evidence: 'Reports', audit: 'Administration', settings: 'Administration', response: 'Response', users: 'Users', roles: 'Roles', sessions: 'Sessions', security: 'Security' }
const groupOf = (perm: string) => GROUP_LABEL[perm.split('.')[0]] ?? 'Other'

function RolesTab({ roles, q }: { roles: Role[]; q: ReturnType<typeof useGet<Role[]>> }) {
  const { can, state } = useAuth()
  const [key, setKey] = useState<string | null>(null)
  const myRole = state.status === 'ready' ? state.me.user.role : ''
  const role = roles.find((r) => r.key === (key ?? roles[0]?.key))
  const cols: Col<Role>[] = [
    { key: 'label', header: 'Role', render: (r) => <span><b>{r.label}</b>{r.builtin && <span className="dim"> built-in</span>}</span> },
    { key: 'desc', header: 'Description', wrap: true, render: (r) => <span className="muted">{r.description}</span> },
    { key: 'perms', header: 'Permissions', r: true, render: (r) => fmtInt(r.permissions.length) },
    { key: 'users', header: 'Users', r: true, render: (r) => fmtInt(r.users) },
  ]
  return (
    <div className="grid g-2" style={{ alignItems: 'start' }}>
      <Panel title="Roles" sub="Select a role to see what it can do" q={q} flush>
        <Async q={q} rows={6} isEmpty={(d) => !d.length}>{(d) => <DataTable cols={cols} rows={d} rowKey={(r) => r.key} selected={role?.key} onRow={(r) => setKey(r.key)} dense />}</Async>
      </Panel>
      {role && <RoleEditor key={role.key} role={role} editable={can('roles.manage') && role.key !== 'super_admin' && role.key !== myRole} />}
    </div>
  )
}

function RoleEditor({ role, editable }: { role: Role; editable: boolean }) {
  const refresh = useRefresh()
  const [perms, setPerms] = useState<Set<string>>(new Set(role.permissions)); const [busy, setBusy] = useState(false); const [msg, setMsg] = useState<string | null>(null); const [err, setErr] = useState<string | null>(null)
  const groups = useMemo(() => { const m = new Map<string, string[]>(); for (const p of CATALOGUE) { const g = groupOf(p); m.set(g, [...(m.get(g) ?? []), p]) } return [...m.entries()] }, [])
  const dirty = perms.size !== role.permissions.length || role.permissions.some((p) => !perms.has(p))
  const toggle = (p: string) => setPerms((s) => { const n = new Set(s); if (n.has(p)) n.delete(p); else n.add(p); return n })
  const save = async () => { setBusy(true); setErr(null); setMsg(null); try { await put(`/api/roles/${encodeURIComponent(role.key)}`, { permissions: [...perms] }); setMsg('Permissions saved. Signed-in users with this role pick them up on their next request.'); await refresh() } catch (x) { setErr((x as Error).message) } finally { setBusy(false) } }
  return (
    <Panel title={<>{role.label} <span className="dim" style={{ fontWeight: 400 }}>· {fmtInt(perms.size)} of {CATALOGUE.length} permissions · {fmtInt(role.users)} {role.users === 1 ? 'user' : 'users'}</span></>} sub={role.description}
      actions={editable ? <button className="btn primary" disabled={!dirty || busy} onClick={() => void save()}>{busy ? 'Saving…' : 'Save permissions'}</button> : undefined}>
      {!editable && <div className="note" style={{ marginBottom: 10 }}>{role.key === 'super_admin' ? 'Super Admin always holds every permission.' : 'This role is read-only for you: you need the roles.manage permission, and you cannot edit your own role.'}</div>}
      {(msg || err) && <div className={`note ${err ? 'warn' : ''}`} style={{ marginBottom: 10 }} role={err ? 'alert' : 'status'}>{err ?? msg}</div>}
      <div className="stack" style={{ gap: 14 }}>
        {groups.map(([g, list]) => (
          <div key={g}><div className="dim" style={{ fontSize: 11, marginBottom: 4 }}>{g.toUpperCase()}</div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(230px, 1fr))', gap: '2px 14px' }}>
              {list.map((p) => <label key={p} className="row" style={{ gap: 6, fontSize: 12.5, opacity: perms.has(p) ? 1 : 0.55 }}><input type="checkbox" checked={perms.has(p)} disabled={!editable} onChange={() => toggle(p)} /><span style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }}>{p}</span></label>)}
            </div></div>
        ))}
      </div>
    </Panel>
  )
}

/** Mirror of the server's permission catalogue (backend/server/auth/permissions.ts). The server validates every name; this only lists them. */
const CATALOGUE = [
  'dashboard.view', 'alerts.view', 'alert.acknowledge', 'alert.assign', 'alert.suppress', 'alert.escalate', 'alert.false_positive',
  'incidents.view', 'incident.create', 'incident.update', 'incident.assign', 'incident.close', 'incident.comment',
  'investigation.view', 'investigation.create', 'investigation.edit', 'hunt.run', 'hunt.save',
  'network.view', 'network.connections.view', 'network.sessions.view', 'pcap.view', 'pcap.download',
  'threat_intel.view', 'threat_intel.manage', 'assets.view', 'assets.manage',
  'detection.view', 'detection.create', 'detection.edit', 'detection.toggle', 'detection.test',
  'reports.view', 'report.generate', 'report.export', 'dashboard.customize', 'evidence.export',
  'audit.view', 'settings.view', 'settings.edit', 'response.contain',
  'users.view', 'users.create', 'users.update', 'users.delete', 'users.disable', 'users.reset_password', 'users.force_password_change', 'users.revoke_sessions',
  'roles.view', 'roles.manage', 'sessions.view', 'sessions.revoke', 'security.settings',
]
