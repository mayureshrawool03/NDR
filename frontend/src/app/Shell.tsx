import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import { Activity, ArrowDownToLine, ArrowLeftRight, ArrowUpFromLine, BarChart3, Bell, Cpu, Gauge, Globe, Siren, Clock, Crosshair, FileText, Flame, Globe2, HeartPulse, KeyRound, LayoutDashboard, LogOut, Moon, Network, PanelLeftClose, PanelLeftOpen, Plus, RefreshCw, Search, Shield, ShieldAlert, Sun, Users, Waypoints, X, Radio } from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { useApi, useGet, useScoped } from '@/lib/queries'
import { incomplete, target, totalHits, type SearchReply } from '@/lib/search'
import { FILTERS, OUTCOME_LABEL, RANGES, tickClock, useGo, useNowSec, useRefreshedAt, useScope } from '@/lib/scope'
import { COMBINE_RULE, NEG_PREFIX, OP_LABEL, conflictMessage, validateFilterValue, type Op } from '@/lib/filterRules'
import { fmtAge, fmtFull, fmtTime, tzLabel, fmtDur } from '@/lib/format'
import { EntityMenuHost, useDebounced } from '@/ui/entity'
import { EventDrawer } from '@/pages/EventDrawer'

interface NavItem { to: string; label: string; icon: ReactNode; perm: string; end?: boolean }
const NAV: { group: string; items: NavItem[] }[] = [
  { group: 'Monitor', items: [
    { to: '/', label: 'Overview', icon: <LayoutDashboard size={16} />, perm: 'dashboard.view', end: true },
    { to: '/live', label: 'Live Traffic', icon: <Radio size={16} />, perm: 'network.connections.view' },
    { to: '/flows', label: 'Source → Destination IPs', icon: <Waypoints size={16} />, perm: 'network.connections.view' },
    { to: '/attacks', label: 'Attack Overview', icon: <Siren size={16} />, perm: 'alerts.view' },
    { to: '/attack-live', label: 'ATT&CK Live', icon: <Crosshair size={16} />, perm: 'alerts.view' },
    { to: '/threats', label: 'Threat Center', icon: <ShieldAlert size={16} />, perm: 'alerts.view' },
    { to: '/map', label: 'Global Threat Map', icon: <Globe2 size={16} />, perm: 'network.view' },
    { to: '/system-logs', label: 'System Logs', icon: <FileText size={16} />, perm: 'network.view' },
    { to: '/config-logs', label: 'Configuration Logs', icon: <FileText size={16} />, perm: 'network.view' },
  ] },
  { group: 'Traffic', items: [
    { to: '/traffic/inbound', label: 'Inbound', icon: <ArrowDownToLine size={16} />, perm: 'network.view' },
    { to: '/traffic/outbound', label: 'Outbound', icon: <ArrowUpFromLine size={16} />, perm: 'network.view' },
    { to: '/traffic/east-west', label: 'East-west', icon: <ArrowLeftRight size={16} />, perm: 'network.view' },
  ] },
  { group: 'Alerts & Incidents', items: [
    { to: '/critical', label: 'Critical Alerts', icon: <Flame size={16} />, perm: 'threat_intel.view' },
    { to: '/ml/incidents', label: 'Incidents', icon: <ShieldAlert size={16} />, perm: 'alerts.view' },
    { to: '/ml/alerts', label: 'Alerts', icon: <Siren size={16} />, perm: 'alerts.view' },
    { to: '/ml/detections', label: 'Detections', icon: <Search size={16} />, perm: 'detection.view' },
  ] },
  { group: 'Assets', items: [
    { to: '/assets', label: 'Assets', icon: <Waypoints size={16} />, perm: 'assets.view' },
    { to: '/servers', label: 'Server Inventory', icon: <Waypoints size={16} />, perm: 'assets.view' },
  ] },
  { group: 'Investigations', items: [
    { to: '/attackers', label: 'Attacker Investigation', icon: <Crosshair size={16} />, perm: 'investigation.view' },
    { to: '/hunt', label: 'Threat Hunting', icon: <Search size={16} />, perm: 'hunt.run' },
  ] },
  { group: 'Intel & Topology', items: [
    { to: '/ip', label: 'IP Intelligence', icon: <Globe size={16} />, perm: 'investigation.view' },
    { to: '/explorer', label: 'Network Topology', icon: <Network size={16} />, perm: 'network.view' },
  ] },
  { group: 'CSIRT-Fin Threat Intel', items: [
    { to: '/ti', label: 'Threat Intelligence', icon: <Crosshair size={16} />, perm: 'threat_intel.view', end: true },
    { to: '/ti/matches', label: 'IOC Matches', icon: <Search size={16} />, perm: 'threat_intel.view' },
    { to: '/ti/outbound', label: 'Suspicious Outbound', icon: <ArrowUpFromLine size={16} />, perm: 'threat_intel.view' },
    { to: '/ti/c2', label: 'C2 Detection', icon: <Radio size={16} />, perm: 'threat_intel.view' },
    { to: '/ti/behavior', label: 'Behavioral Anomalies', icon: <Activity size={16} />, perm: 'threat_intel.view' },
    { to: '/ti/hosts', label: 'Host Investigation', icon: <Waypoints size={16} />, perm: 'investigation.view' },
    { to: '/ti/hunt', label: 'Historical Hunting', icon: <Clock size={16} />, perm: 'hunt.run' },
    { to: '/ti/safety', label: 'Block Safety', icon: <Shield size={16} />, perm: 'threat_intel.view' },
    { to: '/ti/timeline', label: 'Incident Timeline', icon: <ShieldAlert size={16} />, perm: 'threat_intel.view' },
    { to: '/ti/audit', label: 'Enforcement Audit', icon: <FileText size={16} />, perm: 'threat_intel.view' },
    { to: '/ti/coverage', label: 'Coverage and Rules', icon: <Flame size={16} />, perm: 'threat_intel.view' },
  ] },
  { group: 'Analysis', items: [
    { to: '/analytics', label: 'Network Analytics', icon: <BarChart3 size={16} />, perm: 'network.view' },
    { to: '/firewall', label: 'Firewall Analysis', icon: <Shield size={16} />, perm: 'network.view' },
    { to: '/ml', label: 'ML Detections', icon: <Cpu size={16} />, perm: 'detection.view', end: true },
    { to: '/reports', label: 'Reports', icon: <FileText size={16} />, perm: 'reports.view' },
  ] },
  { group: 'System Health', items: [
    { to: '/health', label: 'Data Health', icon: <HeartPulse size={16} />, perm: 'dashboard.view' },
    { to: '/ml/models', label: 'Model Health', icon: <Gauge size={16} />, perm: 'detection.view' },
    { to: '/ml/rules', label: 'Detection Rules', icon: <Flame size={16} />, perm: 'detection.view' },
    { to: '/ml/notifications', label: 'Notifications', icon: <Bell size={16} />, perm: 'settings.view' },
    { to: '/users', label: 'User Management', icon: <Users size={16} />, perm: 'users.view' },
  ] },
]
export const NAV_FLAT = NAV.flatMap((g) => g.items)

export function Shell({ children }: { children: ReactNode }) {
  const { can, state, logout } = useAuth()
  const [collapsed, setCollapsed] = useState(() => { try { return localStorage.getItem('ndr4.rail') === '1' } catch { return false } })
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme ?? (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'))
  const [palette, setPalette] = useState(false)
  const nav = useNavigate(); const loc = useLocation()
  const toggleRail = () => setCollapsed((c) => { try { localStorage.setItem('ndr4.rail', c ? '0' : '1') } catch { /* ignore */ } return !c })
  const flipTheme = () => { const n = theme === 'dark' ? 'light' : 'dark'; setTheme(n); document.documentElement.dataset.theme = n; try { localStorage.setItem('ndr4.theme', n) } catch { /* ignore */ } }
  useEffect(() => {
    const h = (e: KeyboardEvent) => { if ((e.key === 'k' && (e.metaKey || e.ctrlKey)) || (e.key === '/' && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement || e.target instanceof HTMLSelectElement))) { e.preventDefault(); setPalette(true) } }
    window.addEventListener('keydown', h); return () => window.removeEventListener('keydown', h)
  }, [])
  const me = state.status === 'ready' ? state.me : null
  return (
    <div className={`shell ${collapsed ? 'collapsed' : ''}`}>
      <aside className="rail">
        <div className="brand"><span className="logo"><Flame size={15} /></span><span>NDR<small>v4</small></span></div>
        <nav className="nav" aria-label="Primary">
          {NAV.map((g) => {
            const items = g.items.filter((i) => can(i.perm))
            if (!items.length) return null
            return <div key={g.group} style={{ display: 'contents' }}><div className="grp">{g.group}</div>{items.map((i) => (
              <NavLink key={i.to} to={{ pathname: i.to, search: keepRange(loc.search) }} end={i.end} title={i.label} className={({ isActive }) => (isActive || (i.to === '/ip' && loc.pathname.startsWith('/ip')) || (i.to === '/ml/incidents' && loc.pathname === '/attacks') ? 'active' : '')}>{i.icon}<span>{i.label}</span></NavLink>))}</div>
          })}
        </nav>
        <div className="rail-foot">
          <button className="btn ghost" onClick={toggleRail} title={collapsed ? 'Expand navigation' : 'Collapse navigation'}>{collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}<span className="lbl">Collapse</span></button>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="gsearch btn" style={{ justifyContent: 'flex-start', color: 'var(--text-3)', padding: '0 10px 0 30px', position: 'relative' }} onClick={() => setPalette(true)} aria-label="Search (Ctrl or Command K)" aria-keyshortcuts="Control+K Meta+K">
            <Search size={14} style={{ position: 'absolute', left: 9, top: 8 }} />Search IPs, hosts, applications, rules, threats, alerts… <span className="kbd" style={{ marginLeft: 'auto' }}>⌘K</span>
          </button>
          <div className="grow" />
          <RangePicker />
          <RefreshControl />
          <button className="btn icon ghost" onClick={flipTheme} title="Toggle light / dark theme" aria-label="Toggle theme">{theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}</button>
          <div className="row" style={{ gap: 6 }}>
            <span className="dim" title={me?.user.email}>{me?.user.login_id}</span>
            <button className="btn icon ghost" onClick={() => nav('/account/password')} title="Change password" aria-label="Change password"><KeyRound size={15} /></button>
            <button className="btn icon ghost" onClick={() => void logout()} title="Sign out" aria-label="Sign out"><LogOut size={15} /></button>
          </div>
        </header>
        <FreshnessBanner />
        <ScopeBar />
        <main className="scrollarea" id="main">{children}</main>
      </div>
      <EntityMenuHost />
      <EventDrawer />
      {palette && <Palette onClose={() => setPalette(false)} />}
    </div>
  )
}
const keepRange = (search: string) => { const p = new URLSearchParams(search); const n = new URLSearchParams(); for (const k of ['r', 'from', 'to']) if (p.get(k)) n.set(k, p.get(k)!); const s = n.toString(); return s ? `?${s}` : '' }

// ------------------------------------------------------------ time range
const toLocalInput = (sec: number) => { const d = new Date((sec + 19800) * 1000); const p = (n: number) => String(n).padStart(2, '0'); return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}T${p(d.getUTCHours())}:${p(d.getUTCMinutes())}` }
function RangePicker() {
  const s = useScope(); const [open, setOpen] = useState(false)
  const [a, setA] = useState(''); const [b, setB] = useState(''); const ref = useRef<HTMLDivElement>(null)
  useEffect(() => { if (open) { setA(toLocalInput(s.from)); setB(toLocalInput(s.to)) } }, [open]) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { const h = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }; document.addEventListener('mousedown', h); return () => document.removeEventListener('mousedown', h) }, [])
  const bad = !a || !b || new Date(b) <= new Date(a) || (new Date(`${b}:00+05:30`).getTime() - new Date(`${a}:00+05:30`).getTime()) > 31 * 86400_000
  return (
    <div ref={ref} style={{ position: 'relative' }}>
      <button className="btn" onClick={() => setOpen((o) => !o)} aria-haspopup="listbox" aria-expanded={open}><Clock size={14} />{s.rangeLabel}{s.custom && <span className="dim">{fmtTime(s.from)} → {fmtTime(s.to)}</span>}</button>
      {open && (
        <div className="pop" style={{ position: 'absolute', right: 0, top: 36, width: 290 }}>
          {RANGES.map((r) => <button key={r.id} className={s.rangeId === r.id ? 'on' : ''} onClick={() => { s.setRange(r.id); setOpen(false) }}>{r.label}{s.rangeId === r.id && ' ✓'}</button>)}
          <div className="hd" style={{ marginTop: 6 }}>Custom range ({tzLabel()}, max 31 days)</div>
          <div className="stack" style={{ padding: 6, gap: 6 }}>
            <input className="input" type="datetime-local" value={a} onChange={(e) => setA(e.target.value)} aria-label="From" />
            <input className="input" type="datetime-local" value={b} onChange={(e) => setB(e.target.value)} aria-label="To" />
            <button className="btn primary" disabled={bad} onClick={() => { s.setRange('c', Math.floor(new Date(a).getTime() / 1000), Math.floor(new Date(b).getTime() / 1000)); setOpen(false) }} style={{ justifyContent: 'center' }}>Apply</button>
          </div>
        </div>
      )}
    </div>
  )
}

// ------------------------------------------------------------ refresh + freshness
const INTERVALS = [{ v: 0, l: 'Off' }, { v: 15, l: '15 s' }, { v: 30, l: '30 s' }, { v: 60, l: '1 min' }, { v: 300, l: '5 min' }]
function RefreshControl() {
  const [iv, setIv] = useState(() => { try { return Number(localStorage.getItem('ndr4.refresh') ?? 60) } catch { return 60 } })
  const [open, setOpen] = useState(false)
  const s = useScope(); const refreshedAt = useRefreshedAt();
  const [, force] = useState(0)
  useEffect(() => { if (!iv || s.custom) return; const t = setInterval(() => { if (!document.hidden) tickClock() }, iv * 1000); return () => clearInterval(t) }, [iv, s.custom])
  useEffect(() => { const t = setInterval(() => force((n) => n + 1), 5000); return () => clearInterval(t) }, [])
  const fresh = useGet<{ latest_event: number; latest_ingest: number; now: number }>('/api/freshness', { refetchMs: 20_000, stale: 15_000 })
  const f = fresh.data?.data
  const lag = f ? f.now - f.latest_event : null
  const tone = fresh.isError ? 'bad' : lag == null ? 'off' : lag <= 120 ? '' : lag <= 900 ? 'stale' : 'bad'
  return (
    <div style={{ position: 'relative' }}>
      <div className="row" style={{ gap: 4 }}>
        <button className="btn icon" onClick={() => tickClock()} title="Refresh now" aria-label="Refresh now"><RefreshCw size={14} /></button>
        <button className="btn" onClick={() => setOpen((o) => !o)} title="Data freshness and auto-refresh" aria-expanded={open}>
          <span className={`live-dot ${tone} ${tone === '' && iv ? 'pulse' : ''}`} />
          <span className="num">{lag == null ? 'Freshness unknown' : lag <= 120 ? 'Live' : `Data ${fmtDur(lag)} old`}</span>
          <span className="dim">{iv ? `· auto ${INTERVALS.find((x) => x.v === iv)?.l}` : '· auto off'}</span>
        </button>
      </div>
      {open && (
        <div className="pop" style={{ position: 'absolute', right: 0, top: 36, width: 340, padding: 10 }}>
          <div className="stack" style={{ gap: 8 }}>
            <Fact k="Latest event observed" v={f ? `${fmtFull(f.latest_event)} (${fmtAge(f.now - f.latest_event)})` : 'Not available'} hint="Event timestamp of the newest traffic log in ClickHouse" />
            <Fact k="Latest ingest" v={f ? fmtFull(Math.floor(f.latest_ingest)) : 'Not available'} hint="When the newest row reached ClickHouse" />
            <Fact k="Last successful refresh" v={`${fmtTime(Math.floor(refreshedAt / 1000))} (${fmtAge(Math.round((Date.now() - refreshedAt) / 1000))})`} hint="When any panel last received data" />
            <Fact k="Query window ends" v={fmtFull(s.to)} hint="The end of the time range used by every panel" />
            <div className="note">This console polls ClickHouse; it is not a stream. Updates arrive at the refresh interval, and ClickHouse ingestion itself adds a small lag.</div>
            <div className="row"><span className="muted">Auto-refresh</span><div className="grow" /><select className="select" value={iv} disabled={s.custom} onChange={(e) => { const v = Number(e.target.value); setIv(v); try { localStorage.setItem('ndr4.refresh', String(v)) } catch { /* ignore */ } }}>{INTERVALS.map((x) => <option key={x.v} value={x.v}>{x.l}</option>)}</select></div>
            <div className="row"><span className="muted">Time zone</span><div className="grow" /><span>India Standard Time (IST)</span></div>
            {s.custom && <div className="dim">Auto-refresh is paused for a fixed custom range.</div>}
          </div>
        </div>
      )}
    </div>
  )
}
const Fact = ({ k, v, hint }: { k: string; v: string; hint?: string }) => <div><div className="dim" style={{ fontSize: 11 }} title={hint}>{k}</div><div className="num">{v}</div></div>

function FreshnessBanner() {
  const fresh = useGet<{ latest_event: number; now: number }>('/api/freshness', { refetchMs: 20_000, stale: 15_000 })
  const f = fresh.data?.data
  if (fresh.isError) return <div className="banner bad" role="alert"><b>ClickHouse query failed.</b> <span className="muted">{fresh.error.message}</span><button className="btn sm" onClick={() => void fresh.refetch()}>Retry</button></div>
  if (f && f.now - f.latest_event > 900) return <div className="banner warn"><b>No new traffic events for {fmtDur(f.now - f.latest_event)}.</b> <span className="muted">This can be a quiet network or an ingestion problem. <NavLink to="/health">Check Data Health</NavLink> for the distinction.</span></div>
  return null
}

// ------------------------------------------------------------ scope bar
function ScopeBar() {
  const s = useScope(); const [adding, setAdding] = useState(false)
  const loc = useLocation()
  if (loc.pathname.startsWith('/account') || loc.pathname === '/health') return null
  const timeOnly = loc.pathname === '/hunt'
  return (
    <div className="scopebar" aria-label="Active filters">
      <span className="lbl" title={COMBINE_RULE}>Scope</span>
      <span className="chip" style={{ paddingRight: 9 }}><b>Time</b>{s.rangeLabel}{s.custom && ` · ${fmtTime(s.from)} → ${fmtTime(s.to)}`}</span>
      {!timeOnly && s.active.map(({ def, values, neg, param }) => (
        <span className={`chip ${neg ? 'neg' : ''}`} key={param} title={neg ? `Hides traffic where ${def.label} equals ${values.join(' or ')}. ${COMBINE_RULE}` : COMBINE_RULE}>
          <b>{def.label}{neg ? ' ≠' : ''}</b><span className="trunc">{def.key === 'out' ? values.map((v) => OUTCOME_LABEL[v] ?? v).join(', ') : values.join(', ')}</span>
          <button onClick={() => s.patch({ [param]: null })} aria-label={`Remove filter ${def.label}${neg ? ' does not equal' : ''}`}><X size={11} /></button>
        </span>
      ))}
      {!timeOnly && <div style={{ position: 'relative' }}>
        <button className="btn sm" onClick={() => setAdding((a) => !a)}><Plus size={13} />Add filter</button>
        {adding && <AddFilter onClose={() => setAdding(false)} />}
      </div>}
      {!timeOnly && s.active.length > 0 && <button className="btn sm ghost" onClick={s.clearFilters}>Clear filters</button>}
    </div>
  )
}
function AddFilter({ onClose }: { onClose: () => void }) {
  const s = useScope(); const [key, setKey] = useState('ip'); const [opSel, setOpSel] = useState<Op>('eq'); const [val, setVal] = useState(''); const [shown, setShown] = useState(false); const ref = useRef<HTMLDivElement>(null)
  useEffect(() => { const h = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) onClose() }; document.addEventListener('mousedown', h); return () => document.removeEventListener('mousedown', h) }, [onClose])
  const def = FILTERS.find((f) => f.key === key)!
  const op: Op = def.neg ? opSel : 'eq' // fields without a meaningful complement (text search, minimum bytes, threat name) are always "matches"
  const split = (k: string) => (s.sp.get(k) ?? '').split('|').filter(Boolean)
  const v = val.trim()
  const error = !shown ? null : validateFilterValue(key, v) ?? conflictMessage(def.label, op, v, split(key), split(NEG_PREFIX + key))
  const apply = () => {
    setShown(true)
    if (validateFilterValue(key, v) || conflictMessage(def.label, op, v, split(key), split(NEG_PREFIX + key))) return
    if (op === 'not') { const list = split(NEG_PREFIX + key); if (!list.includes(v)) list.push(v); s.patch({ [NEG_PREFIX + key]: list.join('|') }) }
    else { const cur = s.sp.get(key); s.patch({ [key]: def.multi && cur ? `${cur}|${v}` : v }) }
    onClose()
  }
  const pick = (e: React.ChangeEvent<HTMLSelectElement>) => { setVal(e.target.value); setShown(false) }
  const either = ['ip', 'port', 'zone', 'cc'].includes(key)
  return (
    <div className="pop" ref={ref} style={{ position: 'absolute', left: 0, top: 30, width: 300, padding: 10 }}>
      <div className="stack" style={{ gap: 8 }}>
        <select className="select" value={key} onChange={(e) => { setKey(e.target.value); setVal(''); setShown(false) }} aria-label="Field">{FILTERS.map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}</select>
        {def.neg && <select className="select" value={op} onChange={(e) => { setOpSel(e.target.value as Op); setShown(false) }} aria-label="Operator">{(['eq', 'not'] as Op[]).map((o) => <option key={o} value={o}>{OP_LABEL[o]}</option>)}</select>}
        {key === 'out' ? <select className="select" value={val} onChange={pick} aria-label="Value"><option value="">Choose…</option><option value="allowed">Allowed</option><option value="denied">Denied / enforced</option></select>
          : key === 'dir' ? <select className="select" value={val} onChange={pick} aria-label="Value"><option value="">Choose…</option>{['inbound', 'outbound', 'internal', 'external', 'unknown'].map((d) => <option key={d}>{d}</option>)}</select>
          : key === 'sev' ? <select className="select" value={val} onChange={pick} aria-label="Value"><option value="">Choose…</option>{['critical', 'high', 'medium', 'low', 'informational'].map((d) => <option key={d}>{d}</option>)}</select>
          : <input className="input" autoFocus value={val} aria-label="Value" aria-invalid={!!error} placeholder={key.includes('ip') || key === 'src' || key === 'dst' ? 'IP, CIDR (10.0.0.0/8) or prefix*' : key.includes('port') || key === 'port' || key === 'dport' || key === 'sport' ? 'Port, 0 to 65535' : 'Value'} onChange={(e) => { setVal(e.target.value); if (shown && !e.target.value.trim()) setShown(false) }} onBlur={() => v && setShown(true)} onKeyDown={(e) => e.key === 'Enter' && apply()} />}
        {error && <div className="note warn" role="alert" style={{ margin: 0 }}>{error}</div>}
        <button className="btn primary" disabled={!v} onClick={apply} style={{ justifyContent: 'center' }}>Apply filter</button>
        <div className="dim" style={{ fontSize: 11.5 }}>
          {op === 'not' ? <>Hides traffic where {either ? 'either side' : 'this field'} equals the value. </> : null}{COMBINE_RULE} Filters apply to every page and are kept in the URL, so you can share or bookmark the view.
        </div>
      </div>
    </div>
  )
}

// ------------------------------------------------------------ command palette / global search
interface Hit { id: string; group: string; label: string; sub?: string; status?: string | null; n?: number | null; run: () => void }
const normQ = (v: string) => v.replace(/\s+/g, ' ').trim()
function Palette({ onClose }: { onClose: () => void }) {
  const [q, setQ] = useState(''); const nq = normQ(q); const dq = useDebounced(nq, 250); const [sel, setSel] = useState(-1)
  const { can } = useAuth(); const go = useGo(); const nav = useNavigate(); const sc = useScope()
  const search = useScoped<SearchReply>('/api/v4/search', { q: dq, limit: 5 }, { enabled: dq.length >= 2, stale: 10_000 })
  // Results belong to the text in the box only when the debounce has settled and the data is not a leftover of the previous query.
  const settled = nq === dq && !search.isPlaceholderData && search.data !== undefined && !search.error
  const reply = settled ? search.data?.data : undefined
  const submit = () => { if (nq.length) { onClose(); go('/search', { s: nq }, { keepFilters: true }) } }
  const hits = useMemo<Hit[]>(() => {
    const out: Hit[] = []
    if (nq.length >= 2) out.push({ id: 'all', group: 'Search', label: `See all results for “${nq}”`, sub: 'Opens the results page with the current time range and filters', run: submit })
    for (const src of reply?.sources ?? []) for (const i of src.items) {
      const t = target(i)
      out.push({ id: `${i.type}:${i.value}:${i.ref?.id ?? ''}`, group: src.label, label: i.value, sub: i.snippet, status: i.status, n: i.events, run: () => go(t.path, t.patch) })
    }
    if (nq) out.push({ id: 'tx1', group: 'Search as text', label: `Traffic matching "${nq}"`, run: () => go('/live', { q: nq }) }, { id: 'tx2', group: 'Search as text', label: `Threats matching "${nq}"`, run: () => go('/threats', { q: nq }) })
    const mod = NAV_FLAT.filter((i) => can(i.perm) && (!nq || i.label.toLowerCase().includes(nq.toLowerCase())))
    for (const m of mod) out.push({ id: `m:${m.to}`, group: 'Modules', label: m.label, run: () => nav(m.to) })
    return out
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reply, nq, can, go, nav])
  useEffect(() => setSel(-1), [nq])
  const choose = (h?: Hit) => { if (h) { if (h.id !== 'all') onClose(); h.run() } }
  const bad = incomplete(reply), none = reply && nq.length >= 2 && totalHits(reply) === 0
  let lastGroup = ''
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <div className="palette" role="dialog" aria-modal="true" aria-label="Search">
        <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" role="combobox" aria-expanded="true" aria-controls="gs-list" aria-autocomplete="list" aria-activedescendant={sel >= 0 ? `gs-${sel}` : undefined}
          placeholder="Search an IP, hostname, application, rule, threat, alert — or jump to a module" onKeyDown={(e) => {
            if (e.key === 'ArrowDown') { e.preventDefault(); setSel((s) => Math.min(hits.length - 1, s + 1)) } else if (e.key === 'ArrowUp') { e.preventDefault(); setSel((s) => Math.max(-1, s - 1)) }
            else if (e.key === 'Enter') { e.preventDefault(); if (sel >= 0) choose(hits[sel]); else submit() } else if (e.key === 'Escape') { e.preventDefault(); onClose() }
          }} />
        <div className="res">
          <div aria-live="polite" role="status">
            {nq.length >= 2 && !settled && !search.error && <div className="dim" style={{ padding: 8 }}>Searching {sc.rangeLabel.toLowerCase()}…</div>}
            {nq.length >= 2 && search.error && !search.isFetching && <div className="note warn" style={{ margin: 6 }}><b>The search failed:</b> {search.error.message} Nothing below is a search result. <button className="btn sm" onClick={() => void search.refetch()}>Retry</button> Press Enter to open the results page instead.</div>}
            {bad.length > 0 && <div className="note warn" style={{ margin: 6 }}><b>Incomplete:</b> {bad.map((s) => `${s.label} (${s.state === 'denied' ? 'no permission' : s.state === 'skipped' ? 'filters exclude it' : 'search failed'})`).join('; ')} were not searched.</div>}
            {none && <div className="dim" style={{ padding: 8 }}>No matches for “{nq}” {bad.length ? 'in the sources that could be searched' : `in ${sc.rangeLabel.toLowerCase()}`}.</div>}
            {nq.length === 1 && <div className="dim" style={{ padding: 8 }}>Type at least two characters to search.</div>}
          </div>
          <div id="gs-list" role="listbox" aria-label="Search suggestions">
            {hits.map((h, i) => { const head = h.group !== lastGroup; lastGroup = h.group; return <div key={h.id + i}>{head && <div className="gh" role="presentation">{h.group}</div>}<div id={`gs-${i}`} role="option" aria-selected={i === sel} className={`ri ${i === sel ? 'on' : ''}`} onMouseEnter={() => setSel(i)} onClick={() => choose(h)}><span className="trunc">{h.label}</span>{h.sub && <span className="dim trunc">{h.sub}</span>}{h.status && <span className="badge neutral">{h.status}</span>}</div></div> })}
          </div>
          {nq.length >= 2 && <div className="dim" style={{ padding: '6px 10px', fontSize: 11.5 }}>Scope: {sc.rangeLabel}{sc.active.length ? `, ${sc.active.length} filter${sc.active.length === 1 ? '' : 's'} (log results only)` : ', no filters'}. Enter opens all results.</div>}
        </div>
      </div>
    </>
  )
}
void Activity; void Waypoints; void useNowSec
