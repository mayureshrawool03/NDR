import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Activity } from 'lucide-react'
import { useAuth } from '@/lib/auth'

function NetBg() {
  const teal = '#8fc4bd'
  return (
    <svg className="login-bg" viewBox="0 0 1000 600" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <g stroke={teal} strokeWidth="1.4" opacity=".45" fill="none">
        <path d="M120 0 L475 160 L800 60" /><path d="M475 160 L455 215" /><path d="M455 215 L375 485 L700 585" /><path d="M375 485 L190 600" /><path d="M700 585 L850 385" /><path d="M455 215 L375 485" />
      </g>
      <g stroke={teal} strokeWidth="3" fill="none" opacity=".6">
        <circle cx="850" cy="385" r="16" /><circle cx="375" cy="485" r="22" /><circle cx="700" cy="585" r="20" /><circle cx="800" cy="60" r="18" />
        <rect x="150" y="300" width="34" height="26" rx="4" /><rect x="880" y="200" width="30" height="24" rx="4" />
      </g>
      <circle cx="475" cy="160" r="17" fill="#c4b0f2" opacity=".85" />
    </svg>
  )
}

function Card({ children, intro }: { children: React.ReactNode; intro?: boolean }) {
  return (
    <div className="login-wrap"><NetBg />
      <div className="login-card">
        <div className="row" style={{ gap: 12 }}>
          <span className="logo login-logo"><Activity size={20} /></span>
          <div><div style={{ fontWeight: 700, fontSize: 16, letterSpacing: '.01em' }}>NDR v4</div><div className="login-sub">Network security analytics</div></div>
        </div>
        {intro && <div className="login-tag">Monitoring network traffic.<br />Detecting threats.<br />Enabling response.</div>}
        {children}
      </div>
    </div>
  )
}

export function Login({ reason }: { reason?: string }) {
  const { login } = useAuth()
  const [id, setId] = useState(''); const [pw, setPw] = useState(''); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false)
  const submit = async (e: FormEvent) => { e.preventDefault(); setBusy(true); setErr(null); try { await login(id, pw) } catch (x) { setErr((x as Error).message) } finally { setBusy(false) } }
  return (
    <Card intro>
      <form onSubmit={submit} className="stack" style={{ gap: 12 }}>
        {reason && !err && <div className="note warn">{reason}</div>}
        <div className="field"><label htmlFor="u">Login ID</label><input id="u" className="input" autoFocus autoComplete="username" value={id} onChange={(e) => setId(e.target.value)} /></div>
        <div className="field"><label htmlFor="p">Password</label><input id="p" className="input" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} /></div>
        {err && <div className="note warn" role="alert">{err}</div>}
        <button className="btn primary" disabled={busy || !id || !pw} style={{ justifyContent: 'center', height: 34 }}>{busy ? 'Signing in…' : 'Sign in'}</button>
        <div className="login-foot">Read-only console. It never changes firewall policy or blocks addresses. All activity is audited.</div>
      </form>
    </Card>
  )
}

export function ChangePassword({ forced }: { forced?: boolean }) {
  const { changePassword, logout } = useAuth(); const nav = useNavigate()
  const [cur, setCur] = useState(''); const [n1, setN1] = useState(''); const [n2, setN2] = useState(''); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false); const [done, setDone] = useState(false)
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null)
    if (n1 !== n2) return setErr('The new passwords do not match.')
    setBusy(true)
    try { await changePassword(cur, n1); setDone(true); if (!forced) nav('/') } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  const body = (
    <form onSubmit={submit} className="stack" style={{ gap: 12 }}>
      {forced && <div className="note">You must choose a new password before continuing.</div>}
      <div className="field"><label>Current password</label><input className="input" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} /></div>
      <div className="field"><label>New password</label><input className="input" type="password" autoComplete="new-password" value={n1} onChange={(e) => setN1(e.target.value)} /></div>
      <div className="field"><label>Repeat new password</label><input className="input" type="password" autoComplete="new-password" value={n2} onChange={(e) => setN2(e.target.value)} /></div>
      {err && <div className="note warn" role="alert">{err}</div>}{done && <div className="note">Password changed.</div>}
      <div className="row"><button className="btn primary" disabled={busy || !cur || !n1}>Change password</button>{forced && <button type="button" className="btn ghost" onClick={() => void logout()}>Sign out</button>}</div>
    </form>
  )
  return forced ? <Card>{body}</Card> : <div className="page" style={{ maxWidth: 440 }}><h1 style={{ marginBottom: 14 }}>Change password</h1>{body}</div>
}
