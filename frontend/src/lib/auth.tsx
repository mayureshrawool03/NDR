import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { get, onApiEvent, post, setCsrf } from './api'

export interface Me { user: { login_id: string; full_name: string; email: string; role: string }; permissions: string[]; csrf_token: string; password_change_required: boolean; session: { idle_expires_at: number; expires_at: number; idle_timeout_seconds: number } }
type State = { status: 'loading' } | { status: 'anon'; reason?: string } | { status: 'ready'; me: Me }
interface Ctx { state: State; login: (id: string, pw: string) => Promise<void>; logout: () => Promise<void>; changePassword: (cur: string, next: string) => Promise<void>; can: (p: string) => boolean; reload: () => Promise<void> }
const C = createContext<Ctx>(null as never)
export const useAuth = () => useContext(C)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ status: 'loading' })
  const apply = useCallback((me: Me) => { setCsrf(me.csrf_token); setState({ status: 'ready', me }) }, [])
  const reload = useCallback(async () => {
    try { const r = await get<{ data: Me }>('/api/auth/me'); apply(r.data) } catch (e) { setCsrf(''); setState({ status: 'anon', reason: (e as { status?: number }).status === 401 ? undefined : (e as Error).message }) }
  }, [apply])
  useEffect(() => { void reload() }, [reload])
  useEffect(() => onApiEvent((e) => { if (e.type === 'unauthorized') { setCsrf(''); setState({ status: 'anon', reason: e.message }) } }), [])

  // Activity heartbeat: real user input moves the server's idle window (it never extends the absolute lifetime).
  const last = useRef(0); const input = useRef(Date.now())
  useEffect(() => {
    if (state.status !== 'ready') return
    const mark = () => { input.current = Date.now() }
    const evs = ['mousedown', 'keydown', 'wheel', 'touchstart'] as const
    evs.forEach((e) => window.addEventListener(e, mark, { passive: true }))
    const t = setInterval(() => {
      if (Date.now() - input.current < 60_000 && Date.now() - last.current > 120_000) { last.current = Date.now(); void post('/api/auth/refresh', {}).catch(() => undefined) }
    }, 20_000)
    return () => { evs.forEach((e) => window.removeEventListener(e, mark)); clearInterval(t) }
  }, [state.status])

  const value = useMemo<Ctx>(() => ({
    state, reload,
    login: async (login_id, password) => { const r = await post<{ data: Me }>('/api/auth/login', { login_id, password }); apply(r.data) },
    logout: async () => { try { await post('/api/auth/logout', {}) } finally { setCsrf(''); setState({ status: 'anon' }) } },
    changePassword: async (current_password, new_password) => { await post('/api/auth/change-password', { current_password, new_password }); await reload() },
    can: (p) => state.status === 'ready' && state.me.permissions.includes(p),
  }), [state, apply, reload])
  return <C.Provider value={value}>{children}</C.Provider>
}
