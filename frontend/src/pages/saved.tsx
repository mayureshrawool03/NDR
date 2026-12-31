// Saved searches, stored by the backend (PostgreSQL workflow store) so they are shared by installation, not kept in the browser.
import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Bookmark, Trash2 } from 'lucide-react'
import { post } from '@/lib/api'
import { useApi } from '@/lib/queries'
import { useAuth } from '@/lib/auth'

interface Saved { id: string; name: string; page: string; search?: string; tree?: unknown; kinds?: string; by?: string; at?: number }
export function SavedSearches({ page, tree, kinds, onLoad }: { page: 'live' | 'threats' | 'hunt'; tree?: unknown; kinds?: string; onLoad?: (s: Saved) => void }) {
  const { can } = useAuth(); const loc = useLocation(); const nav = useNavigate(); const qc = useQueryClient()
  const [open, setOpen] = useState(false); const [name, setName] = useState(''); const ref = useRef<HTMLDivElement>(null)
  useEffect(() => { const h = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }; document.addEventListener('mousedown', h); return () => document.removeEventListener('mousedown', h) }, [])
  const list = useApi<Saved[]>('/api/workflow/list', { kind: 'v4_search' }, { enabled: can('hunt.run'), stale: 30_000 })
  const save = useMutation({
    mutationFn: () => { const search = new URLSearchParams(loc.search); search.delete('ev'); return post('/api/workflow/put', { kind: 'v4_search', id: `s${Date.now().toString(36)}`, data: { name: name.trim().slice(0, 80), page, search: search.toString(), tree, kinds } }) },
    onSuccess: () => { setName(''); void qc.invalidateQueries({ queryKey: ['v4', '/api/workflow/list'] }) },
  })
  const del = useMutation({ mutationFn: (id: string) => post('/api/workflow/delete', { kind: 'v4_search', id }), onSuccess: () => void qc.invalidateQueries({ queryKey: ['v4', '/api/workflow/list'] }) })
  if (!can('hunt.run')) return null
  const mine = (list.data?.data ?? []).filter((s) => s.page === page)
  const canSave = can('hunt.save')
  return (
    <div ref={ref} style={{ position: 'relative' }}>
      <button className="btn sm" onClick={() => setOpen((o) => !o)}><Bookmark size={13} />Saved{mine.length ? ` (${mine.length})` : ''}</button>
      {open && <div className="pop" style={{ position: 'absolute', right: 0, top: 28, width: 300 }}>
        {canSave && <div className="row" style={{ padding: 6 }}><input className="input grow" placeholder="Name this search" value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && name.trim() && save.mutate()} /><button className="btn sm primary" disabled={!name.trim() || save.isPending} onClick={() => save.mutate()}>Save</button></div>}
        {save.isError && <div className="note warn" style={{ margin: 6 }}>{(save.error as Error).message}</div>}
        <div className="hd">Saved searches</div>
        {list.isPending && <div className="dim" style={{ padding: 8 }}>Loading…</div>}
        {!list.isPending && !mine.length && <div className="dim" style={{ padding: 8 }}>None yet. {canSave ? 'Name the current view above to save it.' : 'You do not have permission to save searches.'}</div>}
        {mine.map((s) => <div key={s.id} className="row" style={{ gap: 2 }}><button onClick={() => { setOpen(false); if (onLoad) onLoad(s); else nav(`/${page === 'live' ? 'live' : 'threats'}?${s.search ?? ''}`) }} title={`Saved by ${s.by ?? 'unknown'}`}>{s.name}</button>{canSave && <button className="btn sm icon ghost" style={{ width: 28 }} aria-label={`Delete ${s.name}`} onClick={() => del.mutate(s.id)}><Trash2 size={13} /></button>}</div>)}
      </div>}
    </div>
  )
}
