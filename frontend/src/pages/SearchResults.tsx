import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Search } from 'lucide-react'
import { DataTable, Empty, ErrorBox, PageHead, Panel, SkelBlock, type Col } from '@/ui'
import { useScope, useGo } from '@/lib/scope'
import { useScoped } from '@/lib/queries'
import { fmtFull, fmtInt } from '@/lib/format'
import { TYPE_LABEL, incomplete, scopeSentence, target, totalHits, type SearchItem, type SearchReply, type SearchSource } from '@/lib/search'

/** One line per source that could not give a complete answer. Shown above results so a partial search is never mistaken for a full one. */
export function SourceNotices({ sources }: { sources: SearchSource[] }) {
  const bad = sources.filter((s) => s.state !== 'ok')
  if (!bad.length) return null
  return <div role="status" className="note warn" style={{ margin: 0 }}><b>This search is incomplete.</b> Results for the sources below are missing, which is not the same as no matches.
    <ul style={{ margin: '4px 0 0 18px' }}>{bad.map((s) => <li key={s.id}><b>{s.label}:</b> {s.state === 'denied' ? 'not searched (permission)' : s.state === 'skipped' ? 'not searched (filters)' : 'search failed'}. {s.message}</li>)}</ul></div>
}

export default function SearchResults() {
  const sc = useScope(), go = useGo()
  const q = (sc.sp.get('s') ?? '').replace(/\s+/g, ' ').trim()
  const [draft, setDraft] = useState(q)
  useEffect(() => setDraft(q), [q])
  const res = useScoped<SearchReply>('/api/v4/search', { q, limit: 25 }, { enabled: q.length >= 2, stale: 5_000 })
  const submit = (e: React.FormEvent) => { e.preventDefault(); const t = draft.replace(/\s+/g, ' ').trim(); if (t) sc.patch({ s: t }) }
  const open = (i: SearchItem) => { const t = target(i); go(t.path, t.patch) }
  const d = res.data?.data
  const stale = res.isPlaceholderData
  const cols: Col<SearchItem>[] = [
    { key: 't', header: 'Type', render: (i) => TYPE_LABEL[i.type] ?? i.type },
    { key: 'n', header: 'Name', wrap: true, render: (i) => <b className="mono">{i.value}</b> },
    { key: 'c', header: 'Context', wrap: true, render: (i) => <span className="dim">{i.snippet}</span> },
    { key: 's', header: 'Status', render: (i) => i.status ?? <span className="dim" title="Log-derived records have no status">No status</span> },
    { key: 'l', header: 'Last seen', render: (i) => (i.last_seen ? fmtFull(i.last_seen) : <span className="dim">Not recorded</span>) },
    { key: 'o', header: '', render: (i) => <button className="btn sm" onClick={(e) => { e.stopPropagation(); open(i) }} aria-label={`Open ${TYPE_LABEL[i.type] ?? i.type} ${i.value}`}>Open</button> },
  ]
  return (
    <div className="page">
      <PageHead title="Search results" sub={q ? <>Results for <b className="mono">{q}</b></> : 'Search IP addresses, hostnames, applications, firewall rules, threats, alerts and findings.'} />
      <form role="search" className="row" onSubmit={submit} style={{ marginBottom: 12 }}>
        <input className="input" style={{ flex: 1, maxWidth: 520 }} value={draft} onChange={(e) => setDraft(e.target.value)} aria-label="Search" placeholder="IP (full or partial), hostname, application, rule, threat, alert…" />
        <button className="btn primary" type="submit"><Search size={14} /> Search</button>
      </form>
      <div className="stack">
        <div className="note" role="note"><b>Scope:</b> {scopeSentence(sc.rangeLabel, sc.from, sc.to, sc.active.length)}{d?.as_of ? <> <b>Searched at:</b> {fmtFull(d.as_of)}.</> : null}</div>
        {q.length < 2 ? <Empty title={q ? 'Type at least two characters' : 'Enter something to search'} hint="Matching is case-insensitive and ignores surrounding spaces. An IP fragment matches in source and destination fields." />
          : res.error ? <ErrorBox error={res.error} onRetry={() => void res.refetch()} what="the search" />
          : !d || stale ? <SkelBlock rows={6} />
          : <Results d={d} open={open} cols={cols} />}
        {d && !stale && d.not_searchable.length > 0 && <div className="dim" style={{ fontSize: 12 }}><b>Not searchable here:</b> {d.not_searchable.join('; ')}.</div>}
        <div className="dim" style={{ fontSize: 12 }}><Link to="/live">Live Traffic</Link> has a free-text filter for raw log fields.</div>
      </div>
    </div>
  )
}

function Results({ d, open, cols }: { d: SearchReply; open: (i: SearchItem) => void; cols: Col<SearchItem>[] }) {
  const withHits = d.sources.filter((s) => s.items.length), clean = d.sources.filter((s) => s.state === 'ok' && !s.items.length)
  const bad = incomplete(d)
  return (
    <>
      <SourceNotices sources={d.sources} />
      {totalHits(d) === 0 && <Empty title={bad.length ? 'No matches in the sources that could be searched' : `No matches for “${d.q}”`} hint={bad.length ? 'Other sources could not be searched (see above), so this is not a complete answer.' : 'Every source available to you was searched in the scope above. Widen the time range or clear filters to look further back.'} />}
      {withHits.map((s) => (
        <Panel key={s.id} flush title={s.label} sub={`${fmtInt(s.items.length)}${s.more ? '+' : ''} match${s.items.length === 1 ? '' : 'es'} · ${s.scope}${s.more ? ' · showing the first ' + s.items.length + '; refine the query to narrow' : ''}`}>
          <DataTable dense cols={cols} rows={s.items} rowKey={(i: SearchItem) => `${i.type}:${i.value}:${i.ref?.id ?? ''}`} onRow={open} />
        </Panel>))}
      {clean.length > 0 && totalHits(d) > 0 && <div className="dim" style={{ fontSize: 12 }}>No matches in: {clean.map((s) => s.label).join(', ')}.</div>}
    </>
  )
}
