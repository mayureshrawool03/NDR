import { useState, type ReactNode } from 'react'
import { Download } from 'lucide-react'
import { Async, Panel, Rank, Segmented, SevStack, type RankItem } from '@/ui'
import type { SeriesDef } from '@/charts'
import { useScoped } from '@/lib/queries'
import { downloadCsv } from '@/lib/api'
import { fmtBytes, fmtInt, SEV_COLOR } from '@/lib/format'
import { useAuth } from '@/lib/auth'
import { useScope } from '@/lib/scope'
import type { Kind } from './events'

export const NotApplicable = ({ what }: { what: string }) => <div className="note">The current filters use fields that {what} logs do not have, so this log type cannot match anything here.</div>

interface TopRow { key: string; name?: string; loc_kind?: string; events: number; bytes?: number; denied?: number; enforced?: number; sources?: number; targets?: number; critical?: number; high?: number; medium?: number; low?: number; informational?: number }
export function TopPanel({ title, kind, dim, metrics = ['events'], limit = 8, onPick, hint, color, skipInternal, sub, label }: {
  title: string; kind: Kind; dim: string; metrics?: ('events' | 'bytes' | 'denied' | 'sources')[]; limit?: number; onPick?: (key: string, row: TopRow) => void; hint?: string; color?: string; skipInternal?: boolean; sub?: ReactNode; label?: (r: TopRow) => ReactNode
}) {
  const [metric, setMetric] = useState(metrics[0])
  const q = useScoped<{ rows: TopRow[]; applicable: boolean }>('/api/v4/top', { kind, dim, metric, limit: limit + (skipInternal ? 3 : 0) })
  const fmt = metric === 'bytes' ? (n: number) => fmtBytes(n, 0) : fmtInt
  const act = metrics.length > 1 ? <Segmented value={metric} onChange={setMetric} items={metrics.map((m) => ({ id: m, label: m }))} /> : undefined
  return (
    <Panel title={title} sub={sub} actions={act} q={q} hint={hint}>
      <Async q={q} rows={limit} what={title} isEmpty={(d) => d.applicable && !d.rows.length} empty={<div className="dim" style={{ padding: 8 }}>No {kind} events in this selection.</div>}>
        {(d) => !d.applicable ? <NotApplicable what={kind} /> : (
          <Rank format={fmt} onSelect={onPick ? (k) => onPick(k, d.rows.find((r) => r.key === k)!) : undefined}
            items={d.rows.filter((r) => !(skipInternal && r.loc_kind && r.loc_kind !== 'country')).slice(0, limit).map<RankItem>((r) => ({ key: r.key, label: label ? label(r) : (r.name ?? r.key), value: Number((r as any)[metric] ?? r.events), color, sub: r.loc_kind === 'internal' ? 'internal' : undefined }))} />
        )}
      </Async>
    </Panel>
  )
}

export const TRAFFIC_SERIES: Record<string, SeriesDef[]> = {
  allow_deny: [
    { key: 'allowed', name: 'Allowed', color: (t) => t.allow, stack: 's' },
    { key: 'denied', name: 'Denied', color: (t) => t.sev.medium, stack: 's' },
  ],
  direction: [
    { key: 'inbound', name: 'Inbound', color: (t) => t.cat[0], stack: 's' },
    { key: 'outbound', name: 'Outbound', color: (t) => t.cat[2], stack: 's' },
    { key: 'internal', name: 'Internal', color: (t) => t.text3, stack: 's' },
  ],
  bytes: [{ key: 'bytes', name: 'Bytes', color: (t) => t.cat[0] }],
  direction_bytes: [
    { key: 'inbound_bytes', name: 'Inbound bytes', color: (t) => t.cat[0], stack: 's' },
    { key: 'outbound_bytes', name: 'Outbound bytes', color: (t) => t.cat[2], stack: 's' },
  ],
}
export const THREAT_SERIES: SeriesDef[] = ['critical', 'high', 'medium', 'low', 'informational'].map((s) => ({ key: s, name: s === 'informational' ? 'Info' : s[0].toUpperCase() + s.slice(1), color: (t) => t.sev[s], stack: 's' }))

export function ExportButton({ kind, filename, max = 10_000 }: { kind: Kind; filename: string; max?: number }) {
  const { can } = useAuth(); const { scope } = useScope(); const [busy, setBusy] = useState(false); const [err, setErr] = useState<string | null>(null)
  if (!can('evidence.export') && !can('report.export')) return null
  return (
    <span className="row" style={{ gap: 6 }}>
      <button className="btn sm" disabled={busy} title={`Exports the current filters as CSV, newest first, up to ${fmtInt(max)} rows. Exports are logged.`} onClick={async () => { setBusy(true); setErr(null); try { await downloadCsv('/api/v4/export', { kind, scope, max }, filename) } catch (e) { setErr((e as Error).message) } finally { setBusy(false) } }}><Download size={13} />{busy ? 'Exporting…' : 'CSV'}</button>
      {err && <span style={{ color: 'var(--sev-medium)', fontSize: 12 }}>{err}</span>}
    </span>
  )
}

export const SevDistribution = ({ counts, onSelect }: { counts: Record<string, number>; onSelect?: (s: string) => void }) => <SevStack counts={counts} onSelect={onSelect} />
export const sevColors = SEV_COLOR
