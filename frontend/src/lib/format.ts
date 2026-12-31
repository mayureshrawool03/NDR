// ---- display time zone: always India Standard Time ----
export const TZ = 'Asia/Kolkata'
export const tzLabel = () => 'IST'

const dtf = (opts: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat('en-GB', { ...opts, timeZone: TZ, hourCycle: 'h23' })
export const fmtTime = (sec: number | null | undefined, withDate = true): string => {
  if (!sec) return 'Not available'
  const d = new Date(sec * 1000)
  const t = dtf({ hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(d)
  return withDate ? `${dtf({ day: '2-digit', month: 'short' }).format(d)} ${t}` : t
}
export const fmtFull = (sec: number | null | undefined) => (sec ? `${dtf({ year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date(sec * 1000))} ${tzLabel()}` : 'Not available')
export const fmtAxis = (ms: number, spanSec: number) => {
  const d = new Date(ms)
  return spanSec <= 86400 * 1.5 ? dtf({ hour: '2-digit', minute: '2-digit' }).format(d) : `${dtf({ day: '2-digit', month: 'short' }).format(d)} ${dtf({ hour: '2-digit' }).format(d)}h`
}

// ---- numbers ----
export const fmtInt = (n: unknown) => (n == null || Number.isNaN(Number(n)) ? '—' : Math.round(Number(n)).toLocaleString('en-US'))
export const fmtCompact = (n: unknown) => {
  const v = Number(n); if (n == null || !Number.isFinite(v)) return '—'
  const a = Math.abs(v)
  return a >= 1e9 ? `${(v / 1e9).toFixed(a >= 1e10 ? 0 : 1)}B` : a >= 1e6 ? `${(v / 1e6).toFixed(a >= 1e7 ? 0 : 1)}M` : a >= 1e4 ? `${(v / 1e3).toFixed(0)}K` : Math.round(v).toLocaleString('en-US')
}
export const fmtBytes = (n: unknown, digits = 1) => {
  const v = Number(n); if (n == null || !Number.isFinite(v)) return '—'
  if (v < 1024) return `${Math.round(v)} B`
  const u = ['KB', 'MB', 'GB', 'TB', 'PB']; let i = -1, x = v
  do { x /= 1024; i++ } while (x >= 1024 && i < u.length - 1)
  return `${x.toFixed(x >= 100 ? 0 : digits)} ${u[i]}`
}
export const fmtPct = (n: unknown, d = 1) => (n == null || !Number.isFinite(Number(n)) ? '—' : `${Number(n).toFixed(d)}%`)
export const fmtDur = (sec: number | null | undefined) => {
  if (sec == null || !Number.isFinite(sec)) return '—'
  const t = (n: number) => String(Number(n.toFixed(1))); if (sec < 90) return `${Math.round(sec)} s`; if (sec < 5400) return `${Math.round(sec / 60)} min`; if (sec < 129600) return `${t(sec / 3600)} h`; return `${t(sec / 86400)} d`
}
export const fmtAge = (sec: number | null | undefined) => (sec == null ? 'Not available' : `${fmtDur(Math.max(0, sec))} ago`)

/** Change vs the previous window. A zero or missing baseline is stated, never turned into a percentage. */
export function delta(cur: number | null | undefined, prev: number | null | undefined): { text: string; dir: 'up' | 'down' | 'flat' | 'na' } {
  if (cur == null || prev == null) return { text: 'no baseline', dir: 'na' }
  if (prev === 0) return cur === 0 ? { text: 'no change', dir: 'flat' } : { text: 'new (baseline was 0)', dir: 'up' }
  const p = ((cur - prev) / prev) * 100
  if (Math.abs(p) < 0.5) return { text: '≈ no change', dir: 'flat' }
  return { text: `${p > 0 ? '+' : '−'}${Math.abs(p) >= 100 ? Math.round(Math.abs(p)) : Math.abs(p).toFixed(1)}%`, dir: p > 0 ? 'up' : 'down' }
}

export const NA = 'Not available'
export const show = (v: unknown) => (v === null || v === undefined || v === '' || v === '0.0.0.0' ? NA : String(v))
export function copy(text: string) { try { void navigator.clipboard.writeText(text) } catch { /* clipboard unavailable */ } }
export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'informational'] as const
export const SEV_COLOR: Record<string, string> = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)', informational: 'var(--sev-info)' }
