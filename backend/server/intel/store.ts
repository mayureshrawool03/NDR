// Reputation storage. PostgreSQL (already used for alerts and the inventory): this is low-volume, per-address enrichment, not raw telemetry, so it does not belong in the
// high-volume ClickHouse tables and needs no ClickHouse DDL. Raw NDR evidence is never modified; every row records provider, lookup time and source.
//   intel_ip_reputation          the latest successful answer per address (the cache)
//   intel_ip_reputation_history  snapshots kept when something changed, so a change in reputation can be investigated later (pruned by retention)
//   intel_lookup_attempts        every call made to the provider (ok or failed) with latency: failures, quota use and the provider's own pause are derived from it,
//                                so the backend, notifier and AI worker share one budget even though they are separate processes
import { all, get, now, run } from '../auth/db.ts'
import type { AbuseData, ErrKind } from './abuseipdb.ts'

export const INTEL_SCHEMA = `
CREATE TABLE IF NOT EXISTS intel_ip_reputation (
  ip TEXT PRIMARY KEY, provider TEXT NOT NULL DEFAULT 'abuseipdb', looked_up_at BIGINT NOT NULL, max_age_days INTEGER NOT NULL,
  data JSONB NOT NULL, source TEXT NOT NULL, requested_by TEXT
);
CREATE TABLE IF NOT EXISTS intel_ip_reputation_history (
  id BIGSERIAL PRIMARY KEY, ip TEXT NOT NULL, provider TEXT NOT NULL DEFAULT 'abuseipdb', looked_up_at BIGINT NOT NULL, max_age_days INTEGER NOT NULL,
  score INTEGER NOT NULL, total_reports INTEGER NOT NULL, last_reported_at TEXT, data JSONB NOT NULL, source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS intel_hist_ip ON intel_ip_reputation_history (ip, looked_up_at DESC);
CREATE INDEX IF NOT EXISTS intel_hist_time ON intel_ip_reputation_history (looked_up_at);
CREATE TABLE IF NOT EXISTS intel_lookup_attempts (
  id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, ip TEXT NOT NULL, outcome TEXT NOT NULL CHECK (outcome IN ('ok','failed')), error_kind TEXT, latency_ms INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 1, paused_until BIGINT, source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS intel_att_ts ON intel_lookup_attempts (ts DESC);
CREATE INDEX IF NOT EXISTS intel_att_ip ON intel_lookup_attempts (ip, ts DESC);
`

export interface Snapshot { ip: string; provider: string; looked_up_at: number; max_age_days: number; data: AbuseData; source: string; requested_by?: string | null }
export interface Attempt { ts: number; ip: string; ok: boolean; error_kind: ErrKind | null; latency_ms: number; attempts: number; paused_until: number | null; source: string }
export interface Totals { calls: number; failures: number; avg_latency_ms: number }

export interface Repo {
  current(ip: string): Promise<Snapshot | null>
  saveSuccess(s: Snapshot): Promise<void>
  history(ip: string, limit: number): Promise<{ looked_up_at: number; score: number; total_reports: number; last_reported_at: string | null; source: string }[]>
  logAttempt(a: Attempt): Promise<void>
  lastAttempt(ip: string): Promise<Attempt | null>
  pausedUntil(): Promise<number>
  totals(sinceTs: number): Promise<Totals>
  prune(retentionDays: number): Promise<void>
}

/** A snapshot is worth keeping when something an analyst would care about changed, or when the last kept one is a week old (so a stable address still shows a time series). */
export const changed = (prev: Snapshot | null, next: AbuseData): boolean =>
  !prev || prev.data.abuse_confidence_score !== next.abuse_confidence_score || prev.data.total_reports !== next.total_reports || prev.data.last_reported_at !== next.last_reported_at

export const pgRepo: Repo = {
  async current(ip) {
    const r = await get<any>('SELECT ip, provider, looked_up_at, max_age_days, data, source, requested_by FROM intel_ip_reputation WHERE ip = ?', ip)
    return r ? { ...r, looked_up_at: Number(r.looked_up_at) } : null
  },
  async saveSuccess(s) {
    const prev = await this.current(s.ip)
    await run(`INSERT INTO intel_ip_reputation (ip, provider, looked_up_at, max_age_days, data, source, requested_by) VALUES (?, ?, ?, ?, ?::jsonb, ?, ?)
      ON CONFLICT (ip) DO UPDATE SET provider = EXCLUDED.provider, looked_up_at = EXCLUDED.looked_up_at, max_age_days = EXCLUDED.max_age_days, data = EXCLUDED.data, source = EXCLUDED.source, requested_by = EXCLUDED.requested_by`,
    s.ip, s.provider, s.looked_up_at, s.max_age_days, JSON.stringify(s.data), s.source, s.requested_by ?? null)
    const lastKept = await get<any>('SELECT max(looked_up_at) AS t FROM intel_ip_reputation_history WHERE ip = ?', s.ip)
    if (changed(prev, s.data) || !lastKept?.t || s.looked_up_at - Number(lastKept.t) > 7 * 86_400) {
      await run('INSERT INTO intel_ip_reputation_history (ip, provider, looked_up_at, max_age_days, score, total_reports, last_reported_at, data, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?)',
        s.ip, s.provider, s.looked_up_at, s.max_age_days, s.data.abuse_confidence_score, s.data.total_reports, s.data.last_reported_at, JSON.stringify(s.data), s.source)
    }
  },
  async history(ip, limit) {
    return (await all<any>('SELECT looked_up_at, score, total_reports, last_reported_at, source FROM intel_ip_reputation_history WHERE ip = ? ORDER BY looked_up_at DESC, id DESC LIMIT ?', ip, limit))
      .map((r: any) => ({ ...r, looked_up_at: Number(r.looked_up_at) }))
  },
  async logAttempt(a) {
    await run('INSERT INTO intel_lookup_attempts (ts, ip, outcome, error_kind, latency_ms, attempts, paused_until, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', a.ts, a.ip, a.ok ? 'ok' : 'failed', a.error_kind, a.latency_ms, a.attempts, a.paused_until, a.source)
  },
  async lastAttempt(ip) {
    const r = await get<any>('SELECT ts, ip, outcome, error_kind, latency_ms, attempts, paused_until, source FROM intel_lookup_attempts WHERE ip = ? ORDER BY ts DESC, id DESC LIMIT 1', ip)
    return r ? { ts: Number(r.ts), ip: r.ip, ok: r.outcome === 'ok', error_kind: r.error_kind, latency_ms: r.latency_ms, attempts: r.attempts, paused_until: r.paused_until == null ? null : Number(r.paused_until), source: r.source } : null
  },
  async pausedUntil() {
    const r = await get<any>('SELECT max(paused_until) AS t FROM intel_lookup_attempts WHERE paused_until IS NOT NULL AND ts > ?', now() - 86_400)
    return r?.t ? Number(r.t) : 0
  },
  async totals(sinceTs) {
    const r = await get<any>("SELECT count(*) AS calls, count(*) FILTER (WHERE outcome = 'failed') AS failures, COALESCE(avg(latency_ms), 0) AS avg FROM intel_lookup_attempts WHERE ts >= ?", sinceTs)
    return { calls: Number(r?.calls ?? 0), failures: Number(r?.failures ?? 0), avg_latency_ms: Math.round(Number(r?.avg ?? 0)) }
  },
  async prune(days) {
    const cut = now() - days * 86_400
    await run('DELETE FROM intel_ip_reputation_history WHERE looked_up_at < ?', cut)
    await run('DELETE FROM intel_lookup_attempts WHERE ts < ?', now() - 30 * 86_400)
  },
}

/** In-memory repository with the same behaviour, for tests and for a deployment without PostgreSQL (never used in production paths). */
export function memoryRepo(): Repo & { snapshots: Snapshot[]; attempts: Attempt[] } {
  const cur = new Map<string, Snapshot>(), snaps: Snapshot[] = [], atts: Attempt[] = []
  return {
    snapshots: snaps, attempts: atts,
    async current(ip) { return cur.get(ip) ?? null },
    async saveSuccess(s) { const prev = cur.get(s.ip) ?? null; cur.set(s.ip, s); if (changed(prev, s.data)) snaps.push(s) },
    async history(ip, limit) { return snaps.filter((s) => s.ip === ip).reverse().sort((a, b) => b.looked_up_at - a.looked_up_at).slice(0, limit).map((s) => ({ looked_up_at: s.looked_up_at, score: s.data.abuse_confidence_score, total_reports: s.data.total_reports, last_reported_at: s.data.last_reported_at, source: s.source })) },
    async logAttempt(a) { atts.push(a) },
    async lastAttempt(ip) { return [...atts].reverse().find((a) => a.ip === ip) ?? null },
    async pausedUntil() { return Math.max(0, ...atts.filter((a) => a.paused_until).map((a) => a.paused_until!)) },
    async totals(since) { const r = atts.filter((a) => a.ts >= since); return { calls: r.length, failures: r.filter((a) => !a.ok).length, avg_latency_ms: r.length ? Math.round(r.reduce((s, a) => s + a.latency_ms, 0) / r.length) : 0 } },
    async prune() {},
  }
}
