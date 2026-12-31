// PostgreSQL store for ML alerts (analyst lifecycle) and the notification outbox. PostgreSQL (already used for authentication) gives the transactional
// claim (`FOR UPDATE SKIP LOCKED`) and unique-key deduplication that ClickHouse does not. Delivery guarantee: at-least-once (a job whose worker died
// is re-claimed after its lease), with one dedupe key per (alert, channel, severity), so a repeat observation never creates a second job.
import { all, get, now, q, run, tx } from '../auth/db.ts'
import { isConfigured, SECRET_ENV, type Kind } from './channels.ts'
import { DEFAULT_SETTINGS, backoffSec, sevRank, type Channel, type Settings, type Severity } from './policy.ts'
import type { AlertSummary } from './payload.ts'
import { RULES_SCHEMA } from './rules.ts'
import { INVENTORY_SCHEMA } from '../inventory/store.ts'
import { INTEL_SCHEMA } from '../intel/store.ts'
import { TI_SCHEMA } from '../ti/schema.ts'
import { AWS_SCHEMA } from '../aws/panel.ts'

export const NOTIFY_SCHEMA = `
CREATE TABLE IF NOT EXISTS ml_alerts (
  id TEXT PRIMARY KEY,                       -- = detection_id
  investigation_id TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL, severity TEXT NOT NULL, risk REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','acknowledged','investigating','resolved','false_positive')),
  suppressed BOOLEAN NOT NULL DEFAULT FALSE,
  src_ip TEXT, dst_ip TEXT, asset TEXT, direction TEXT,
  first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, observations INTEGER NOT NULL DEFAULT 1,
  summary JSONB NOT NULL,
  first_notified_at BIGINT, escalated BOOLEAN NOT NULL DEFAULT FALSE, delivery_failed BOOLEAN NOT NULL DEFAULT FALSE, digest_pending BOOLEAN NOT NULL DEFAULT FALSE,
  status_by TEXT, status_at BIGINT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS ml_alerts_status ON ml_alerts (status, severity, last_seen DESC);
CREATE INDEX IF NOT EXISTS ml_alerts_inv ON ml_alerts (investigation_id);
CREATE INDEX IF NOT EXISTS ml_alerts_last_seen ON ml_alerts (last_seen DESC);
CREATE TABLE IF NOT EXISTS ml_alert_events (
  id BIGSERIAL PRIMARY KEY, alert_id TEXT NOT NULL, ts BIGINT NOT NULL, actor TEXT, kind TEXT NOT NULL, from_value TEXT, to_value TEXT, comment TEXT
);
CREATE INDEX IF NOT EXISTS ml_alert_events_alert ON ml_alert_events (alert_id, id);
CREATE TABLE IF NOT EXISTS notif_channels (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT FALSE, min_severity TEXT NOT NULL DEFAULT 'high',
  secret_env TEXT NOT NULL,                  -- the NAME of the environment variable holding the secret, never the secret
  updated_at BIGINT NOT NULL, updated_by TEXT
);
CREATE TABLE IF NOT EXISTS notif_settings (key TEXT PRIMARY KEY, value JSONB NOT NULL, updated_at BIGINT NOT NULL, updated_by TEXT);
CREATE TABLE IF NOT EXISTS notif_outbox (
  id BIGSERIAL PRIMARY KEY, dedupe_key TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL, alert_id TEXT, channel_id TEXT NOT NULL, severity TEXT,
  payload JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sending','sent','dead','cancelled')),
  attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 6,
  next_attempt_at BIGINT NOT NULL, locked_until BIGINT NOT NULL DEFAULT 0, last_error TEXT,
  created_at BIGINT NOT NULL, sent_at BIGINT, provider_detail TEXT
);
ALTER TABLE notif_outbox DROP CONSTRAINT IF EXISTS notif_outbox_kind_check;
ALTER TABLE notif_outbox ADD CONSTRAINT notif_outbox_kind_check CHECK (kind IN ('alert','digest','escalation','test','analysis','ops','update','ti'));
-- Analyst ownership and investigation notes (separate from status changes, which stay in ml_alert_events).
ALTER TABLE ml_alerts ADD COLUMN IF NOT EXISTS assignee TEXT;
ALTER TABLE ml_alerts ADD COLUMN IF NOT EXISTS assigned_at BIGINT;
ALTER TABLE ml_alerts ADD COLUMN IF NOT EXISTS assigned_by TEXT;
CREATE INDEX IF NOT EXISTS ml_alerts_assignee ON ml_alerts (assignee) WHERE assignee IS NOT NULL;
CREATE TABLE IF NOT EXISTS ml_alert_notes (
  id BIGSERIAL PRIMARY KEY, alert_id TEXT NOT NULL, ts BIGINT NOT NULL, author TEXT NOT NULL, body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4000)
);
CREATE INDEX IF NOT EXISTS ml_alert_notes_alert ON ml_alert_notes (alert_id, id);
-- Operational findings (telemetry stale, consumer stalled, scorer failing, delivery failing ...). One row per condition; it is OPEN while the condition holds and
-- RESOLVED when it clears. Kept separate from security alerts so a pipeline failure is never mistaken for, or hidden among, detections.
CREATE TABLE IF NOT EXISTS ops_alerts (
  key TEXT PRIMARY KEY, category TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved')),
  opened_at BIGINT NOT NULL, last_seen BIGINT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1, episode INTEGER NOT NULL DEFAULT 1,
  notified_at BIGINT, last_notified_at BIGINT, resolved_at BIGINT, resolved_notified BOOLEAN NOT NULL DEFAULT FALSE, source TEXT NOT NULL DEFAULT 'notifier'
);
CREATE INDEX IF NOT EXISTS ops_alerts_status ON ops_alerts (status, severity);
CREATE INDEX IF NOT EXISTS notif_outbox_due ON notif_outbox (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS notif_outbox_alert ON notif_outbox (alert_id);
CREATE TABLE IF NOT EXISTS notif_attempts (
  id BIGSERIAL PRIMARY KEY, outbox_id BIGINT NOT NULL REFERENCES notif_outbox(id) ON DELETE CASCADE, ts BIGINT NOT NULL, ok BOOLEAN NOT NULL,
  http_status INTEGER, detail TEXT, duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS notif_attempts_ts ON notif_attempts (ts);
CREATE TABLE IF NOT EXISTS ml_sync (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at BIGINT NOT NULL);
-- Analyst actions that must also reach ClickHouse (ndr_ml_feedback, ndr_ml_commands). The notifier mirrors them with its own insert-only identity,
-- so the API process holds no ClickHouse write credential at all.
CREATE TABLE IF NOT EXISTS ml_feedback_queue (
  id TEXT PRIMARY KEY, ts BIGINT NOT NULL, alert_id TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, status TEXT NOT NULL, scope JSONB NOT NULL,
  expires_at BIGINT, comment TEXT NOT NULL DEFAULT '', mirrored BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS ml_command_queue (id TEXT PRIMARY KEY, ts BIGINT NOT NULL, actor TEXT NOT NULL, command TEXT NOT NULL, params JSONB NOT NULL, mirrored BOOLEAN NOT NULL DEFAULT FALSE);
`

const CHANNEL_DEFS: Array<{ id: Kind; name: string; min: Severity }> = [
  { id: 'slack', name: 'Slack incoming webhook', min: 'high' }, { id: 'teams', name: 'Microsoft Teams webhook', min: 'high' },
  { id: 'webhook', name: 'Generic HTTPS webhook', min: 'high' }, { id: 'email', name: 'Email (SMTP)', min: 'medium' },
]

export async function initNotify() {
  await q(NOTIFY_SCHEMA)
  await q(RULES_SCHEMA)
  await q(INVENTORY_SCHEMA)
  await q(INTEL_SCHEMA)
  await q(TI_SCHEMA)
  await q(AWS_SCHEMA)
  const t = now()
  for (const c of CHANNEL_DEFS) await run('INSERT INTO notif_channels (id, kind, name, enabled, min_severity, secret_env, updated_at) VALUES (?, ?, ?, FALSE, ?, ?, ?) ON CONFLICT (id) DO NOTHING', c.id, c.id, c.name, c.min, SECRET_ENV[c.id], t)
  await run('INSERT INTO notif_settings (key, value, updated_at) VALUES (?, ?::jsonb, ?) ON CONFLICT (key) DO NOTHING', 'settings', JSON.stringify(DEFAULT_SETTINGS), t)
}

export async function getSettings(): Promise<Settings> {
  const r = await get<{ value: Settings }>('SELECT value FROM notif_settings WHERE key = ?', 'settings')
  return { ...DEFAULT_SETTINGS, ...(r?.value ?? {}) }
}
export const saveSettings = (s: Settings, by: string) => run('UPDATE notif_settings SET value = ?::jsonb, updated_at = ?, updated_by = ? WHERE key = ?', JSON.stringify(s), now(), by, 'settings')

export async function listChannels(): Promise<Channel[]> {
  const rows = await all<{ id: Kind; kind: Kind; name: string; enabled: boolean; min_severity: Severity }>('SELECT id, kind, name, enabled, min_severity FROM notif_channels ORDER BY id')
  return rows.map((r: any) => ({ id: r.id, kind: r.kind, name: r.name, enabled: r.enabled, min_severity: r.min_severity, configured: isConfigured(r.kind) }))
}

// ------------------------------------------------------------------ alerts
export interface AlertRow { assignee: string | null; assigned_at: number | null; id: string; severity: string; risk: number; status: string; suppressed: boolean; first_seen: number; last_seen: number; observations: number; summary: AlertSummary; first_notified_at: number | null; escalated: boolean; delivery_failed: boolean; digest_pending: boolean }

export async function upsertAlert(s: AlertSummary, suppressed: boolean): Promise<{ row: AlertRow; created: boolean; severityUp: boolean; reopened: boolean; prev: AlertSummary | null }> {
  return tx(async () => {
    const old = await get<AlertRow>('SELECT * FROM ml_alerts WHERE id = ? FOR UPDATE', s.detection_id)
    const t = now()
    if (!old) {
      await run(`INSERT INTO ml_alerts (id, investigation_id, category, severity, risk, status, suppressed, src_ip, dst_ip, asset, direction, first_seen, last_seen, observations, summary, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?)`, s.detection_id, s.investigation_id, s.category, s.severity, s.risk_score, suppressed, s.src_ip, s.dst_ip, s.asset, s.direction,
        s.first_seen, s.last_seen, s.observations, JSON.stringify(s), t, t)
      await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, to_value) VALUES (?, ?, ?, ?, ?)', s.detection_id, t, 'engine', 'created', s.severity)
      return { row: (await get<AlertRow>('SELECT * FROM ml_alerts WHERE id = ?', s.detection_id))!, created: true, severityUp: false, reopened: false, prev: null }
    }
    const up = sevRank(s.severity) > sevRank(old.severity)
    // a resolved alert that is observed again after it was resolved is reopened (a false positive stays a false positive: that is scoped feedback, not a status to undo)
    const reopened = old.status === 'resolved' && s.last_seen > (old as any).status_at
    await run(`UPDATE ml_alerts SET severity = ?, risk = ?, category = ?, suppressed = ?, src_ip = ?, dst_ip = ?, asset = ?, direction = ?, last_seen = ?, observations = ?, summary = ?::jsonb, investigation_id = ?, updated_at = ?,
               status = CASE WHEN ? THEN 'new' ELSE status END WHERE id = ?`, s.severity, s.risk_score, s.category, suppressed, s.src_ip, s.dst_ip, s.asset, s.direction, s.last_seen, s.observations, JSON.stringify(s), s.investigation_id, t, reopened, s.detection_id)
    if (up) await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, from_value, to_value) VALUES (?, ?, ?, ?, ?, ?)', s.detection_id, t, 'engine', 'severity', old.severity, s.severity)
    if (reopened) await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, from_value, to_value) VALUES (?, ?, ?, ?, ?, ?)', s.detection_id, t, 'engine', 'status', 'resolved', 'new')
    return { row: (await get<AlertRow>('SELECT * FROM ml_alerts WHERE id = ?', s.detection_id))!, created: false, severityUp: up, reopened, prev: old.summary ?? null }
  })
}

export async function setStatus(id: string, status: string, actor: string, comment: string): Promise<{ from: string; row: AlertRow } | null> {
  return tx(async () => {
    const old = await get<AlertRow>('SELECT * FROM ml_alerts WHERE id = ? FOR UPDATE', id)
    if (!old) return null
    const t = now()
    await run('UPDATE ml_alerts SET status = ?, status_by = ?, status_at = ?, updated_at = ? WHERE id = ?', status, actor, t, t, id)
    await run('INSERT INTO ml_alert_events (alert_id, ts, actor, kind, from_value, to_value, comment) VALUES (?, ?, ?, ?, ?, ?, ?)', id, t, actor, 'status', old.status, status, comment.slice(0, 1000))
    // acknowledging or closing an alert cancels notifications that have not been sent yet
    if (status !== 'new') await run("UPDATE notif_outbox SET status = 'cancelled', last_error = 'alert is no longer new' WHERE alert_id = ? AND status = 'pending' AND kind IN ('alert','escalation')", id)
    return { from: old.status, row: (await get<AlertRow>('SELECT * FROM ml_alerts WHERE id = ?', id))! }
  })
}

// ------------------------------------------------------------------ outbox
export interface Enqueue { dedupe: string; kind: 'alert' | 'digest' | 'escalation' | 'test' | 'analysis' | 'ops' | 'update' | 'ti'; alertId?: string; channel: string; severity?: string; payload: unknown; delaySec?: number }

export async function enqueue(jobs: Enqueue[], maxAttempts: number): Promise<number> {
  let n = 0
  for (const j of jobs) {
    const r = await run('INSERT INTO notif_outbox (dedupe_key, kind, alert_id, channel_id, severity, payload, max_attempts, next_attempt_at, created_at) VALUES (?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?) ON CONFLICT (dedupe_key) DO NOTHING',
      j.dedupe, j.kind, j.alertId ?? null, j.channel, j.severity ?? null, JSON.stringify(j.payload), maxAttempts, now() + (j.delaySec ?? 0), now())
    n += r
  }
  return n
}

export const recentImmediateCount = async (channel: string) => (await get<{ n: number }>("SELECT count(*) AS n FROM notif_outbox WHERE channel_id = ? AND kind = 'alert' AND created_at > ? AND status <> 'cancelled'", channel, now() - 3600))!.n

export interface Claimed { id: number; kind: Enqueue['kind']; alert_id: string | null; channel_id: string; severity: string | null; payload: any; attempts: number; max_attempts: number }
/** Atomically leases up to `limit` due jobs to this worker. A job whose lease expired (worker crashed mid-send) is eligible again. */
export async function claim(limit: number, leaseSec: number, kinds?: string[]): Promise<Claimed[]> {
  const t = now()
  return all<Claimed>(`UPDATE notif_outbox SET status = 'sending', attempts = attempts + 1, locked_until = ? WHERE id IN (
      SELECT id FROM notif_outbox WHERE ((status = 'pending' AND next_attempt_at <= ?) OR (status = 'sending' AND locked_until < ?)) ${kinds ? 'AND kind = ANY(?)' : ''} ORDER BY next_attempt_at, id LIMIT ? FOR UPDATE SKIP LOCKED)
    RETURNING id, kind, alert_id, channel_id, severity, payload, attempts, max_attempts`, t + leaseSec, t, t, ...(kinds ? [`{${kinds.join(',')}}`] : []), limit)
}

export async function recordAttempt(id: number, ok: boolean, status: number | undefined, detail: string, ms: number) {
  await run('INSERT INTO notif_attempts (outbox_id, ts, ok, http_status, detail, duration_ms) VALUES (?, ?, ?, ?, ?, ?)', id, now(), ok, status ?? null, detail.slice(0, 500), ms)
}
export const markSent = (id: number, detail: string) => run("UPDATE notif_outbox SET status = 'sent', sent_at = ?, provider_detail = ?, last_error = NULL WHERE id = ?", now(), detail.slice(0, 300), id)
export const cancel = (id: number, why: string) => run("UPDATE notif_outbox SET status = 'cancelled', last_error = ? WHERE id = ?", why, id)

/** Failure: back off and retry, or mark dead after max attempts. Returns 'dead' when the job has exhausted its attempts. */
export async function markFailed(j: Claimed, error: string, s: Settings['delivery'], retryAfterSec?: number): Promise<'retry' | 'dead'> {
  if (j.attempts >= j.max_attempts) { await run("UPDATE notif_outbox SET status = 'dead', last_error = ? WHERE id = ?", error.slice(0, 500), j.id); return 'dead' }
  // HTTP 429: the provider's Retry-After is honoured (never sooner than our own backoff, never longer than an hour), so a rate-limited channel is not hammered
  const wait = Math.max(backoffSec(j.attempts, s), Math.min(3600, Math.max(0, Math.floor(retryAfterSec ?? 0))))
  await run("UPDATE notif_outbox SET status = 'pending', last_error = ?, next_attempt_at = ? WHERE id = ?", error.slice(0, 500), now() + wait, j.id)
  return 'retry'
}

export async function requeueDead(id: number): Promise<boolean> {
  return (await run("UPDATE notif_outbox SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error = NULL WHERE id = ? AND status = 'dead'", now(), id)) > 0
}

export async function channelHealth() {
  const rows = await all<any>(`SELECT channel_id,
      count(*) FILTER (WHERE status = 'pending' OR status = 'sending') AS pending, count(*) FILTER (WHERE status = 'dead') AS dead, count(*) FILTER (WHERE status = 'sent') AS sent,
      max(sent_at) AS last_sent, min(next_attempt_at) FILTER (WHERE status = 'pending') AS oldest_due
    FROM notif_outbox WHERE created_at > ? GROUP BY channel_id`, now() - 7 * 86400)
  const fails = await all<any>(`SELECT o.channel_id, max(a.ts) AS last_fail FROM notif_attempts a JOIN notif_outbox o ON o.id = a.outbox_id WHERE NOT a.ok AND a.ts > ? GROUP BY o.channel_id`, now() - 7 * 86400)
  const consec = await all<any>(`SELECT channel_id, count(*) AS n FROM (SELECT o.channel_id, a.ok, row_number() OVER (PARTITION BY o.channel_id ORDER BY a.id DESC) AS rn, sum((a.ok)::int) OVER (PARTITION BY o.channel_id ORDER BY a.id DESC) AS oks
      FROM notif_attempts a JOIN notif_outbox o ON o.id = a.outbox_id WHERE a.ts > ?) x WHERE oks = 0 GROUP BY channel_id`, now() - 7 * 86400)
  return rows.map((r: any) => ({ ...r, last_fail: fails.find((f: any) => f.channel_id === r.channel_id)?.last_fail ?? null, consecutive_failures: consec.find((c: any) => c.channel_id === r.channel_id)?.n ?? 0 }))
}

export const getSync = async (k: string) => (await get<{ value: string }>('SELECT value FROM ml_sync WHERE key = ?', k))?.value ?? null
export const setSync = (k: string, v: string) => run('INSERT INTO ml_sync (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at', k, v, now())
