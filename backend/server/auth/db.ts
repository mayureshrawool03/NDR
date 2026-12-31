// PostgreSQL access for users, roles, sessions, settings and the audit trail.
// Connection comes from the standard PG* variables or DATABASE_URL (e.g. PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE, PGSSLMODE).
import { AsyncLocalStorage } from 'node:async_hooks'
import pg from 'pg'
import { DEFAULT_ROLES, isPermission, RBAC_VERSION } from './permissions.ts'

// BIGINT / count(*) arrive as strings by default; every integer here fits in a JS number (epoch seconds, counters).
pg.types.setTypeParser(20, (v: string) => Number(v))

export const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL || undefined,
  max: Number(process.env.PG_POOL_MAX ?? 10),
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000,
  ssl: process.env.DATABASE_SSL === '1' ? { rejectUnauthorized: process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== '0' } : undefined,
})
pool.on('error', (e) => console.error('PostgreSQL pool error:', e.message))

const als = new AsyncLocalStorage<pg.PoolClient>()

/** `?` placeholders are rewritten to $1..$n so SQL stays readable. No SQL here contains a literal question mark. */
const numbered = (sql: string) => { let i = 0; return sql.replace(/\?/g, () => `$${++i}`) }

export async function q<T extends pg.QueryResultRow = Record<string, any>>(sql: string, params: unknown[] = []): Promise<pg.QueryResult<T>> {
  const c = als.getStore()
  return (c ?? pool).query<T>(numbered(sql), params as unknown[])
}
export const get = async <T extends pg.QueryResultRow = Record<string, any>>(sql: string, ...p: unknown[]) => (await q<T>(sql, p)).rows[0]
export const all = async <T extends pg.QueryResultRow = Record<string, any>>(sql: string, ...p: unknown[]) => (await q<T>(sql, p)).rows
export const run = async (sql: string, ...p: unknown[]) => (await q(sql, p)).rowCount ?? 0

/** Transaction: every q()/get()/all()/run() inside `fn` (including nested calls) uses the same connection. Nested tx() joins the outer one. */
export async function tx<T>(fn: () => Promise<T>): Promise<T> {
  if (als.getStore()) return fn()
  const c = await pool.connect()
  try {
    await c.query('BEGIN')
    const r = await als.run(c, fn)
    await c.query('COMMIT')
    return r
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined)
    throw e
  } finally { c.release() }
}

export const now = () => Math.floor(Date.now() / 1000)

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  login_id TEXT NOT NULL,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL,
  department TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  password_hash TEXT NOT NULL,
  password_changed_at BIGINT,
  password_change_required BOOLEAN NOT NULL DEFAULT FALSE,
  failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until BIGINT NOT NULL DEFAULT 0,
  last_login_at BIGINT,
  last_login_ip TEXT,
  created_at BIGINT NOT NULL,
  updated_at BIGINT,
  created_by TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT,
  ip TEXT,
  user_agent TEXT
);
CREATE TABLE IF NOT EXISTS roles (key TEXT PRIMARY KEY, label TEXT NOT NULL, description TEXT NOT NULL, builtin INTEGER NOT NULL, permissions TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events (
  id BIGSERIAL PRIMARY KEY,
  ts BIGINT NOT NULL,
  event_type TEXT NOT NULL,
  actor_user_id TEXT,
  target_user_id TEXT,
  source_ip TEXT,
  status TEXT NOT NULL,
  metadata TEXT
);
CREATE TABLE IF NOT EXISTS password_history (
  id BIGSERIAL PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL,
  created_at BIGINT NOT NULL
);
-- Only the SHA-256 of a token is stored; the raw token exists in the e-mailed / displayed link and nowhere else.
-- Analyst workflow state (alert / incident status, assignments, comments, cases, custom rules). Telemetry itself is never stored here.
CREATE TABLE IF NOT EXISTS ndr_workflow (
  kind TEXT NOT NULL,
  id TEXT NOT NULL,
  data JSONB NOT NULL,
  updated_at BIGINT NOT NULL,
  updated_by TEXT,
  PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at BIGINT,
  created_by TEXT,
  requested_ip TEXT
);
`

/**
 * Brings an older install up to the current schema. Every statement is idempotent. Older installs carried username / display_name /
 * failed_attempts and lower-case statuses; these are renamed in place, so existing accounts, hashes and sessions survive.
 */
const MIGRATE = `
DO $m$ BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'username') THEN
    ALTER TABLE users RENAME COLUMN username TO login_id;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'display_name') THEN
    ALTER TABLE users RENAME COLUMN display_name TO full_name;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'failed_attempts') THEN
    ALTER TABLE users RENAME COLUMN failed_attempts TO failed_login_attempts;
  END IF;
END $m$;
ALTER TABLE users ADD COLUMN IF NOT EXISTS department TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_ip TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at BIGINT;
ALTER TABLE users DROP COLUMN IF EXISTS password_temp_expires_at;
DO $m$ BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'password_change_required' AND data_type <> 'boolean') THEN
    ALTER TABLE users DROP COLUMN password_change_required;
  END IF;
END $m$;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_change_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ALTER COLUMN status SET DEFAULT 'ACTIVE';
UPDATE users SET status = upper(status) WHERE status <> upper(status);
UPDATE users SET login_id = lower(login_id) WHERE login_id <> lower(login_id);
DROP INDEX IF EXISTS users_username_lc;
CREATE UNIQUE INDEX IF NOT EXISTS users_login_id_lc ON users (lower(login_id));
CREATE UNIQUE INDEX IF NOT EXISTS users_email_lc ON users (lower(email));
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'password';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS device TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS revoked_reason TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS event_id TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS login_id TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_agent TEXT;
ALTER TABLE audit_events ALTER COLUMN event_id SET DEFAULT gen_random_uuid()::text;
UPDATE audit_events SET event_id = gen_random_uuid()::text WHERE event_id IS NULL;
UPDATE audit_events SET event_type = 'ACCOUNT_CREATED' WHERE event_type = 'USER_CREATED';
UPDATE audit_events SET event_type = 'ACCOUNT_UPDATED' WHERE event_type = 'USER_UPDATED';
UPDATE audit_events SET event_type = 'ACCOUNT_DISABLED' WHERE event_type = 'USER_DISABLED';
UPDATE audit_events SET event_type = 'ACCOUNT_ENABLED' WHERE event_type = 'USER_ENABLED';
UPDATE audit_events SET event_type = 'ACCOUNT_DELETED' WHERE event_type = 'USER_DELETED';
UPDATE audit_events SET event_type = 'ACCOUNT_LOCKED' WHERE event_type = 'LOGIN_LOCKED' AND status = 'failure';
UPDATE audit_events SET event_type = 'LOGIN_FAILED', metadata = '{"reason":"locked"}' WHERE event_type = 'LOGIN_LOCKED';
UPDATE audit_events SET event_type = 'SESSION_REVOKED' WHERE event_type = 'SESSIONS_REVOKED';
CREATE INDEX IF NOT EXISTS audit_ts ON audit_events (ts DESC);
CREATE INDEX IF NOT EXISTS audit_type_ts ON audit_events (event_type, ts DESC);
CREATE INDEX IF NOT EXISTS pw_history_user ON password_history (user_id, id DESC);
CREATE INDEX IF NOT EXISTS pw_reset_user ON password_reset_tokens (user_id);
`

/** Permission names that were renamed. Applied to stored role definitions. */
const RENAMED_PERMISSIONS: Record<string, string> = { 'users.edit': 'users.update', 'telemetry.view': 'dashboard.view' }

/** Idempotent. An advisory lock serialises concurrent starts of several replicas. Built-in roles are seeded once; stored edits are never overwritten except by an RBAC_VERSION bump. */
export async function init(): Promise<void> {
  const c = await pool.connect()
  try {
    await c.query('SELECT pg_advisory_lock(7471001)')
    await c.query('BEGIN')
    await c.query(SCHEMA)
    await c.query(MIGRATE)
    const have = (await c.query<{ value: string }>("SELECT value FROM settings WHERE key = 'rbac_version'")).rows[0]
    const stored = have ? Number(have.value) : 0
    for (const r of (await c.query<{ key: string; permissions: string }>('SELECT key, permissions FROM roles')).rows) {
      const old = JSON.parse(r.permissions) as string[]
      const mapped = [...new Set(old.map((p) => RENAMED_PERMISSIONS[p] ?? p))].filter(isPermission)
      if (mapped.length !== old.length || mapped.some((p, i) => p !== old[i])) await c.query('UPDATE roles SET permissions = $1 WHERE key = $2', [JSON.stringify(mapped), r.key])
    }
    for (const r of DEFAULT_ROLES) await c.query('INSERT INTO roles (key, label, description, builtin, permissions) VALUES ($1, $2, $3, 1, $4) ON CONFLICT (key) DO NOTHING', [r.key, r.label, r.description, JSON.stringify(r.permissions)])
    if (stored < RBAC_VERSION) {
      // One-time: built-in roles gain the permissions introduced since the stored version; custom roles are untouched.
      for (const d of DEFAULT_ROLES) {
        const row = (await c.query<{ permissions: string }>('SELECT permissions FROM roles WHERE key = $1 AND builtin = 1', [d.key])).rows[0]
        if (!row) continue
        const merged = [...new Set([...(JSON.parse(row.permissions) as string[]), ...d.permissions])]
        await c.query('UPDATE roles SET permissions = $1, label = $2, description = $3 WHERE key = $4', [JSON.stringify(merged), d.label, d.description, d.key])
      }
      await c.query("INSERT INTO settings (key, value) VALUES ('rbac_version', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", [String(RBAC_VERSION)])
    }
    await c.query('COMMIT')
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined)
    throw e
  } finally {
    await c.query('SELECT pg_advisory_unlock(7471001)').catch(() => undefined)
    c.release()
  }
}

/** Test helper: wipe everything except built-in roles. */
export async function resetForTests() {
  await pool.query('TRUNCATE users, sessions, settings, audit_events, password_history, password_reset_tokens RESTART IDENTITY CASCADE')
  await pool.query('DELETE FROM roles'); await init()
}
