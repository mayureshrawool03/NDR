// `npm run migrate`: applies the authentication schema (idempotent) and exits. Run as a Kubernetes initContainer / Job before the API starts.
import { init, pool } from './db.ts'
import { initNotify } from '../notify/store.ts'
import { initAi } from '../ai/store.ts'

try { await init(); await initNotify(); await initAi(); console.log('Authentication and notification schemas are up to date.') }
catch (e) {
  const err = e as Error & { code?: string; errors?: Array<Error & { code?: string; address?: string; port?: number }> }
  const detail = err.errors?.length ? err.errors.map((x) => `${x.code ?? x.message}${x.address ? ` ${x.address}:${x.port}` : ''}`).join(', ') : `${err.code ?? ''} ${err.message}`.trim()
  console.error(`Authentication migration failed (PostgreSQL at ${process.env.PGHOST ?? 'localhost (PGHOST is not set)'}:${process.env.PGPORT ?? 5432}): ${detail || 'unknown error'}`)
  process.exitCode = 1
}
finally { await pool.end() }
