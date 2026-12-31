import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import { Readable } from 'node:stream'
import { config } from './config.ts'
import { ApiError } from './ch.ts'
import { routes, exportCsv } from './routes.ts'
import { handleAuthRoutes, requireSession } from './auth/http.ts'
import { bootstrapAdmin } from './auth/service.ts'
import { init as initAuthDb } from './auth/db.ts'
import { buildIncidents } from './soc.ts'
import { ROUTE_PERMISSION, type Permission } from './auth/permissions.ts'
import { openStream } from './stream.ts'
import { initNotify } from './notify/store.ts'
import { initAi } from './ai/store.ts'
import { V4_PERMISSION, v4Export, flowExport } from './v4/index.ts'
import { awsFeed } from './aws/feed.ts'
import { recordFeedVersion } from './aws/panel.ts'

const DIST = path.resolve(process.env.DIST_DIR ?? path.join(import.meta.dirname, '../dist')) // optional: only used if a built UI is mounted here
const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml',
  '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
}

function readBody(req: http.IncomingMessage): Promise<any> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let size = 0
    req.on('data', (c: Buffer) => {
      size += c.length
      if (size > 1_000_000) {
        reject(new ApiError('bad_request', 'Request body too large', 413))
        req.destroy()
      } else chunks.push(c)
    })
    req.on('end', () => {
      if (!chunks.length) return resolve({})
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')))
      } catch {
        reject(new ApiError('bad_request', 'Body must be JSON', 400))
      }
    })
    req.on('error', reject)
  })
}

/**
 * Sent on every response. The API serves JSON and (optionally) the built SPA, so the policy is the strict one: scripts and styles from this
 * origin only, no framing, no plugins. No Access-Control-* header is ever sent: the UI is same-origin and cross-origin callers get nothing.
 */
const SECURITY_HEADERS: Record<string, string> = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
}

function send(res: http.ServerResponse, status: number, body: unknown) {
  const s = JSON.stringify(body)
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
  res.end(s)
}

function sendError(res: http.ServerResponse, e: unknown) {
  const err = e instanceof ApiError ? e : new ApiError('internal', (e as Error)?.message ?? 'Internal error', 500)
  if (!(e instanceof ApiError)) console.error(e)
  send(res, err.status, { error: { kind: err.kind, message: err.message } })
}

function serveStatic(req: http.IncomingMessage, res: http.ServerResponse) {
  const url = new URL(req.url ?? '/', 'http://x')
  let file = path.join(DIST, decodeURIComponent(url.pathname))
  if (!file.startsWith(DIST)) return send(res, 403, { error: { kind: 'bad_request', message: 'forbidden' } })
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) file = path.join(DIST, 'index.html') // SPA fallback
  if (!fs.existsSync(file)) return send(res, 404, { error: { kind: 'bad_request', message: 'This is the API only. Open the frontend service instead.' } })
  const immutable = file.includes(`${path.sep}assets${path.sep}`)
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] ?? 'application/octet-stream', 'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache' })
  fs.createReadStream(file).pipe(res)
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://x')
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v)
  try {
    if (!url.pathname.startsWith('/api/')) return serveStatic(req, res)
    if (await handleAuthRoutes(req, res, url, () => (req.method === 'GET' ? Promise.resolve({}) : readBody(req)), (status, body) => send(res, status, body))) return
    // every other API route is telemetry: it needs a session, CSRF on POST, a completed password change, and the route's own permission
    const principal = await requireSession(req)
    const need = url.pathname === '/api/export' || url.pathname === '/api/v4/export' ? 'dashboard.view' : ((V4_PERMISSION[`${req.method} ${url.pathname}`] ?? ROUTE_PERMISSION[`${req.method} ${url.pathname}`] ?? 'dashboard.view') as Permission)
    if (!principal.permissions.has(need)) throw new ApiError('forbidden', 'You do not have permission to view this data.', 403)
    if (req.method === 'POST' && url.pathname === '/api/export') {
      if (!principal.permissions.has('evidence.export') && !principal.permissions.has('report.export')) throw new ApiError('forbidden', 'You do not have permission to export data.', 403)
      const body = await readBody(req)
      const upstream = await exportCsv(body)
      res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="ndr-export.csv"' })
      if (!upstream.body) return res.end()
      return void Readable.fromWeb(upstream.body as any).pipe(res)
    }
    if (req.method === 'POST' && url.pathname === '/api/v4/export') {
      if (!principal.permissions.has('evidence.export') && !principal.permissions.has('report.export')) throw new ApiError('forbidden', 'You do not have permission to export data.', 403)
      if (!principal.permissions.has('network.connections.view')) throw new ApiError('forbidden', 'You do not have permission to view this data.', 403)
      const upstream = await v4Export(await readBody(req), principal.user.login_id)
      res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="ndr-v4-export.csv"' })
      if (!upstream.body) return res.end()
      return void Readable.fromWeb(upstream.body as any).pipe(res)
    }
    if (req.method === 'POST' && url.pathname === '/api/v4/flows/export') {
      if (!principal.permissions.has('evidence.export') && !principal.permissions.has('report.export')) throw new ApiError('forbidden', 'You do not have permission to export data.', 403)
      if (!principal.permissions.has('network.connections.view')) throw new ApiError('forbidden', 'You do not have permission to view this data.', 403)
      const out = await flowExport(await readBody(req), principal.user.login_id, principal.permissions.has('assets.view'), principal.permissions.has('alerts.view'))
      res.writeHead(200, { 'Content-Type': out.type, 'Content-Disposition': `attachment; filename="${out.filename}"`, 'Cache-Control': 'no-store', ...(out.buffer ? { 'Content-Length': String(out.buffer.length) } : {}) })
      if (out.buffer) return void res.end(out.buffer)
      if (!out.body) return res.end()
      return void Readable.fromWeb(out.body as any).pipe(res)
    }
    if (req.method === 'GET' && url.pathname === '/api/stream') {
      if (!openStream(req, res)) throw new ApiError('internal', 'Too many live connections', 503)
      return
    }
    const handler = routes[`${req.method} ${url.pathname}`]
    if (!handler) throw new ApiError('bad_request', `No route ${req.method} ${url.pathname}`, 404)
    const body = req.method === 'POST' ? await readBody(req) : {}
    const out = await handler(body, { user: principal.user.login_id, permissions: principal.permissions })
    send(res, 200, out)
  } catch (e) {
    sendError(res, e)
  }
})

// the auth store must be ready before the API accepts requests; a wrong PG* setting is a startup error, not a runtime surprise
try {
  await initAuthDb()
  await initNotify()          // ML alert lifecycle and notification outbox tables (idempotent)
  await initAi()              // AI analysis queue and results (idempotent; the worker is optional)
  // AWS public IP ranges: load the cached copy, fetch the official feed, refresh on a schedule. Never blocks start-up and never fails it: lookups say "unavailable" until a feed is loaded.
  const aws = awsFeed()
  aws.onChange((e) => { if (e.kind === 'updated') void recordFeedVersion(aws, e.detail) })
  void aws.start().then(() => recordFeedVersion(aws, 'loaded from local cache at start-up')).catch((e) => console.warn('aws ip ranges: start failed:', (e as Error).message))
  // Initial administrator: credentials come from the environment (a Kubernetes Secret in production), never from source.
  // NDR_INITIAL_ADMIN_* are the documented names; NDR_ADMIN_* are still read for installs configured earlier.
  const env = process.env
  const adminPassword = env.NDR_INITIAL_ADMIN_PASSWORD || env.NDR_ADMIN_PASSWORD
  const loginId = env.NDR_INITIAL_ADMIN_LOGIN_ID || env.NDR_ADMIN_LOGIN_ID
  if (adminPassword) {
    if (!loginId) throw new Error('NDR_INITIAL_ADMIN_PASSWORD is set but NDR_INITIAL_ADMIN_LOGIN_ID is not.')
    const made = await bootstrapAdmin(loginId, env.NDR_INITIAL_ADMIN_EMAIL || env.NDR_ADMIN_EMAIL || `${loginId}@localhost.local`, adminPassword)
    if (made) console.log('Created the initial administrator account; it must change its password at first sign-in.')
  }
} catch (e) {
  // a failed connect to several addresses is an AggregateError with an empty message: unwrap it so the reason (ECONNREFUSED, password authentication failed, ...) is visible
  const err = e as Error & { code?: string; errors?: Array<Error & { code?: string; address?: string; port?: number }> }
  const detail = err.errors?.length ? err.errors.map((x) => `${x.code ?? x.message}${x.address ? ` ${x.address}:${x.port}` : ''}`).join(', ') : `${err.code ?? ''} ${err.message}`.trim()
  console.error(`Cannot initialise the authentication database (PostgreSQL at ${process.env.PGHOST ?? 'localhost (PGHOST is not set)'}:${process.env.PGPORT ?? 5432}, database ${process.env.PGDATABASE ?? '(default)'}, user ${process.env.PGUSER ?? '(default)'}): ${detail || 'unknown error'}`)
  process.exit(1)
}

const HOST = process.env.HOST ?? '127.0.0.1' // sessions are cookie-based; run behind HTTPS in production
server.listen(config.port, HOST, () => {
  console.log(`NDR API listening on ${HOST}:${config.port}  ->  ClickHouse ${config.chUrl} (${config.database}.${config.table}), read-only`)
  // Warm the detection cache for the default range (Last 24 hours) so the first analyst does not wait ~12 s for incidents.
  const to = Math.floor(Date.now() / 1000)
  buildIncidents({ from: to - 86400, to }).then(() => console.log('detection cache warm (24h)'), (e) => console.warn('detection warm-up failed:', (e as Error).message))
})
