// Server-sent events: a single shared watcher polls ClickHouse for the ingest watermark and tells every connected browser when new rows exist.
// The stream carries counters only (no event data), so it never bypasses per-route permissions or filters; browsers refetch through the normal API.
import type http from 'node:http'
import { query } from './ch.ts'
import { T } from './config.ts'
import { TH } from './ndr.ts'

const POLL_MS = Number(process.env.NDR_STREAM_POLL_MS ?? 2000)
const MAX_CLIENTS = Number(process.env.NDR_STREAM_MAX_CLIENTS ?? 200)

interface Tick { seq: number; latestEvent: number | null; latestIngest: number | null; newRows: number; newThreatRows: number; at: number; error?: string }

const clients = new Set<http.ServerResponse>()
let timer: NodeJS.Timeout | null = null
let watermark = 0 // max(ingest_time) seen, epoch seconds
let threatWatermark = 0 // same, for threat_logs
let seq = 0

/** New threat_logs rows since the watermark. A missing or unreadable threat table must never break the traffic tick, so failures count as zero. */
async function pollThreats(): Promise<number> {
  try {
    const r = await query<{ n: number; latest_ingest: number }>(
      `SELECT count() AS n, toUnixTimestamp(max(ingest_time)) AS latest_ingest FROM ${TH}
       WHERE event_time >= now() - INTERVAL 10 MINUTE AND ingest_time > fromUnixTimestamp(${Math.max(0, Math.floor(threatWatermark))})`,
    )
    const n = Number(r.rows[0]?.n ?? 0)
    if (n > 0 && Number(r.rows[0].latest_ingest) > threatWatermark) threatWatermark = Number(r.rows[0].latest_ingest)
    if (!threatWatermark) threatWatermark = Math.floor(Date.now() / 1000) - 5
    return n
  } catch { return 0 }
}

async function poll() {
  let tick: Tick
  const threats = pollThreats()
  try {
    const r = await query<{ n: number; latest_event: number; latest_ingest: number }>(
      `SELECT count() AS n, toUnixTimestamp(max(event_time)) AS latest_event, toUnixTimestamp(max(ingest_time)) AS latest_ingest
       FROM ${T} WHERE event_time >= now() - INTERVAL 10 MINUTE AND ingest_time > fromUnixTimestamp(${Math.max(0, Math.floor(watermark))})`,
    )
    const row = r.rows[0]
    const n = Number(row?.n ?? 0)
    const nt = await threats
    if (n > 0 && Number(row.latest_ingest) > watermark) watermark = Number(row.latest_ingest)
    if (!watermark) watermark = Math.floor(Date.now() / 1000) - 5 // first poll: start from now so the first tick is not a backlog
    tick = { seq: n > 0 || nt > 0 ? ++seq : seq, latestEvent: n ? Number(row.latest_event) : null, latestIngest: n ? Number(row.latest_ingest) : null, newRows: n, newThreatRows: nt, at: Date.now() }
  } catch (e) {
    tick = { seq, latestEvent: null, latestIngest: null, newRows: 0, newThreatRows: await threats, at: Date.now(), error: (e as Error).message.slice(0, 200) }
  }
  const frame = `event: tick\ndata: ${JSON.stringify(tick)}\n\n`
  for (const c of clients) c.write(frame)
}

function ensureTimer() {
  if (timer || !clients.size) return
  timer = setInterval(() => void poll(), POLL_MS)
  void poll()
}

/** Call only after the request is authenticated and authorised. Returns false when the connection limit is hit. */
export function openStream(req: http.IncomingMessage, res: http.ServerResponse): boolean {
  if (clients.size >= MAX_CLIENTS) return false
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' })
  res.write(`retry: 3000\nevent: hello\ndata: ${JSON.stringify({ pollMs: POLL_MS, at: Date.now() })}\n\n`)
  clients.add(res)
  ensureTimer()
  const beat = setInterval(() => res.write(': keepalive\n\n'), 25_000)
  req.on('close', () => {
    clearInterval(beat)
    clients.delete(res)
    if (!clients.size && timer) { clearInterval(timer); timer = null }
  })
  return true
}
