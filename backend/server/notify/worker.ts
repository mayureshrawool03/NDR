// `node server/notify/worker.ts`: the notifier process. Health on NOTIFY_HEALTH_PORT (default 8081): /healthz (alive), /readyz (all passes working), /metrics.
import http from 'node:http'
import { pool } from '../auth/db.ts'
import { health, tick } from './service.ts'
import { initNotify } from './store.ts'

const INTERVAL = Math.max(5, Number(process.env.NOTIFY_INTERVAL_SEC ?? 15)) * 1000
let stopping = false

await initNotify()
const srv = http.createServer((req, res) => {
  const stale = Date.now() - health.lastTick > INTERVAL * 5 + 60_000
  const bad = Object.keys(health.errors)
  const send = (c: number, b: unknown, t = 'application/json') => { res.writeHead(c, { 'Content-Type': t }); res.end(typeof b === 'string' ? b : JSON.stringify(b)) }
  if (req.url === '/healthz') return send(stale ? 503 : 200, { alive: !stale })
  if (req.url === '/readyz') return send(bad.length || stale ? 503 : 200, { ready: !bad.length && !stale, errors: health.errors, ml_tables_present: health.mlTables, mirror: health.mirror })
  if (req.url === '/metrics') return send(200, [`ndr_notifier_backlog ${health.backlog}`, `ndr_notifier_delivered_total ${health.delivered}`, `ndr_notifier_failed_attempts_total ${health.failed}`, `ndr_notifier_dead_total ${health.dead}`,
    `ndr_notifier_last_sync_ok_timestamp ${Math.floor(health.lastSyncOk / 1000)}`, `ndr_notifier_last_delivery_ok_timestamp ${Math.floor(health.lastDeliveryOk / 1000)}`, `ndr_notifier_errors ${bad.length}`].join('\n') + '\n', 'text/plain; version=0.0.4')
  send(404, {})
}).listen(Number(process.env.NOTIFY_HEALTH_PORT ?? 8081), '0.0.0.0')

const stop = () => { stopping = true }
process.on('SIGTERM', stop); process.on('SIGINT', stop)
while (!stopping) {
  await tick()
  for (let waited = 0; waited < INTERVAL && !stopping; waited += 500) await new Promise((r) => setTimeout(r, 500))
}
srv.close(); await pool.end(); console.log('notifier stopped')
