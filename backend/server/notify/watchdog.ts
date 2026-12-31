// `node server/notify/watchdog.ts`: ONE-SHOT independent watchdog, run by a CronJob (every few minutes) in its own pod, so a dead notifier or scorer can be reported by
// something that is still alive. It checks the notifier's heartbeat and, only while the notifier is silent, telemetry freshness itself; it records the condition in
// ops_alerts and delivers its own operational notice directly (kind 'ops' only), without waiting for the notifier. It never touches security alerts.
// Exit code 0 = ran (whether or not it found a problem); 1 = the watchdog itself could not run, which makes the failed Job visible to Kubernetes monitoring.
import { pool } from '../auth/db.ts'
import { deliveryTick } from './service.ts'
import { watchdogRun } from './ops.ts'
import { initNotify } from './store.ts'

const log = (level: string, msg: string, extra: Record<string, unknown> = {}) => console.log(JSON.stringify({ ts: new Date().toISOString(), level, component: 'ndr-watchdog', msg, ...extra }))
try {
  await initNotify()
  const { findings, step } = await watchdogRun(process.env.PUBLIC_URL ?? 'http://localhost:8180')
  const sent = await deliveryTick(20, ['ops'])
  log('info', 'watchdog pass complete', { findings: findings.map((f) => f.key), opened_or_reminded: step.notify.length, resolved: step.resolve.length, delivery_attempts: sent })
  await pool.end()
} catch (e) {
  log('error', 'watchdog failed', { error: (e as Error).message.slice(0, 300) })
  await pool.end().catch(() => {})
  process.exit(1)
}
