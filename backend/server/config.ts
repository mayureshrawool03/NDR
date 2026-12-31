import { TABLE_DEFAULT } from '../shared/schema.ts'

const env = process.env
const ident = (v: string, what: string) => {
  if (!/^[A-Za-z0-9_.-]+$/.test(v)) throw new Error(`Invalid ${what}: ${v}`)
  return v
}

export const config = {
  chUrl: (env.CH_URL ?? 'http://localhost:8123').replace(/\/$/, ''),
  chUser: env.CH_USER ?? 'default',
  chPassword: env.CH_PASSWORD ?? '',
  database: ident(env.CH_DATABASE ?? TABLE_DEFAULT.database, 'CH_DATABASE'),
  table: ident(env.CH_TABLE ?? TABLE_DEFAULT.table, 'CH_TABLE'),
  // Firewall system and configuration events, one table each (Kafka -> ClickHouse, see clickhouse_system_config_events.sql)
  systemTable: ident(env.CH_SYSTEM_TABLE ?? 'system_logs', 'CH_SYSTEM_TABLE'),
  configTable: ident(env.CH_CONFIG_TABLE ?? 'config_logs', 'CH_CONFIG_TABLE'),
  // An empty / 0 / non-numeric PORT (some base images and supervisord set one) must not mean "random port".
  port: Number(env.NDR_PORT) > 0 ? Number(env.NDR_PORT) : Number(env.PORT) > 0 ? Number(env.PORT) : 8787,
  timeoutSec: Number(env.QUERY_TIMEOUT_SEC ?? 30),
  maxResultRows: Number(env.MAX_RESULT_ROWS ?? 100000),
  // protect a shared ClickHouse: bounded parallelism, a per-query memory cap, and spill-to-disk instead of failing
  maxConcurrency: Math.max(1, Number(env.CH_MAX_CONCURRENCY ?? 3)),
  heavyConcurrency: Math.max(1, Number(env.CH_HEAVY_CONCURRENCY ?? 2)),
  maxMemoryBytes: Number(env.CH_MAX_MEMORY_BYTES ?? 2_000_000_000),
  maxThreads: env.CH_MAX_THREADS ? Number(env.CH_MAX_THREADS) : 0,
}

/** Fully qualified, quoted table. Both parts are validated identifiers. */
export const T = `\`${config.database}\`.\`${config.table}\``
