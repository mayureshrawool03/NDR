// Environment configuration for the CSIRT-Fin module. Everything has a safe default; nothing here can enable a firewall change (see enforce.ts: enforcement is its own switch).
const num = (v: string | undefined, d: number, lo: number, hi: number, what: string) => {
  if (v == null || v === '') return d
  const n = Number(v)
  if (!Number.isFinite(n) || n < lo || n > hi) throw new Error(`${what} must be a number between ${lo} and ${hi}`)
  return n
}
export interface TiConfig {
  detection: boolean; scanIntervalSec: number; settleSec: number; eventMarginSec: number; initialLookbackSec: number; maxCatchupSec: number
  defaultTtlDays: number; huntMaxDays: number; huntChunkSec: number; huntBudgetSec: number
  enforcementEnabled: boolean; maxBlockHours: number; minBlockHours: number; requireSecondApprover: boolean; healthDelaySec: number; healthRecheckSec: number; healthConsecutiveFails: number
  providerRangesFile: string; evidenceMaxAgeDays: number; legitSessionsWarn: number
}
export function tiConfig(env: Record<string, string | undefined> = process.env): TiConfig {
  return {
    detection: env.TI_DETECTION_ENABLED !== '0',
    scanIntervalSec: num(env.TI_SCAN_INTERVAL_SEC, 300, 60, 3600, 'TI_SCAN_INTERVAL_SEC'),
    settleSec: num(env.TI_SETTLE_SEC, 45, 0, 600, 'TI_SETTLE_SEC'),
    // a row's event_time is its log time (session end), so it is close to its ingest time; this is how far back event_time may lie for a row ingested NOW (lets ClickHouse prune to a few hours)
    eventMarginSec: num(env.TI_EVENT_MARGIN_SEC, 10_800, 600, 86_400, 'TI_EVENT_MARGIN_SEC'),
    initialLookbackSec: num(env.TI_INITIAL_LOOKBACK_SEC, 86_400, 300, 31 * 86_400, 'TI_INITIAL_LOOKBACK_SEC'),
    maxCatchupSec: num(env.TI_MAX_CATCHUP_SEC, 6 * 3600, 300, 7 * 86_400, 'TI_MAX_CATCHUP_SEC'),
    defaultTtlDays: num(env.TI_DEFAULT_IOC_TTL_DAYS, 90, 1, 730, 'TI_DEFAULT_IOC_TTL_DAYS'),
    huntMaxDays: num(env.TI_HUNT_MAX_DAYS, 90, 1, 366, 'TI_HUNT_MAX_DAYS'),
    huntChunkSec: num(env.TI_HUNT_CHUNK_SEC, 21_600, 3600, 86_400, 'TI_HUNT_CHUNK_SEC'),
    huntBudgetSec: num(env.TI_HUNT_BUDGET_SEC, 100, 10, 600, 'TI_HUNT_BUDGET_SEC'),
    // OFF unless an administrator turns it on. Even when on, nothing is applied by this software: the default workflow records, validates and exports an approved change.
    enforcementEnabled: env.TI_ENFORCEMENT_ENABLED === '1',
    maxBlockHours: num(env.TI_MAX_BLOCK_HOURS, 72, 1, 720, 'TI_MAX_BLOCK_HOURS'),
    minBlockHours: num(env.TI_MIN_BLOCK_HOURS, 1, 1, 24, 'TI_MIN_BLOCK_HOURS'),
    requireSecondApprover: env.TI_REQUIRE_SECOND_APPROVER !== '0',
    healthDelaySec: num(env.TI_HEALTH_POST_DELAY_SEC, 60, 0, 3600, 'TI_HEALTH_POST_DELAY_SEC'),
    healthRecheckSec: num(env.TI_HEALTH_RECHECK_SEC, 120, 30, 3600, 'TI_HEALTH_RECHECK_SEC'),
    healthConsecutiveFails: num(env.TI_HEALTH_CONSECUTIVE_FAILS, 2, 1, 10, 'TI_HEALTH_CONSECUTIVE_FAILS'),
    providerRangesFile: env.TI_PROVIDER_RANGES_FILE ?? '',
    evidenceMaxAgeDays: num(env.TI_EVIDENCE_MAX_AGE_DAYS, 14, 1, 365, 'TI_EVIDENCE_MAX_AGE_DAYS'),
    legitSessionsWarn: num(env.TI_LEGIT_SESSIONS_WARN, 50, 1, 1e7, 'TI_LEGIT_SESSIONS_WARN'),
  }
}
