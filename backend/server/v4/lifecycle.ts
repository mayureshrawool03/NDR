// Attack lifecycle. Pure and deterministic so it can be unit-tested and shown to analysts as-is.
//
// Two separate questions are answered separately and never merged silently:
//   ACTIVITY  - is the traffic still happening?   ACTIVE | STOPPED | UNKNOWN   (derived from telemetry; never from analyst action)
//   WORKFLOW  - what has a person done about it?  new | acknowledged | investigating | resolved | false_positive | reopened
// `state` is the single headline chip: the analyst's decision wins (RESOLVED, REOPENED, UNDER_INVESTIGATION) and otherwise the activity is shown.
//
// Rules that keep the display honest:
//  - Silence alone never means "ended". Without a verified termination event the best we can say is STOPPED with `inactivity_suspected`.
//  - If the telemetry feed itself is stale, a quiet alert may just be missing data: the activity is UNKNOWN, not STOPPED.
//  - `ended_at` is only ever set from a person's resolution (`resolved_at`); the platform has no termination event, so it is otherwise null.

export type Activity = 'ACTIVE' | 'STOPPED' | 'UNKNOWN'
export type Workflow = 'new' | 'acknowledged' | 'investigating' | 'resolved' | 'false_positive' | 'reopened'
export type State = 'ACTIVE' | 'STOPPED' | 'RESOLVED' | 'UNDER_INVESTIGATION' | 'REOPENED' | 'UNKNOWN'

export interface LifecycleConfig {
  /** An alert whose last event is newer than this is ACTIVE (when the feed is fresh). */
  activeWindowSec: number
  /** The newest event in the telemetry feed must be newer than this for silence to be believable. */
  telemetryStaleSec: number
}
export const DEFAULT_LIFECYCLE: LifecycleConfig = { activeWindowSec: 300, telemetryStaleSec: 300 }

/** Clamp user supplied thresholds so a typo cannot make everything look active or stopped. */
export function lifecycleConfig(env: Record<string, string | undefined>, override?: { active_window_sec?: unknown }): LifecycleConfig {
  const n = (v: unknown, d: number, lo: number, hi: number) => { const x = Math.floor(Number(v)); return Number.isFinite(x) && x > 0 ? Math.min(hi, Math.max(lo, x)) : d }
  const base = { activeWindowSec: n(env.NDR_ACTIVE_WINDOW_SEC, DEFAULT_LIFECYCLE.activeWindowSec, 30, 86_400), telemetryStaleSec: n(env.NDR_TELEMETRY_STALE_SEC, DEFAULT_LIFECYCLE.telemetryStaleSec, 30, 86_400) }
  return override?.active_window_sec != null ? { ...base, activeWindowSec: n(override.active_window_sec, base.activeWindowSec, 30, 86_400) } : base
}

export interface Telemetry {
  /** Newest event time (epoch s) seen in the traffic or threat feed; null when the feed could not be read or is empty. */
  newest: number | null
  /** The feed could not be read at all. */
  error?: boolean
}
export interface LifeInput {
  first_seen: number; last_seen: number
  /** The stored workflow status of the alert/finding. */
  workflow: Workflow
  /** Epoch s when a person resolved it (status_at of a resolved row); null otherwise. */
  resolved_at: number | null
}
export interface Life {
  activity: Activity; state: State; workflow: Workflow
  inactivity_suspected: boolean
  started_at: number; last_activity_at: number
  /** Only set from an analyst resolution. Null means "not established", never "still running". */
  ended_at: number | null
  /** Seconds the activity has been observed. For ACTIVE it runs to `now`; otherwise it stops at the last observed event. */
  duration_sec: number
  since_last_event_sec: number
  reason: string
  /** Shown verbatim when the platform cannot tell. */
  notice: string | null
}

export const UNKNOWN_NOTICE = 'Activity status unknown – no recent telemetry.'

export function feedFresh(t: Telemetry, now: number, cfg: LifecycleConfig): boolean | null {
  if (t.error || t.newest == null) return null
  return now - t.newest <= cfg.telemetryStaleSec
}

export function lifecycle(i: LifeInput, now: number, tele: Telemetry, cfg: LifecycleConfig = DEFAULT_LIFECYCLE): Life {
  const since = Math.max(0, now - i.last_seen)
  const fresh = feedFresh(tele, now, cfg)
  let activity: Activity, suspected = false, reason: string, notice: string | null = null

  if (fresh === null) {
    // we cannot see the feed at all: an old alert is still "not confirmed", and a recent one cannot be confirmed either
    activity = 'UNKNOWN'; reason = tele.error ? 'The telemetry feed could not be read, so current activity cannot be confirmed.' : 'The telemetry feed holds no events, so current activity cannot be confirmed.'; notice = UNKNOWN_NOTICE
  } else if (fresh) {
    if (since <= cfg.activeWindowSec) { activity = 'ACTIVE'; reason = `An event was received ${since}s ago (active window ${cfg.activeWindowSec}s) and the feed is fresh.` }
    else { activity = 'STOPPED'; suspected = true; reason = `No event for ${since}s (active window ${cfg.activeWindowSec}s) while other telemetry is arriving. Inactivity is suspected; no termination event confirms the end.` }
  } else {
    // the feed is stale. If the alert was still going when the feed went quiet, we do not know; if it had gone quiet earlier, it had stopped before the outage.
    const feedStoppedAt = tele.newest as number
    if (feedStoppedAt - i.last_seen <= cfg.activeWindowSec) { activity = 'UNKNOWN'; reason = `The telemetry feed has been silent for ${now - feedStoppedAt}s, and this alert was still active when it went silent.`; notice = UNKNOWN_NOTICE }
    else { activity = 'STOPPED'; suspected = true; reason = `No event for ${feedStoppedAt - i.last_seen}s before the telemetry feed itself went quiet. Inactivity is suspected; no termination event confirms the end.` }
  }

  const closed = i.workflow === 'resolved' || i.workflow === 'false_positive'
  const state: State = closed ? 'RESOLVED' : i.workflow === 'reopened' ? 'REOPENED' : i.workflow === 'investigating' ? 'UNDER_INVESTIGATION' : activity
  const endedAt = closed ? i.resolved_at : null
  const to = activity === 'ACTIVE' ? Math.max(now, i.last_seen) : i.last_seen
  return { activity, state, workflow: i.workflow, inactivity_suspected: suspected, started_at: i.first_seen, last_activity_at: i.last_seen, ended_at: endedAt, duration_sec: Math.max(0, to - i.first_seen), since_last_event_sec: since, reason, notice }
}

/** 47 minutes 23 seconds. Never rounds a duration up to look longer. */
export function durationText(sec: number): string {
  const s = Math.max(0, Math.floor(sec))
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60), r = s % 60
  const p = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`
  if (d) return `${p(d, 'day')} ${p(h, 'hour')}`
  if (h) return `${p(h, 'hour')} ${p(m, 'minute')}`
  if (m) return `${p(m, 'minute')} ${p(r, 'second')}`
  return p(r, 'second')
}
