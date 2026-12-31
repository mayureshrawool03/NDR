// One scan pass: indicator matching (ingest-time watermarks), behavioural rules, correlation, then notifications. Safe to run from the notifier on a timer and from the API on demand:
// a lease keeps them from overlapping, upserts are idempotent, and the watermark moves in the SAME transaction as the findings it covers, so a crash re-reads instead of skipping.
import { get, now, tx } from '../auth/db.ts'
import { loadIndex } from '../inventory/store.ts'
import { tiConfig } from './config.ts'
import { BEHAVIOR_RULES, correlationFindings, effectiveRules, hostInfoFor, iocIpDetections, loadIocSets, queryFileRows, queryIocIpRows, queryThreatForIps, queryUrlRows, telemetryStatus, urlDetections, type RuleRun, type Telemetry } from './detect.ts'
import { getState, setState, upsertDetection, type DetectionInput } from './detStore.ts'
import { expireIocs } from './iocStore.ts'
import { acquire, release } from './lease.ts'
import { notifyDetection, notifySettings, shouldNotify } from './notify.ts'
import { RULE } from './rules.ts'
import { classifyHost, type DetLite } from './host.ts'
import { all } from '../auth/db.ts'
import { hostAlertFor, sendTi } from './notify.ts'

export interface ScanSummary {
  trigger: string; started: number; finished: number; telemetry: Telemetry | null; rules: RuleRun[]; detections: { new: number; updated: number; notified: number; held_back: number }
  windows: Record<string, { from: number; to: number; gap_note?: string }>; indicators: { ips: number; cidrs: number; domains: number; files: number }; expired_indicators: number; skipped?: string
}
const LAST = 'scan.last'

async function persist(dets: DetectionInput[], notify: boolean): Promise<{ new: number; updated: number; notified: number; held: number }> {
  let nw = 0, up = 0, notified = 0, held = 0
  const settings = await notifySettings()
  const pending: { id: number; ev: any; row: DetectionInput; sev: string }[] = []
  for (const d of dets) {
    const u = await upsertDetection(d)
    if (u.inserted) nw++; else up++
    const rose = u.old_severity != null && u.severity !== u.old_severity
    if ((u.inserted || rose || u.reopened) && notify) {
      const ev = shouldNotify({ rule: d.rule, category: d.category, severity: u.severity, confidence: d.confidence, status: u.status, direction: d.direction, action: d.action }, settings)
      if (ev) pending.push({ id: u.id, ev, row: d, sev: u.severity })
    }
  }
  return { new: nw, updated: up, notified, held, ...{ pending } } as any
}

export async function runScan(opts: { trigger: 'schedule' | 'manual'; nowSec?: number; only?: string[]; skipNotify?: boolean } = { trigger: 'schedule' }): Promise<ScanSummary> {
  const cfg = tiConfig(), t0 = opts.nowSec ?? now()
  const sum: ScanSummary = { trigger: opts.trigger, started: t0, finished: t0, telemetry: null, rules: [], detections: { new: 0, updated: 0, notified: 0, held_back: 0 }, windows: {}, indicators: { ips: 0, cidrs: 0, domains: 0, files: 0 }, expired_indicators: 0 }
  const owner = await acquire('scan', 15 * 60)
  if (!owner) { sum.skipped = 'another scan is running'; return sum }
  try {
    sum.expired_indicators = await expireIocs().catch(() => 0)
    const rules = await effectiveRules(), ix = await loadIndex()
    sum.telemetry = await telemetryStatus(t0).catch(() => null)
    const sets = await loadIocSets()
    sum.indicators = { ips: sets.ips.size, cidrs: sets.cidrs.length, domains: sets.domains.length, files: sets.files.length }
    const want = (id: string) => !opts.only || opts.only.includes(id)
    const toNotify: { id: number; ev: any; sev: string; row: DetectionInput }[] = []
    const record = (run: RuleRun) => sum.rules.push(run)
    const save = async (dets: DetectionInput[], after?: () => Promise<unknown>) => {
      const stats = { new: 0, updated: 0 }
      await tx(async () => {
        for (const d of dets) {
          const u = await upsertDetection(d)
          if (u.inserted) stats.new++; else stats.updated++
          if (!opts.skipNotify && (u.inserted || (u.old_severity != null && u.severity !== u.old_severity) || u.reopened)) toNotify.push({ id: u.id, ev: null, sev: u.severity, row: { ...d, severity: u.severity } as DetectionInput })
        }
        if (after) await after()
      })
      sum.detections.new += stats.new; sum.detections.updated += stats.updated
    }

    // ---- indicator scans, ingest watermark
    const settleMs = cfg.settleSec * 1000
    const watermark = async (key: string) => {
      const hi = t0 * 1000 - settleMs
      const saved = await getState<{ ms: number }>(key)
      let lo = saved?.ms ?? hi - cfg.initialLookbackSec * 1000, gap: string | undefined
      if (hi - lo > cfg.maxCatchupSec * 1000) { gap = `the scan was idle for ${Math.round((hi - lo) / 3600000)} h; only the last ${Math.round(cfg.maxCatchupSec / 3600)} h were examined (use a historical hunt for the rest)`; lo = hi - cfg.maxCatchupSec * 1000 }
      return { lo, hi, gap }
    }
    const ipRule = rules.get('ioc_ip_match')!
    if (want('ioc_ip_match')) {
      const t = Date.now()
      if (!ipRule.enabled) record({ rule: 'ioc_ip_match', status: 'disabled', detail: 'disabled by an administrator', found: 0, ms: 0 })
      else if (!sets.ips.size && !sets.cidrs.length) record({ rule: 'ioc_ip_match', status: 'no_indicators', detail: 'no active IP or network indicators are imported', found: 0, ms: 0 })
      else {
        try {
          const w = await watermark('wm.ioc_ip')
          if (w.hi > w.lo) {
            const { rows } = await queryIocIpRows(sets, { kind: 'ingest', loMs: w.lo, hiMs: w.hi })
            const threat = await queryThreatForIps([...new Set(rows.map((r) => r.ioc_ip))].slice(0, 500), { kind: 'ingest', loMs: w.lo, hiMs: w.hi }).catch(() => new Map())
            const dets = iocIpDetections(rows, sets, ix, ipRule.params, threat, 'add')
            await save(dets, () => setState('wm.ioc_ip', { ms: w.hi }))
            sum.windows.ioc_ip = { from: Math.floor(w.lo / 1000), to: Math.floor(w.hi / 1000), gap_note: w.gap }
            record({ rule: 'ioc_ip_match', status: 'ok', detail: `${rows.length} session group(s) involving listed addresses`, found: dets.length, ms: Date.now() - t })
          } else record({ rule: 'ioc_ip_match', status: 'ok', detail: 'nothing new to examine', found: 0, ms: Date.now() - t })
        } catch (e) { record({ rule: 'ioc_ip_match', status: 'error', detail: (e as Error).message.slice(0, 300), found: 0, ms: Date.now() - t }) }
      }
    }
    for (const [id, list, kind, fn] of [['ioc_url_match', sets.domains, 'domain', queryUrlRows], ['ioc_filename_match', sets.files, 'file', queryFileRows]] as const) {
      if (!want(id)) continue
      const st = rules.get(id)!, t = Date.now()
      if (!st.enabled) { record({ rule: id, status: 'disabled', detail: 'disabled by an administrator', found: 0, ms: 0 }); continue }
      if (!list.length) { record({ rule: id, status: 'no_indicators', detail: `no active ${kind === 'domain' ? 'domain' : 'file-name'} indicators are imported`, found: 0, ms: 0 }); continue }
      try {
        const w = await watermark(`wm.${id}`)
        if (w.hi > w.lo) {
          const rows = await (fn as typeof queryUrlRows)(list.map((x) => x.normalized), { kind: 'ingest', loMs: w.lo, hiMs: w.hi })
          const dets = urlDetections(rows, list, kind, ix, st.params, 'add')
          await save(dets, () => setState(`wm.${id}`, { ms: w.hi }))
          sum.windows[id] = { from: Math.floor(w.lo / 1000), to: Math.floor(w.hi / 1000), gap_note: w.gap }
          record({ rule: id, status: 'ok', detail: `${rows.length} threat-event group(s) matched`, found: dets.length, ms: Date.now() - t })
        } else record({ rule: id, status: 'ok', detail: 'nothing new to examine', found: 0, ms: Date.now() - t })
      } catch (e) { record({ rule: id, status: 'error', detail: (e as Error).message.slice(0, 300), found: 0, ms: Date.now() - t }) }
    }

    // ---- behavioural rules
    for (const [id, fn] of Object.entries(BEHAVIOR_RULES)) {
      if (!want(id)) continue
      const st = rules.get(id)!, t = Date.now()
      if (!st.enabled) { record({ rule: id, status: 'disabled', detail: 'disabled by an administrator', found: 0, ms: 0 }); continue }
      if (!sum.telemetry) { record({ rule: id, status: 'error', detail: 'traffic telemetry status could not be read', found: 0, ms: 0 }); continue }
      try {
        const r = await fn(st, { nowSec: t0, ix, telemetry: sum.telemetry, rules })
        await save(r.out)
        record({ rule: id, status: r.status, detail: r.detail, found: r.out.length, ms: Date.now() - t })
      } catch (e) { record({ rule: id, status: 'error', detail: (e as Error).message.slice(0, 300), found: 0, ms: Date.now() - t }) }
    }

    // ---- correlation over this module's own findings
    if (want('multi_indicator_host')) {
      const st = rules.get('multi_indicator_host')!, t = Date.now()
      if (!st.enabled) record({ rule: 'multi_indicator_host', status: 'disabled', detail: 'disabled by an administrator', found: 0, ms: 0 })
      else try { const dets = await correlationFindings(st, ix, t0); await save(dets); record({ rule: 'multi_indicator_host', status: 'ok', detail: `${dets.length} host(s) with correlated findings`, found: dets.length, ms: Date.now() - t }) }
      catch (e) { record({ rule: 'multi_indicator_host', status: 'error', detail: (e as Error).message.slice(0, 300), found: 0, ms: Date.now() - t }) }
    }

    // ---- notifications (a delivery problem never fails the scan: the findings are already stored)
    if (!opts.skipNotify) {
      const s = await notifySettings()
      for (const n of toNotify) {
        try {
          const row = await (await import('./detStore.ts')).getDetection(n.id)
          if (!row) continue
          const ev = shouldNotify({ rule: row.rule, category: row.category, severity: row.severity, confidence: row.confidence, status: row.status, direction: row.direction, action: row.action }, s)
          if (!ev) continue
          const r = await notifyDetection(row, ev)
          sum.detections.notified += r.queued; sum.detections.held_back += r.held_back
        } catch { /* recorded nowhere else: the finding itself is stored */ }
      }
    }
    // ---- hosts that have just become HIGH RISK (classified from this module's own findings; a verdict is a separate, analyst-only path)
    if (!opts.skipNotify) {
      const hostsTouched = [...new Set(toNotify.map((n) => n.row.host_ip).filter((h): h is string => !!h))].slice(0, 50)
      for (const ip of hostsTouched) {
        try {
          const last = await getState<{ at: number }>(`hostrisk:${ip}`)
          if (last && t0 - last.at < 24 * 3600) continue
          const rows = await all<any>("SELECT id, rule, category, severity, confidence, status, indicator, action, direction, last_seen, first_seen, peer_ip FROM ti_detections WHERE host_ip = ? AND last_seen >= ?", ip, t0 - 24 * 3600)
          const vs = await get<any>('SELECT verdict, verdict_by, verdict_at, verdict_basis FROM ti_host_state WHERE host_ip = ?', ip)
          const c = classifyHost({ events: 1, feedFresh: true, feedNote: '', detections: rows as DetLite[], verdict: vs && vs.verdict !== 'none' ? { verdict: vs.verdict, by: vs.verdict_by, at: vs.verdict_at, basis: vs.verdict_basis } : null })
          if (c.level !== 'HIGH_RISK') continue
          await setState(`hostrisk:${ip}`, { at: t0 })
          const info = hostInfoFor(ix, ip)
          const r = await sendTi({ dedupe: `ti:hostrisk:${ip}:${Math.floor(t0 / 86400)}`, event: 'high_risk_host', severity: 'high', title: `${info.name ?? ip} is HIGH RISK`, summary: `${c.meaning} ${c.evidence[0] ?? ''}`, facts: [], advisories: [], host: ip, alert: await hostAlertFor(ip, c, rows) })
          sum.detections.notified += r.queued; sum.detections.held_back += r.held_back
        } catch { /* the findings themselves are stored */ }
      }
    }
    void RULE
    sum.finished = now()
    await setState(LAST, sum)
    return sum
  } finally { await release('scan', owner) }
}

export const lastScan = () => getState<ScanSummary>(LAST)

/** Notifier hook: runs at most every TI_SCAN_INTERVAL_SEC, and not at all when detection is switched off. */
export async function tiTick(): Promise<ScanSummary | null> {
  const cfg = tiConfig()
  if (!cfg.detection) return null
  const last = await lastScan()
  if (last && now() - last.started < cfg.scanIntervalSec) return null
  return runScan({ trigger: 'schedule' })
}
void persist
