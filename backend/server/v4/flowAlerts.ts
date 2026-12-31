// Open-alert counts per asset address, shared by the Source -> Destination panel, its CSV and the PDF report.
// Same definition as the Assets page: open (new, acknowledged, investigating) and not suppressed.
import { all } from '../auth/db.ts'
import { num } from './common.ts'

/** A database error returns no counts and is logged: enrichment must never stop the panel or a report. Callers say when alerts were not available. */
export async function openAlerts(): Promise<Map<string, number>> {
  try {
    const r = await all<any>(`SELECT asset, count(*) AS n FROM ml_alerts WHERE status IN ('new','acknowledged','investigating') AND NOT suppressed GROUP BY asset`)
    return new Map(r.map((x: any) => [String(x.asset), num(x.n)]))
  } catch (e) { console.warn('open-alert lookup failed:', (e as Error).message); return new Map() }
}
