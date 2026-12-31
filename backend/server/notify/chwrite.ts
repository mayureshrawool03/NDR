// Insert-only ClickHouse writer for the notifier (mirrors analyst feedback and retrain requests). Uses the dedicated ndr_ml_api_writer identity, which can
// INSERT into ndr_ml_feedback, ndr_ml_commands, ndr_ml_llm_analyses, ndr_ml_rule_overrides and ndr_ml_allowlist and nothing else. The API process does not load these credentials.
import { config } from '../config.ts'

export const writerConfigured = () => !!(process.env.CH_ML_API_WRITER_USER && process.env.CH_ML_API_WRITER_PASSWORD)

export async function insertRows(table: 'ndr_ml_feedback' | 'ndr_ml_commands' | 'ndr_ml_llm_analyses' | 'ndr_ml_rule_overrides' | 'ndr_ml_allowlist', rows: Record<string, unknown>[]): Promise<void> {
  if (!rows.length) return
  if (!writerConfigured()) throw new Error('CH_ML_API_WRITER_USER / CH_ML_API_WRITER_PASSWORD are not set')
  const q = new URLSearchParams({ database: config.database, query: `INSERT INTO \`${config.database}\`.\`${table}\` FORMAT JSONEachRow`, date_time_input_format: 'best_effort', input_format_skip_unknown_fields: '1' })
  const r = await fetch(`${config.chUrl}/?${q}`, {
    method: 'POST', body: rows.map((x) => JSON.stringify(x)).join('\n'), signal: AbortSignal.timeout(15_000),
    headers: { 'X-ClickHouse-User': process.env.CH_ML_API_WRITER_USER!, 'X-ClickHouse-Key': process.env.CH_ML_API_WRITER_PASSWORD! },
  })
  if (!r.ok) throw new Error(`ClickHouse insert into ${table} failed: HTTP ${r.status} ${(await r.text()).replace(/\s+/g, ' ').slice(0, 200)}`)
}
