import { Async, DataTable, Kpi, PageHead, Panel, Rank, StatusBadge, Empty, type Col } from '@/ui'
import { TimeChart } from '@/charts'
import { useApi } from '@/lib/queries'
import { OpsPanel } from './OpsPanel'
import { fmtAge, fmtBytes, fmtDur, fmtFull, fmtInt, fmtPct, fmtTime, NA } from '@/lib/format'

interface T { table: string; latest_event: number | null; age_sec: number | null; latest_ingest: number | null; counts: Record<string, number>; per_minute: { t: number; n: number }[]; ingest_lag_sec: { p50: number | null; p95: number | null }; retention: { rows: number; oldest: string | null; newest: string | null; bytes: number }; kafka: any | null; kafka_error: string | null; verdict: string; reasons: string[] }
interface H {
  server_time: number; uptime_sec: number; clickhouse: { ok: boolean; version: string | null; ping_ms: number | null; error: string | null }
  summary: { level: string; headline: string; detail: string }; tables: { traffic?: T; threat?: T }
  geo: { traffic_1h: any; threat: any; source: string }
  fields: { traffic_1h: { events: number; missing: Record<string, number | null>; zero_bytes_pct: number | null }; threat_all: { events: number; missing: Record<string, number | null>; bad_time_pct: number | null }; unrecognised_locations: { value: string; events: number }[]; parsing_note: string | null }
  api: { routes: { route: string; count: number; errors: number; p50_ms: number | null; p95_ms: number | null }[]; recent_errors: { at: number; route: string; kind: string; message: string; user: string }[]; total: number; failed: number; postgres_ping_ms: number | null; memory_mb: number }
}

export default function Health() {
  const q = useApi<H>('/api/v4/health', {}, { refetchMs: 15_000, stale: 5_000 })
  return (
    <div className="page">
      <PageHead title="Data Health" sub="Is data arriving, and can the numbers be trusted? A silent network and a broken pipeline look the same in a chart, so this page shows the evidence for each separately. It refreshes every 15 seconds." />
      <Async q={q} what="data health" rows={8}>{(d) => (
        <div className="stack">
          <OpsPanel />
          <div className={`banner ${d.summary.level === 'ok' ? '' : d.summary.level === 'warning' ? 'warn' : d.summary.level === 'down' ? 'bad' : ''}`} style={{ border: '1px solid var(--line)', borderRadius: 6 }}>
            <StatusBadge s={d.summary.level === 'ok' ? 'ok' : d.summary.level === 'down' ? 'down' : d.summary.level === 'warning' ? 'suspect' : 'unknown'} /><b>{d.summary.headline}</b><span className="muted">{d.summary.detail}</span>
          </div>
          <div className="grid g-kpi">
            <Kpi label="ClickHouse" value={d.clickhouse.ok ? 'Reachable' : 'Unreachable'} tone={d.clickhouse.ok ? undefined : 'crit'} sub={<span>{d.clickhouse.version ? `v${d.clickhouse.version} · ` : ''}{d.clickhouse.ping_ms != null ? `${d.clickhouse.ping_ms} ms round trip` : d.clickhouse.error}</span>} />
            <Kpi label="API requests (since start)" value={fmtInt(d.api.total)} sub={<span>{fmtInt(d.api.failed)} failed · up {fmtDur(d.uptime_sec)}</span>} tone={d.api.failed ? 'warn' : undefined} />
            <Kpi label="Auth database" value={d.api.postgres_ping_ms != null ? 'Reachable' : 'Unreachable'} sub={<span>{d.api.postgres_ping_ms != null ? `${d.api.postgres_ping_ms} ms` : ''} · API memory {d.api.memory_mb} MB</span>} />
            <Kpi label="GeoIP coverage (traffic, 1 h)" hint="Share of endpoint locations that resolve to a real country" value={fmtPct(d.geo.traffic_1h.resolved_pct)} sub={<span>{fmtPct(d.geo.traffic_1h.total ? (d.geo.traffic_1h.internal / d.geo.traffic_1h.total) * 100 : null, 0)} internal</span>} />
          </div>
          <div className="grid g-2">
            {(['traffic', 'threat'] as const).map((k) => d.tables[k] && <TablePanel key={k} kind={k} t={d.tables[k]!} now={d.server_time} />)}
          </div>
          <div className="grid g-2">
            <Panel title="Field completeness" sub="Share of rows where the field is empty. Measured, not assumed.">
              <h4 className="dim" style={{ fontSize: 11 }}>TRAFFIC — LAST HOUR ({fmtInt(d.fields.traffic_1h.events)} rows)</h4>
              <Rank format={(n) => fmtPct(n, 2)} items={Object.entries(d.fields.traffic_1h.missing).map(([k, v]) => ({ key: k, label: `missing ${k.replace('_', ' ')}`, value: v ?? 0, color: (v ?? 0) > 5 ? 'var(--sev-medium)' : 'var(--text-3)' }))} max={100} />
              <div className="dim" style={{ margin: '4px 0 10px' }}>Rows with 0 bytes: {fmtPct(d.fields.traffic_1h.zero_bytes_pct, 2)} (normal for denied/dropped sessions). The firewall does not populate the source user in this deployment unless the percentage above is below 100.</div>
              <h4 className="dim" style={{ fontSize: 11 }}>THREAT — ALL STORED ({fmtInt(d.fields.threat_all.events)} rows)</h4>
              <Rank format={(n) => fmtPct(n, 2)} items={Object.entries(d.fields.threat_all.missing).map(([k, v]) => ({ key: k, label: `missing ${k.replace('_', ' ')}`, value: v ?? 0, color: (v ?? 0) > 5 ? 'var(--sev-medium)' : 'var(--text-3)' }))} max={100} />
            </Panel>
            <Panel title="GeoIP enrichment and parsing">
              <GeoRows title="Traffic, last hour" g={d.geo.traffic_1h} /><GeoRows title="Threat, all stored" g={d.geo.threat} />
              <div className="note" style={{ margin: '8px 0' }}>Source: {d.geo.source}. No separate GeoIP database is queried, so there is no database version to record; the value is whatever the firewall wrote at log time.</div>
              {d.fields.parsing_note ? <div className="note warn"><b>Parsing mismatch detected.</b> {d.fields.parsing_note}<ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>{d.fields.unrecognised_locations.map((u) => <li key={u.value}><code>{u.value}</code> × {fmtInt(u.events)}</li>)}</ul></div> : <div className="dim">All location values are recognised country names or address ranges.</div>}
            </Panel>
          </div>
          <Panel title="API request performance" sub="This API process only; resets on restart" flush>
            <DataTable dense rows={d.api.routes} rowKey={(r) => r.route} cols={[{ key: 'r', header: 'Route', render: (r) => <span className="mono">{r.route.replace('POST ', '').replace('GET ', '')}</span> }, { key: 'c', header: 'Requests', r: true, render: (r) => fmtInt(r.count) }, { key: 'e', header: 'Failed', r: true, render: (r) => fmtInt(r.errors) }, { key: 'p', header: 'p50', r: true, render: (r) => (r.p50_ms != null ? `${r.p50_ms} ms` : '—') }, { key: 'p9', header: 'p95', r: true, render: (r) => (r.p95_ms != null ? `${r.p95_ms} ms` : '—') }] as Col<any>[]} maxHeight={300} empty={<Empty title="No requests recorded yet" />} />
          </Panel>
          <Panel title="Recent failed requests" flush>
            <DataTable dense rows={d.api.recent_errors} rowKey={(r, i) => `${r.at}${i}`} cols={[{ key: 't', header: 'When', render: (r) => fmtTime(r.at) }, { key: 'r', header: 'Route', render: (r) => r.route }, { key: 'k', header: 'Kind', render: (r) => r.kind }, { key: 'm', header: 'Message', render: (r) => <span title={r.message}>{r.message}</span> }, { key: 'u', header: 'User', render: (r) => r.user }] as Col<any>[]} empty={<Empty title="No failed dashboard requests" hint="Since this API process started." />} maxHeight={260} />
          </Panel>
        </div>
      )}</Async>
    </div>
  )
}

function GeoRows({ title, g }: { title: string; g: any }) {
  const items = [['Resolved to a country', g.country, 'var(--ok)'], ['Internal / private ranges', g.internal, 'var(--text-3)'], ['Unknown or unrecognised', g.unknown, 'var(--sev-medium)'], ['Placeholders (e.g. “Asia Pacific Region”)', g.placeholder, 'var(--sev-medium)'], ['Territories without a map outline', g.territory, 'var(--text-3)']] as const
  return <div style={{ marginBottom: 8 }}><h4 className="dim" style={{ fontSize: 11 }}>{title.toUpperCase()} — {fmtInt(g.total)} endpoint locations, {fmtPct(g.resolved_pct)} resolved</h4><Rank format={fmtInt} items={items.map(([k, v, c]) => ({ key: k, value: v ?? 0, color: c }))} max={g.total || 1} /></div>
}

function TablePanel({ kind, t, now }: { kind: 'traffic' | 'threat'; t: T; now: number }) {
  const k = t.kafka
  return (
    <Panel title={`${kind === 'traffic' ? 'Traffic' : 'Threat'} logs`} sub={t.table} actions={<StatusBadge s={t.verdict} />}>
      <div className="grid g-2" style={{ gap: 8, marginBottom: 8 }}>
        <div><div className="dim" style={{ fontSize: 11 }}>LATEST EVENT TIMESTAMP</div><div className="num">{fmtFull(t.latest_event)}</div><div className="muted">{fmtAge(t.age_sec)}</div></div>
        <div><div className="dim" style={{ fontSize: 11 }}>LATEST INGEST</div><div className="num">{t.latest_ingest ? fmtFull(Math.floor(t.latest_ingest)) : NA}</div><div className="muted">lag p50 {t.ingest_lag_sec.p50 != null ? `${t.ingest_lag_sec.p50.toFixed(1)} s` : NA} · p95 {t.ingest_lag_sec.p95 != null ? `${t.ingest_lag_sec.p95.toFixed(1)} s` : NA}</div></div>
      </div>
      <div className="row wrap" style={{ gap: 14, marginBottom: 8 }}>{[['1 min', 'last_1m'], ['5 min', 'last_5m'], ['15 min', 'last_15m'], ['1 h', 'last_60m'], ['24 h', 'last_24h']].map(([l, key]) => <div key={key}><div className="dim" style={{ fontSize: 11 }}>LAST {l.toUpperCase()}</div><div className="num" style={{ fontSize: 16 }}>{fmtInt(t.counts[key])}</div></div>)}</div>
      {t.per_minute.length > 1 && <TimeChart points={t.per_minute} series={[{ key: 'n', name: 'Events per minute', color: (c) => c.cat[0] }]} interval={60} from={now - 3600} to={now} height={110} legend={false} label={`${kind} events per minute, last hour`} />}
      <div className="stack" style={{ gap: 6, marginTop: 8 }}>
        <div><div className="dim" style={{ fontSize: 11 }}>WHY THIS STATUS</div><ul style={{ margin: '2px 0 0', paddingLeft: 18 }}>{t.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul></div>
        <div><div className="dim" style={{ fontSize: 11 }}>KAFKA CONSUMER (CLICKHOUSE)</div>
          {k ? <div className="muted">{k.consumers} consumer(s) on {k.topics.join(', ') || NA} · {fmtInt(k.messages_read)} messages read · last poll {k.last_poll ? fmtAge(now - k.last_poll) : NA} · last commit {k.last_commit ? fmtAge(now - k.last_commit) : NA}{k.last_exception ? <span style={{ color: 'var(--sev-medium)' }}> · last error {fmtAge(now - k.last_exception.at)}: {k.last_exception.text}</span> : ' · no recent errors'}<div className="dim">Consumer lag is not measurable from ClickHouse alone.</div></div> : <div className="muted">{t.kafka_error ?? 'No consumer found.'}</div>}</div>
        <div className="dim">Retained: {fmtInt(t.retention.rows)} rows · {fmtBytes(t.retention.bytes)} on disk · {t.retention.oldest ?? NA} → {t.retention.newest ?? NA}</div>
      </div>
    </Panel>
  )
}
