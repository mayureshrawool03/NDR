import { Async, PageHead, Panel } from '@/ui'
import { useScoped } from '@/lib/queries'

// There is no HTTP request telemetry in ClickHouse today, so this page states that and shows what is supported instead of an empty or invented request table.
export default function HttpRequests() {
  const q = useScoped<{ available: boolean }>('/api/v4/ml/features', {})
  return (
    <div className="page">
      <PageHead title="HTTP request investigation" sub="Request-level analysis (client, host, method, normalised path, status, duration, response size, user agent) needs HTTP access logs." />
      <Panel title="Not available: no HTTP request telemetry">
        <p style={{ margin: '0 0 8px' }}>ClickHouse holds Palo Alto <b>firewall flow</b> logs (<span className="mono">traffic_logs</span>, <span className="mono">threat_logs</span>). A flow record has addresses, ports, application, bytes and duration, but not URLs, HTTP methods, status codes or user agents. The <span className="mono">url_category</span> field is a category, not a path. Encrypted traffic never reveals paths to the firewall. Nothing on this page is estimated from flows.</p>
        <p style={{ margin: '0 0 8px' }}><b>What is supported now:</b> inbound, outbound and east-west flow analytics, per-asset baselines, port scanning, denied-connection and volume rules, new destinations, periodic-connection indicators, and the IP investigation view.</p>
        <p style={{ margin: 0 }}><b>To enable request-level detection:</b> ingest Nginx (or load-balancer) access logs through the existing Kafka → ClickHouse pipeline into a table with at least: timestamp, client IP, host, method, request path (query string removed), status, request time, bytes sent, user agent, request id. The ML engine's HTTP feature set (request rates, endpoint diversity, error rates, enumeration, authentication-endpoint activity) can then be switched on. Until then those detections are reported as unsupported, not inferred.</p>
      </Panel>
      <div style={{ height: 12 }} />
      <Panel title="Telemetry the engine is using" sub="Feature presence in the stored ML features"><Async q={q} rows={3}>{(d: any) => (d.available ? <div className="dim">{(d.coverage ?? []).map((c: any) => `${c.entity_type}: ${Number(c.rows).toLocaleString('en-US')} windows`).join(' · ') || 'No features stored yet.'}</div> : <div className="note warn">{d.reason}</div>)}</Async></Panel>
    </div>
  )
}
