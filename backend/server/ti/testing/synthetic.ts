// SYNTHETIC TEST DATA: used only against a throwaway local ClickHouse (testing/chlocal.sh), never by the application and never against a real instance.
// Every address is either a documentation address (RFC 5737/2544) or an address taken from the advisories' own indicator lists, so nothing here can be mistaken for real telemetry.
// Each scenario plants ONE behaviour and states what the engine must (and must not) say about it.
const fmt = (t: number) => new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ')
const fmtMs = (t: number) => new Date(t * 1000).toISOString().slice(0, 23).replace('T', ' ')

export interface Flow { t: number; src: string; dst: string; dport: number; action?: string; bytes_sent?: number; bytes_recv?: number; nat_dst?: string; sport?: number; proto?: string; src_zone?: string; dst_zone?: string; rule?: string; app?: string; ingest?: number }
let sid = 1000
export function trafficRow(f: Flow) {
  const sz = f.src_zone ?? (f.nat_dst ? 'WAN' : 'LAN'), dz = f.dst_zone ?? (f.nat_dst ? 'DMZ' : 'WAN')
  return { event_time: fmt(f.t), ingest_time: fmtMs(f.ingest ?? f.t + 2), start_time: fmt(f.t - 1), receive_time: fmt(f.t), elapsed_sec: 1, firewall_host: 'fw-test-1', serial_number: 'SYNTH0001', device_name: 'fw-test-1', vsys: 'vsys1', log_type: 'TRAFFIC', log_subtype: 'end', rule_name: f.rule ?? 'synthetic-rule', action: f.action ?? 'allow', session_end_reason: 'tcp-fin',
    src_ip: f.src, dst_ip: f.dst, nat_src_ip: '0.0.0.0', nat_dst_ip: f.nat_dst ?? '0.0.0.0', src_port: f.sport ?? 40000 + (sid % 20000), dst_port: f.dport, protocol: f.proto ?? 'tcp', src_zone: sz, dst_zone: dz, session_id: sid++, sequence_number: sid, src_location: '', dst_location: '', bytes: (f.bytes_sent ?? 1200) + (f.bytes_recv ?? 3400), bytes_sent: f.bytes_sent ?? 1200, bytes_received: f.bytes_recv ?? 3400, packets: 10, application: f.app ?? 'ssl' }
}
export interface Threat { t: number; src: string; dst: string; url: string; name?: string; action?: string; severity?: string; dport?: number; nat_dst?: string; ingest?: number }
export function threatRow(h: Threat) {
  return { event_time: fmt(h.t), ingest_time: fmtMs(h.ingest ?? h.t + 2), serial_number: 'SYNTH0001', session_id: sid++, sequence_number: sid, src_ip: h.src, dst_ip: h.dst, nat_dst_ip: h.nat_dst ?? '0.0.0.0', src_port: 41000, dst_port: h.dport ?? 80, protocol: 'tcp', application: 'web-browsing', threat_id: 90001, threat_name: h.name ?? 'synthetic-url-event', threat_category: 'url', severity: h.severity ?? 'informational', action: h.action ?? 'alert', rule_name: 'synthetic-rule', log_subtype: 'url',
    src_zone: h.nat_dst ? 'WAN' : 'LAN', dst_zone: h.nat_dst ? 'DMZ' : 'WAN', url_or_filename: h.url, direction: 'client-to-server', firewall_host: 'fw-test-1' }
}

/** Evenly spread `n` sessions across [from, to) with a small deterministic jitter. */
function spread(n: number, from: number, to: number, mk: (t: number, i: number) => Flow, jitter = 3): Flow[] {
  const step = (to - from) / n
  return Array.from({ length: n }, (_, i) => mk(Math.min(to - 1, Math.floor(from + i * step + ((i * 7) % (jitter + 1)))), i))
}

export const ADDR = {
  c2Allowed: '45.115.124.42', c2Denied: '31.59.44.29', inboundIoc: '193.37.32.90', rangeMember: '45.92.229.5', notListedNeighbour: '45.115.124.43', notListedInbound: '193.37.32.91',
  beaconCritical: '198.51.100.77', beaconHigh: '192.0.2.50', beaconEstablished: '192.0.2.60', unusualPortDst: '192.0.2.70', newDst: '192.0.2.90', oldDst: '192.0.2.91', deniedDst: '192.0.2.80', publishedWeb: '203.0.113.10', webInternal: '10.2.2.20', abuser: '198.51.100.200', awsLike: '52.95.110.1',
}
export const HOST = { ioc1: '10.1.1.10', ioc2: '10.1.1.11', beaconCrit: '10.1.1.12', beaconHigh: '10.1.1.13', beaconEst: '10.1.1.14', unusual: '10.1.1.15', spike: '10.1.1.16', denied: '10.1.1.17', steady: '10.1.1.18', prodServer: '10.1.1.20', cloudA: '10.1.1.30', cloudB: '10.1.1.31', url: '10.1.1.40' }

export interface Scenario { traffic: ReturnType<typeof trafficRow>[]; threat: ReturnType<typeof threatRow>[]; bucket: number; T: number }
/** `T` is "now" for the run. `bucket` is the last COMPLETE 600 s bucket, which the behavioural rules evaluate. */
export function scenario(T: number): Scenario {
  const B = Math.floor(T / 600) * 600 - 600
  const f: Flow[] = []
  // --- background: the window must be older than 24 h so baseline-needing rules have history (one quiet row far back)
  f.push({ t: T - 70 * 3600, src: '10.1.1.99', dst: '192.0.2.1', dport: 443 })
  // --- 1-5 indicator contact
  f.push(...spread(4, T - 1800, T - 1500, (t) => ({ t, src: HOST.ioc1, dst: ADDR.c2Allowed, dport: 443 })))
  f.push(...spread(5, T - 1700, T - 1600, (t) => ({ t, src: HOST.ioc2, dst: ADDR.c2Denied, dport: 8080, action: 'deny' })))
  f.push(...spread(2, T - 1300, T - 1200, (t) => ({ t, src: ADDR.inboundIoc, dst: ADDR.publishedWeb, nat_dst: ADDR.webInternal, dport: 443 })))
  f.push(...spread(3, T - 900, T - 800, (t) => ({ t, src: ADDR.rangeMember, dst: ADDR.publishedWeb, nat_dst: ADDR.webInternal, dport: 22, action: 'deny' })))
  f.push(...spread(20, T - 1800, T - 600, (t) => ({ t, src: HOST.ioc1, dst: ADDR.notListedNeighbour, dport: 443 })))
  f.push(...spread(10, T - 1000, T - 900, (t) => ({ t, src: ADDR.notListedInbound, dst: ADDR.publishedWeb, nat_dst: ADDR.webInternal, dport: 443 })))
  // --- 6 beacon critical (130 in the last complete bucket, one destination, regular gaps with jitter)
  f.push(...spread(130, B + 10, B + 590, (t) => ({ t, src: HOST.beaconCrit, dst: ADDR.beaconCritical, dport: 8080 }), 2))
  // --- 7 beacon high (25, one destination)
  f.push(...spread(25, B + 10, B + 590, (t) => ({ t, src: HOST.beaconHigh, dst: ADDR.beaconHigh, dport: 8080 }), 2))
  // --- 8 established pair: busy on each of the three earlier UTC days AND today -> informational, not an attack
  for (const h of [20, 44, 68]) f.push(...spread(15, T - h * 3600, T - h * 3600 + 900, (t) => ({ t, src: HOST.beaconEst, dst: ADDR.beaconEstablished, dport: 8080 })))
  f.push(...spread(40, B + 10, B + 590, (t) => ({ t, src: HOST.beaconEst, dst: ADDR.beaconEstablished, dport: 8080 })))
  // --- 9 unusual port: normal 443/80 for two days, then 4444 for the first time
  for (const h of [30, 50]) f.push(...spread(10, T - h * 3600, T - h * 3600 + 600, (t, i) => ({ t, src: HOST.unusual, dst: '192.0.2.2', dport: i % 2 ? 443 : 80 })))
  f.push(...spread(8, T - 1500, T - 1200, (t) => ({ t, src: HOST.unusual, dst: ADDR.unusualPortDst, dport: 4444 })))
  // --- 10 production server (see the inventory the test inserts): one new destination, one old one
  f.push(...spread(10, T - 40 * 3600, T - 40 * 3600 + 600, (t) => ({ t, src: HOST.prodServer, dst: ADDR.oldDst, dport: 443 })))
  f.push(...spread(5, T - 2000, T - 1900, (t) => ({ t, src: HOST.prodServer, dst: ADDR.newDst, dport: 443 })))
  f.push(...spread(5, T - 1900, T - 1800, (t) => ({ t, src: HOST.prodServer, dst: ADDR.oldDst, dport: 443 })))
  // --- 11 volume: 48 baseline hours of ~10-14 MB, then 400 MB in the last hour; a second host that always sends ~150 MB
  for (let h = 2; h <= 49; h++) {
    f.push({ t: T - h * 3600 - 1800, src: HOST.spike, dst: '192.0.2.3', dport: 443, bytes_sent: 10_000_000 + (h % 5) * 1_000_000 })
    f.push({ t: T - h * 3600 - 1700, src: HOST.steady, dst: '192.0.2.4', dport: 443, bytes_sent: 150_000_000 + (h % 3) * 1_000_000 })
  }
  f.push({ t: T - 1800, src: HOST.spike, dst: '192.0.2.3', dport: 443, bytes_sent: 400_000_000 })
  f.push({ t: T - 1700, src: HOST.steady, dst: '192.0.2.4', dport: 443, bytes_sent: 160_000_000 })
  // --- 12 repeated denied outbound (a retrying implant behind a block)
  f.push(...spread(60, B + 10, B + 590, (t) => ({ t, src: HOST.denied, dst: ADDR.deniedDst, dport: 23, action: 'deny' }), 2))
  // --- 13 abnormal inbound request volume to the web service: one source, 900 sessions; ordinary sources over the previous days send at most ~20 per bucket
  for (let d = 1; d <= 2; d++) for (let b = 0; b < 6; b++) for (let s = 0; s < 40; s++) f.push(...spread(10, T - d * 86400 + b * 600, T - d * 86400 + b * 600 + 590, (t) => ({ t, src: `198.18.${d}.${s + 1}`, dst: ADDR.publishedWeb, nat_dst: ADDR.webInternal, dport: 443 }), 1).slice(0, 10))
  f.push(...spread(900, B + 5, B + 595, (t) => ({ t, src: ADDR.abuser, dst: ADDR.publishedWeb, nat_dst: ADDR.webInternal, dport: 443 }), 1))
  // --- 14 cloud-provider traffic that is NOT an indicator: heavy, but address ownership must never make it a finding
  f.push(...spread(500, T - 3000, T - 60, (t) => ({ t, src: HOST.cloudA, dst: ADDR.awsLike, dport: 443 })))
  for (const h of [20, 44, 68]) f.push(...spread(15, T - h * 3600, T - h * 3600 + 900, (t) => ({ t, src: HOST.cloudB, dst: ADDR.awsLike, dport: 8080 })))
  f.push(...spread(30, B + 10, B + 590, (t) => ({ t, src: HOST.cloudB, dst: ADDR.awsLike, dport: 8080 })))
  const th: Threat[] = [
    { t: T - 1000, src: HOST.url, dst: '192.0.2.100', url: 'cloudflare.avicforging.com/static/a.js', name: 'synthetic-url-event' },
    { t: T - 990, src: HOST.url, dst: '192.0.2.101', url: 'http://aptupdate.org/x', name: 'synthetic-url-event', action: 'block-url' },
    { t: T - 980, src: HOST.url, dst: '192.0.2.102', url: 'evil-aptupdate.org/x' },
    { t: T - 970, src: HOST.url, dst: '192.0.2.103', url: 'aptupdate.org.example.com/x' },
    { t: T - 960, src: HOST.url, dst: '192.0.2.104', url: 'sub.jetpack.cv/path?x=1' },
    { t: T - 950, src: HOST.url, dst: '192.0.2.105', url: 'myjetpack.cv/' },
    { t: T - 940, src: HOST.url, dst: '192.0.2.106', url: '/var/www/html/q.jsp', name: 'synthetic-file-event' },
    { t: T - 930, src: HOST.url, dst: '192.0.2.107', url: 'C:\\inetpub\\wwwroot\\Login.JSP', name: 'synthetic-file-event' },
    { t: T - 920, src: HOST.url, dst: '192.0.2.108', url: '/var/www/html/quiz.jsp', name: 'synthetic-file-event' },
    { t: T - 1500, src: ADDR.c2Allowed, dst: HOST.ioc1, url: '', name: 'synthetic-threat-signature', severity: 'high', action: 'alert' },
  ]
  return { traffic: f.map(trafficRow), threat: th.map(threatRow), bucket: B, T }
}

export async function insertRows(table: 'traffic_logs' | 'threat_logs', rows: object[]): Promise<void> {
  const url = process.env.TI_TEST_CH_ADMIN_URL
  if (!url || !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(url)) throw new Error('refusing to seed anything but a local ClickHouse (TI_TEST_CH_ADMIN_URL must be http://127.0.0.1:PORT)')
  for (let i = 0; i < rows.length; i += 20_000) {
    const body = rows.slice(i, i + 20_000).map((r) => JSON.stringify(r)).join('\n')
    const q = new URLSearchParams({ query: `INSERT INTO \`network-logs\`.${table} FORMAT JSONEachRow`, date_time_input_format: 'best_effort' })
    const res = await fetch(`${url}/?${q}`, { method: 'POST', body, headers: { 'X-ClickHouse-User': process.env.TI_TEST_CH_ADMIN_USER ?? 'admin', 'X-ClickHouse-Key': process.env.TI_TEST_CH_ADMIN_PASSWORD ?? '' } })
    if (!res.ok) throw new Error(`seed failed: ${(await res.text()).slice(0, 300)}`)
  }
}
export async function adminSql(sql: string): Promise<void> {
  const url = process.env.TI_TEST_CH_ADMIN_URL!
  const res = await fetch(`${url}/`, { method: 'POST', body: sql, headers: { 'X-ClickHouse-User': process.env.TI_TEST_CH_ADMIN_USER ?? 'admin', 'X-ClickHouse-Key': process.env.TI_TEST_CH_ADMIN_PASSWORD ?? '' } })
  if (!res.ok) throw new Error(`sql failed: ${(await res.text()).slice(0, 300)}`)
}
