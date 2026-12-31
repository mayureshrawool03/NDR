// Detection rule catalogue for the CSIRT-Fin module: what each rule does, which telemetry it needs, its tunable thresholds (with bounds), and the detections the two advisories
// describe that this platform CANNOT perform with the telemetry it has. Pure (the PostgreSQL overrides are loaded elsewhere), so validation is unit-tested.
import { parseCidr } from './ioc.ts'

export type ParamType = 'int' | 'float' | 'ports' | 'cidrs' | 'bool'
export interface ParamSpec { key: string; label: string; type: ParamType; default: number | boolean | number[] | string[]; min?: number; max?: number; help: string }
export type Category = 'ioc_match' | 'c2' | 'outbound' | 'behavior' | 'api_abuse' | 'correlation'
export interface RuleDef {
  id: string; name: string; category: Category; severity: string; description: string
  telemetry: string          // what it reads
  advisory: string           // where the advisories ask for it
  needs_inventory?: boolean; needs_baseline?: boolean; needs_config?: boolean
  params: ParamSpec[]
}

const P = {
  bucket: { key: 'bucket_sec', label: 'Window (seconds)', type: 'int', default: 600, min: 60, max: 3600, help: 'Length of the counting window.' } as ParamSpec,
  ignoreDst: { key: 'ignore_destinations', label: 'Ignore destinations (CIDR)', type: 'cidrs', default: [], help: 'Known-good external destinations (an approved update server, a payment gateway). Matching traffic never raises this rule.' } as ParamSpec,
  ignoreHosts: { key: 'ignore_hosts', label: 'Ignore internal hosts (CIDR)', type: 'cidrs', default: [], help: 'Internal hosts that legitimately behave this way (a pentest scanner, a monitoring server).' } as ParamSpec,
  baselineDays: { key: 'baseline_days', label: 'Baseline (days)', type: 'int', default: 3, min: 1, max: 30, help: 'History used to decide what is normal. The platform only has what ClickHouse retains; a shorter real history is reported, never assumed.' } as ParamSpec,
  baselineSeen: { key: 'established_days', label: 'Established after (days seen)', type: 'int', default: 2, min: 1, max: 30, help: 'A pattern seen on at least this many days of the baseline is treated as established and is not alerted.' } as ParamSpec,
}

export const RULES: RuleDef[] = [
  { id: 'ioc_ip_match', name: 'Advisory IP indicator contacted', category: 'ioc_match', severity: 'varies', description: 'A source or destination address in the firewall log equals an active imported IP or network indicator. Severity depends on direction and the firewall action (an allowed outbound session to a listed C2 address is the most serious).',
    telemetry: 'traffic_logs and threat_logs: src_ip, dst_ip, ports, protocol, zones, action', advisory: 'Both advisories: IOC lists; addendum: "perform retrospective analysis ... for the C2 IP addresses"', needs_inventory: false,
    params: [{ key: 'repeat_denied_high', label: 'Denied attempts that raise severity', type: 'int', default: 20, min: 2, max: 10000, help: 'Repeated denied outbound attempts to a listed address (a retrying implant) are raised to high at this count.' },
      { key: 'critical_repeat', label: 'Allowed sessions that make it critical', type: 'int', default: 3, min: 1, max: 10000, help: 'An allowed outbound session count at or above this is critical.' }, P.ignoreHosts] },
  { id: 'ioc_url_match', name: 'Advisory domain seen in a logged URL', category: 'ioc_match', severity: 'high', description: 'An active imported domain equals the host part of a URL the firewall logged in a threat event. Only the threat log carries a URL; there is no DNS or SNI telemetry, so this is partial coverage.',
    telemetry: 'threat_logs.url_or_filename', advisory: 'Both advisories: Domain IOCs', params: [P.ignoreHosts] },
  { id: 'ioc_filename_match', name: 'Advisory file name seen in a threat event', category: 'ioc_match', severity: 'low', description: 'The bare file name in a firewall threat event equals an imported file name. A file name alone is a weak indicator (names such as zsh or login.jsp are common): this raises a low finding that needs corroboration, never a compromise.',
    telemetry: 'threat_logs.url_or_filename', advisory: 'Advisory 1: File name and hash table', params: [P.ignoreHosts] },
  { id: 'c2_beacon_port', name: 'Outbound beaconing on a C2 port', category: 'c2', severity: 'high', description: 'The addendum\'s beaconing logic on firewall flow data: many outbound connections from one host to at most two external addresses on the named port in a window (default 8080). 20+ to at most two destinations is high; 100+ to one destination is critical. Established patterns (seen on several earlier days) are downgraded to informational.',
    telemetry: 'traffic_logs: outbound sessions, destination port, firewall action', advisory: 'Addendum: Sigma Rule 2 and 5.1 Beaconing detection', needs_baseline: true,
    params: [{ key: 'ports', label: 'Destination ports', type: 'ports', default: [8080], help: 'Ports a CyberStrikeAI listener commonly uses. Add other non-standard ports to watch them the same way.' },
      P.bucket, { key: 'min_count', label: 'Connections for high', type: 'int', default: 20, min: 3, max: 100000, help: 'Advisory value: 20.' },
      { key: 'max_targets', label: 'At most this many destinations', type: 'int', default: 2, min: 1, max: 50, help: 'Advisory value: 2.' },
      { key: 'critical_count', label: 'Connections for critical (one destination)', type: 'int', default: 100, min: 5, max: 1000000, help: 'Advisory value: 100.' }, P.baselineDays, P.baselineSeen, P.ignoreDst, P.ignoreHosts,
      { key: 'regularity_max_cv', label: 'Regular-interval limit (CV)', type: 'float', default: 0.6, min: 0.05, max: 3, help: 'Connections whose gaps vary less than this (standard deviation / mean) are labelled periodic. Reported as evidence; it does not change severity.' }] },
  { id: 'outbound_repeated', name: 'Repeated outbound connections to one destination', category: 'outbound', severity: 'medium', description: 'One internal host opens many sessions to the same external address and port that it has not used on enough earlier days. Common web, DNS and NTP ports are excluded.',
    telemetry: 'traffic_logs: outbound sessions', advisory: 'Original advisory: unrestricted outbound access from production servers; addendum: repeated beaconing', needs_baseline: true,
    params: [P.bucket, { key: 'min_count', label: 'Sessions in the window', type: 'int', default: 30, min: 5, max: 1000000, help: 'Sessions to the same destination and port.' },
      { key: 'common_ports', label: 'Ports not evaluated', type: 'ports', default: [53, 80, 123, 443], help: 'Ordinary egress ports. Remove one to watch it too.' }, P.baselineDays, P.baselineSeen, P.ignoreDst, P.ignoreHosts] },
  { id: 'unusual_port_outbound', name: 'Unusual outbound port', category: 'outbound', severity: 'medium', description: 'An internal host sends allowed traffic to an external address on a registered port that host has not used in the baseline. Dynamic ports above the limit are ignored.',
    telemetry: 'traffic_logs: outbound allowed sessions', advisory: 'Addendum: restrict outbound 8080 and other non-standard ports', needs_baseline: true,
    params: [{ key: 'lookback_sec', label: 'Look-back (seconds)', type: 'int', default: 3600, min: 300, max: 86400, help: 'Window evaluated on each run.' }, { key: 'min_sessions', label: 'Sessions', type: 'int', default: 5, min: 1, max: 100000, help: 'Allowed sessions to the port in the window.' },
      { key: 'max_port', label: 'Highest port evaluated', type: 'int', default: 49151, min: 1, max: 65535, help: 'Ports above this are dynamic and not evaluated.' },
      { key: 'common_ports', label: 'Ports not evaluated', type: 'ports', default: [53, 80, 123, 443], help: 'Ordinary egress ports.' }, P.baselineDays, P.ignoreDst, P.ignoreHosts] },
  { id: 'new_destination_server', name: 'Server contacted a new external destination', category: 'outbound', severity: 'low', description: 'A production or high-criticality server (from the server inventory) sent allowed traffic to an external address it never contacted in the baseline. Needs the inventory: without it the rule reports "not configured".',
    telemetry: 'traffic_logs + server inventory', advisory: 'Original advisory: egress allow-listing from production servers', needs_inventory: true, needs_baseline: true,
    params: [{ key: 'lookback_sec', label: 'Look-back (seconds)', type: 'int', default: 3600, min: 300, max: 86400, help: 'Window evaluated on each run.' }, { key: 'min_sessions', label: 'Sessions', type: 'int', default: 3, min: 1, max: 100000, help: 'Allowed sessions to the new destination.' },
      { key: 'max_per_run', label: 'Findings per run', type: 'int', default: 50, min: 1, max: 500, help: 'Highest-volume new destinations only, so an ordinary software update cannot flood the list.' }, P.baselineDays, P.ignoreDst, P.ignoreHosts] },
  { id: 'outbound_volume_spike', name: 'Outbound traffic volume spike', category: 'behavior', severity: 'medium', description: 'A host\'s outbound bytes to external addresses in the last hour are far above its own median for the same hour length over the baseline. Needs at least 24 baseline hours; otherwise the rule says there is not enough history.',
    telemetry: 'traffic_logs: bytes_sent on outbound sessions', advisory: 'Addendum: unusual outbound traffic volume / exfiltration (T1041)', needs_baseline: true,
    params: [{ key: 'min_bytes', label: 'Minimum bytes in the hour', type: 'int', default: 100_000_000, min: 1_000_000, max: 1e12, help: 'Below this volume a spike is ignored however large the ratio.' }, { key: 'factor', label: 'Times the baseline median', type: 'float', default: 5, min: 1.5, max: 1000, help: 'Current hour must exceed this multiple of the baseline median.' },
      { key: 'min_baseline_hours', label: 'Baseline hours required', type: 'int', default: 24, min: 6, max: 720, help: 'Fewer measured hours than this = insufficient baseline, no finding.' }, P.baselineDays, P.ignoreDst, P.ignoreHosts] },
  { id: 'repeated_denied', name: 'Repeated denied connections', category: 'outbound', severity: 'medium', description: 'Many firewall-denied sessions from one internal host to the same external address (an implant retrying a blocked C2), or from one external source into the network (scanning).',
    telemetry: 'traffic_logs: denied sessions', advisory: 'Addendum: treat repeated beaconing as compromise; original advisory: enumeration detection',
    params: [P.bucket, { key: 'outbound_min', label: 'Outbound denied (same destination)', type: 'int', default: 50, min: 3, max: 1000000, help: 'Denied sessions from one host to one destination.' }, { key: 'inbound_min', label: 'Inbound denied (one source)', type: 'int', default: 300, min: 10, max: 10000000, help: 'Denied sessions from one external source.' },
      { key: 'ignore_ports', label: 'Outbound ports not evaluated', type: 'ports', default: [53, 123], help: 'Internal hosts whose DNS or NTP to a public server is refused by policy are a misconfiguration, not a retrying implant. Remove a port to watch it too.' }, P.ignoreDst, P.ignoreHosts] },
  { id: 'api_abuse_rate', name: 'Abnormal inbound request volume to a web or API service', category: 'api_abuse', severity: 'high', description: 'One external source opens an unusually large number of allowed sessions to a protected web or API port in a window, far above the busiest ordinary source. Medium by default; high only when far beyond both the floor and the baseline, because a busy address is often shared (mobile-carrier or office NAT). This is a NETWORK-LEVEL proxy for script-driven API abuse: firewall logs do not show endpoints, tokens, payloads or transactions.',
    telemetry: 'traffic_logs: inbound allowed sessions to service ports', advisory: 'Original advisory: abnormal API traffic, rate limiting, script-driven invocation, spikes from single sources', needs_baseline: true,
    params: [P.bucket, { key: 'ports', label: 'Service ports', type: 'ports', default: [80, 443, 8443], help: 'Web and API ports of the protected services.' }, { key: 'min_sessions', label: 'Sessions from one source', type: 'int', default: 600, min: 20, max: 10000000, help: 'Absolute floor: below this nothing is raised.' },
      { key: 'factor', label: 'Times the baseline busiest source', type: 'float', default: 4, min: 1.5, max: 1000, help: 'Must also exceed this multiple of the 99th percentile of per-source counts in the baseline.' }, P.baselineDays,
      { key: 'ignore_sources', label: 'Ignore sources (CIDR)', type: 'cidrs', default: [], help: 'Monitoring systems, partner gateways and CDN egress ranges that legitimately send many sessions.' }] },
  { id: 'payment_egress', name: 'Unexpected outbound traffic from payment or application hosts', category: 'api_abuse', severity: 'high', description: 'Outbound allowed traffic from configured payment/application hosts to an external address that is not on the configured allow-list. Off until BOTH lists are configured, because the platform cannot know which payment endpoints your servers should use.',
    telemetry: 'traffic_logs: outbound allowed sessions', advisory: 'Original advisory: restrict egress from production servers; abuse of payment aggregator APIs from whitelisted infrastructure', needs_config: true,
    params: [{ key: 'watch_hosts', label: 'Payment / application hosts (CIDR)', type: 'cidrs', default: [], help: 'Internal servers that handle disbursement or payment calls.' }, { key: 'allowed_destinations', label: 'Allowed external destinations (CIDR)', type: 'cidrs', default: [], help: 'Payment gateways, partner-bank APIs and other approved endpoints.' },
      { key: 'lookback_sec', label: 'Look-back (seconds)', type: 'int', default: 3600, min: 300, max: 86400, help: 'Window evaluated on each run.' }, { key: 'min_sessions', label: 'Sessions', type: 'int', default: 1, min: 1, max: 100000, help: 'Allowed sessions to a non-listed destination.' }] },
  { id: 'payment_endpoint_access', name: 'Payment endpoint contacted by an unexpected host', category: 'api_abuse', severity: 'high', description: 'Traffic to a configured payment-service endpoint from an internal host that is not in the configured allowed-source list. Off until both lists are configured.',
    telemetry: 'traffic_logs: outbound sessions', advisory: 'Original advisory: direct invocation of disbursal/fund-transfer APIs, unexpected communication with payment endpoints', needs_config: true,
    params: [{ key: 'payment_endpoints', label: 'Payment endpoints (CIDR)', type: 'cidrs', default: [], help: 'Addresses of payment aggregators or partner banks.' }, { key: 'allowed_sources', label: 'Hosts allowed to call them (CIDR)', type: 'cidrs', default: [], help: 'The servers that are supposed to make these calls.' },
      { key: 'lookback_sec', label: 'Look-back (seconds)', type: 'int', default: 3600, min: 300, max: 86400, help: 'Window evaluated on each run.' }] },
  { id: 'multi_indicator_host', name: 'Several indicators on one host', category: 'correlation', severity: 'high', description: 'One host has two or more independent findings, or contacted several distinct listed indicators, in the window. Independent means different rules or different indicators, never the same finding repeated.',
    telemetry: 'this module\'s own findings', advisory: 'Addendum: containment when alerts are corroborated by multiple indicators',
    params: [{ key: 'window_hours', label: 'Window (hours)', type: 'int', default: 24, min: 1, max: 720, help: 'How far back findings are combined.' }, { key: 'min_kinds', label: 'Independent findings', type: 'int', default: 2, min: 2, max: 20, help: 'Distinct rules on the same host.' }, { key: 'min_iocs', label: 'Distinct indicators', type: 'int', default: 3, min: 2, max: 100, help: 'Distinct listed indicators contacted by the same server.' }] },
]
export const RULE: Record<string, RuleDef> = Object.fromEntries(RULES.map((r) => [r.id, r]))

/** Detections the advisories describe that need telemetry this platform does not ingest. Shown to analysts and in the coverage document; NEVER simulated. */
export interface Unsupported { id: string; detection: string; advisory: string; requires: string; today: string }
export const UNSUPPORTED: Unsupported[] = [
  { id: 'http_headers', detection: 'X-Implant-Token / X-Session-Token request headers', advisory: 'Addendum 1.2 (SID 1000012, 9101102), Splunk/Elastic examples', requires: 'Decrypted HTTP request headers (TLS-inspecting proxy, WAF or IDS)', today: 'The firewall traffic log carries no HTTP headers.' },
  { id: 'http_uris', detection: 'HTTP requests to /check_in, /tasks, /result, /upload, /file/, /ws', advisory: 'Addendum 1.2 (SID 1000013, 1000015), recommended retrospective search', requires: 'HTTP request URIs from a proxy, WAF or web-server log', today: 'Threat logs carry a URL only for events the firewall itself flagged.' },
  { id: 'csb1', detection: 'CSB1 raw-TCP protocol marker in the first payload bytes', advisory: 'Addendum 1.2 (SID 1000014)', requires: 'Packet payload inspection (IDS)', today: 'No payload is captured.' },
  { id: 'ja3s', detection: 'JA3S TLS server fingerprints', advisory: 'Addendum 1.1 (SID 1000005, 1000006), Sigma Rule 7', requires: 'TLS handshake metadata (Zeek or Suricata, or a TLS-inspecting gateway)', today: 'Not collected. Zeek and Suricata are deliberately not deployed.' },
  { id: 'tls_cert', detection: 'Self-signed certificates (CN=CyberStrikeAI, CN=mpmpc-win-beacon, CN=update.microsoft.com) on non-standard ports', advisory: 'Addendum 1.5, recommended TLS inspection', requires: 'TLS certificate metadata', today: 'Not collected.' },
  { id: 'dns_llm', detection: 'DNS or TLS-SNI lookups to dashscope.aliyuncs.com, api.deepseek.com (LLM back ends) from unapproved hosts', advisory: 'Addendum Sigma Rule 5, SID 1000023/1000024', requires: 'DNS query logs or TLS SNI', today: 'No DNS or SNI data. Only destination addresses are visible.' },
  { id: 'panel_html', detection: 'CyberStrikeAI / YanLong panel HTML or the 405/404 listener response bodies', advisory: 'Addendum 1.1, 1.4 (SID 9101201, 9101202, 1000025-27)', requires: 'HTTP response bodies', today: 'Not collected.' },
  { id: 'git_clone', detection: 'git clone / update traffic for the tool\'s repositories', advisory: 'Addendum 1.3 (SID 1000020-22)', requires: 'HTTP request URIs or proxy logs', today: 'Not collected.' },
  { id: 'jarm', detection: 'JARM verification of port-8080 destinations', advisory: 'Addendum Sigma Rule 2 false-positive note', requires: 'Active TLS probing', today: 'Not performed (this module never probes third parties).' },
  { id: 'file_hash', detection: 'SHA-256 matches for dropped web shells, tools and scripts', advisory: 'Both advisories: hash tables', requires: 'Endpoint (EDR) or file-analysis telemetry with file hashes', today: 'Hashes are stored and searchable but cannot be matched: no file hashes are ingested.' },
  { id: 'yara_endpoint', detection: 'YARA rules, auditd/OSQuery/Sysmon monitoring, reverse shells, PowerShell IEX, processes, webroot writes, crontab changes', advisory: 'Addendum Sigma Rules 3-11, sections 2 and 4', requires: 'Endpoint telemetry', today: 'Not collected. The NDR cannot see processes, files, users, cron jobs or persistence from firewall logs.' },
  { id: 'txn_validation', detection: 'Invalid transaction references, beneficiary changes, amounts above limits, velocity per beneficiary', advisory: 'Original advisory: sections E and F, TTP 3 and 4', requires: 'Payment, API-audit or transaction records', today: 'Not collected. Only network-level proxies (volume, egress) are provided.' },
  { id: 'api_endpoints', detection: 'Repeated access to sensitive endpoints, unauthenticated or deprecated API calls, static token use, sequence abuse', advisory: 'Original advisory: TTP 1-3, recommended actions B and E', requires: 'WAF, web-server or API-gateway logs', today: 'Not collected. The firewall sees sessions, not requests.' },
  { id: 'log_tampering', detection: 'Deletion, truncation or disabling of application, web, database or security logs', advisory: 'Original advisory: TTP 5', requires: 'Endpoint and application log integrity telemetry', today: 'Not collected. The NDR does report when its OWN firewall telemetry stops arriving (Data Health).' },
  { id: 'cloud_audit', detection: 'Cloud audit events (IAM key use, secret retrieval)', advisory: 'Original advisory: TTP 2, recommended action E', requires: 'Cloud audit logs', today: 'Not collected.' },
]

// ---------------------------------------------------------------- parameter validation
export type Params = Record<string, number | boolean | number[] | string[]>
const bad = (m: string): never => { throw new Error(m) }

export function defaultsFor(rule: RuleDef): Params { return Object.fromEntries(rule.params.map((p) => [p.key, Array.isArray(p.default) ? [...p.default] : p.default])) as Params }

/** Validates a partial update and returns the FULL effective parameter set. Anything unknown, out of range or malformed is an error (nothing is clamped silently). */
export function validateParams(rule: RuleDef, input: unknown, current: Params = defaultsFor(rule)): Params {
  if (input == null || typeof input !== 'object' || Array.isArray(input)) return bad('params must be an object')
  const out: Params = { ...current }
  for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
    const spec = rule.params.find((p) => p.key === k)
    if (!spec) return bad(`unknown parameter "${k.slice(0, 40)}" for ${rule.id}`)
    switch (spec.type) {
      case 'int': case 'float': {
        const n = Number(v)
        if (!Number.isFinite(n) || (spec.type === 'int' && !Number.isInteger(n))) return bad(`${spec.label} must be ${spec.type === 'int' ? 'a whole number' : 'a number'}`)
        if (n < (spec.min ?? -Infinity) || n > (spec.max ?? Infinity)) return bad(`${spec.label} must be between ${spec.min} and ${spec.max}`)
        out[k] = n; break
      }
      case 'bool': if (typeof v !== 'boolean') return bad(`${spec.label} must be true or false`); out[k] = v; break
      case 'ports': {
        if (!Array.isArray(v) || v.length > 50) return bad(`${spec.label} must be a list of up to 50 ports`)
        const ports = v.map((x) => Number(x))
        if (ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) return bad(`${spec.label}: every port must be 1-65535`)
        out[k] = [...new Set(ports)]; break
      }
      case 'cidrs': {
        if (!Array.isArray(v) || v.length > 200) return bad(`${spec.label} must be a list of up to 200 networks`)
        const list: string[] = []
        for (const x of v) {
          const t = String(x).trim()
          const withLen = /\/\d/.test(t) ? t : /^[\d.]+$/.test(t) ? `${t}/32` : /:/.test(t) ? `${t}/128` : t
          const c = parseCidr(withLen)
          if (!c.ok) return bad(`${spec.label}: "${t.slice(0, 50)}" is not a valid address or network`)
          list.push(`${c.cidr.base}/${c.cidr.prefix}`)
        }
        out[k] = [...new Set(list)]; break
      }
    }
  }
  return out
}
