// Column catalog for `network-logs`.traffic_logs. Mirrors the existing DDL; nothing here is invented.
// The server also reads DESCRIBE TABLE at runtime (GET /api/schema) and drops any column that is missing.

export type Kind = 'string' | 'uint' | 'time' | 'uuid' | 'array' | 'bool'

export interface Col {
  name: string
  kind: Kind
  group: string
  label: string
}

const c = (name: string, kind: Kind, group: string, label: string): Col => ({ name, kind, group, label })

export const COLUMNS: Col[] = [
  c('event_time', 'time', 'Time', 'Event time'),
  c('ingest_time', 'time', 'Time', 'Ingest time'),
  c('receive_time', 'time', 'Time', 'Receive time'),
  c('start_time', 'time', 'Time', 'Start time'),
  c('elapsed_sec', 'uint', 'Time', 'Elapsed (s)'),

  c('firewall_host', 'string', 'Device', 'Firewall host'),
  c('serial_number', 'string', 'Device', 'Serial number'),
  c('device_name', 'string', 'Device', 'Device name'),
  c('vsys', 'string', 'Device', 'VSYS'),
  c('log_type', 'string', 'Device', 'Log type'),
  c('log_subtype', 'string', 'Device', 'Log subtype'),

  c('rule_name', 'string', 'Rule', 'Rule'),
  c('rule_uuid', 'uuid', 'Rule', 'Rule UUID'),
  c('action', 'string', 'Rule', 'Action'),
  c('action_source', 'string', 'Rule', 'Action source'),
  c('session_end_reason', 'string', 'Rule', 'End reason'),
  c('log_forwarding_profile', 'string', 'Rule', 'Log fwd profile'),

  c('src_ip', 'string', 'Network', 'Source IP'),
  c('dst_ip', 'string', 'Network', 'Destination IP'),
  c('nat_src_ip', 'string', 'Network', 'NAT source IP'),
  c('nat_dst_ip', 'string', 'Network', 'NAT dest IP'),
  c('src_port', 'uint', 'Network', 'Source port'),
  c('dst_port', 'uint', 'Network', 'Dest port'),
  c('nat_src_port', 'uint', 'Network', 'NAT src port'),
  c('nat_dst_port', 'uint', 'Network', 'NAT dst port'),
  c('protocol', 'string', 'Network', 'Protocol'),

  c('src_user', 'string', 'Identity', 'Source user'),
  c('dst_user', 'string', 'Identity', 'Dest user'),

  c('src_zone', 'string', 'Zones', 'Source zone'),
  c('dst_zone', 'string', 'Zones', 'Dest zone'),
  c('in_interface', 'string', 'Zones', 'In interface'),
  c('out_interface', 'string', 'Zones', 'Out interface'),

  c('src_location', 'string', 'Location', 'Source location'),
  c('dst_location', 'string', 'Location', 'Dest location'),

  c('session_id', 'uint', 'Session', 'Session ID'),
  c('repeat_count', 'uint', 'Session', 'Repeat count'),
  c('sequence_number', 'uint', 'Session', 'Sequence #'),
  c('flags', 'string', 'Session', 'Flags'),
  c('action_flags', 'string', 'Session', 'Action flags'),

  c('bytes', 'uint', 'Traffic', 'Bytes'),
  c('bytes_sent', 'uint', 'Traffic', 'Bytes sent'),
  c('bytes_received', 'uint', 'Traffic', 'Bytes received'),
  c('packets', 'uint', 'Traffic', 'Packets'),
  c('packets_sent', 'uint', 'Traffic', 'Packets sent'),
  c('packets_received', 'uint', 'Traffic', 'Packets received'),

  c('application', 'string', 'Application', 'Application'),
  c('url_category', 'string', 'Application', 'URL category'),
  c('app_category', 'string', 'Application', 'App category'),
  c('app_subcategory', 'string', 'Application', 'App subcategory'),
  c('app_technology', 'string', 'Application', 'App technology'),
  c('app_risk', 'uint', 'Application', 'App risk'),
  c('app_characteristics', 'array', 'Application', 'App characteristics'),
  c('app_container', 'string', 'Application', 'App container'),
  c('tunneled_app', 'string', 'Application', 'Tunneled app'),
  c('app_is_saas', 'bool', 'Application', 'SaaS'),
  c('app_sanctioned', 'bool', 'Application', 'Sanctioned'),

  c('flow_type', 'string', 'Flow', 'Flow type'),

  c('source_file', 'string', 'Source', 'Source file'),
  c('shipper_host', 'string', 'Source', 'Shipper host'),

  c('raw_message', 'string', 'Raw Event', 'Raw message'),
]

export const COLUMN_MAP: Record<string, Col> = Object.fromEntries(COLUMNS.map((x) => [x.name, x]))

export const GROUP_ORDER = [
  'Time', 'Device', 'Rule', 'Network', 'Identity', 'Zones', 'Location',
  'Session', 'Traffic', 'Application', 'Flow', 'Source', 'Raw Event',
]

/** Derived (virtual) filter fields. They are expressions over real columns, not stored data. */
export interface VirtualField {
  name: string
  label: string
  kind: Kind
  description: string
}

export const VIRTUAL_FIELDS: VirtualField[] = [
  { name: 'any_ip', label: 'IP (src or dst)', kind: 'string', description: 'Matches src_ip OR dst_ip' },
  { name: 'any_user', label: 'User (src or dst)', kind: 'string', description: 'Matches src_user OR dst_user' },
  { name: 'any_zone', label: 'Zone (src or dst)', kind: 'string', description: 'Matches src_zone OR dst_zone' },
  { name: 'denied', label: 'Blocked action', kind: 'bool', description: 'action is deny, drop or reset-*' },
  { name: 'external_dst', label: 'External destination', kind: 'bool', description: 'dst_ip is outside RFC1918 / ULA / loopback / link-local' },
  { name: 'tunneled', label: 'Tunneled application', kind: 'bool', description: "tunneled_app is not empty / 'no' / 'not-tunneled'" },
  { name: 'unknown_app', label: 'Unknown application', kind: 'bool', description: "application starts with 'unknown-' or is incomplete / insufficient-data" },
]

export const VIRTUAL_MAP: Record<string, VirtualField> = Object.fromEntries(VIRTUAL_FIELDS.map((x) => [x.name, x]))

export const TABLE_DEFAULT = { database: 'network-logs', table: 'traffic_logs' }
