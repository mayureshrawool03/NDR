// Server-side RBAC catalogue. The UI mirrors these names but never decides: every route checks them here.
export const PERMISSIONS = [
  'dashboard.view',
  'alerts.view', 'alert.acknowledge', 'alert.assign', 'alert.suppress', 'alert.escalate', 'alert.false_positive',
  'incidents.view', 'incident.create', 'incident.update', 'incident.assign', 'incident.close', 'incident.comment',
  'investigation.view', 'investigation.create', 'investigation.edit', 'hunt.run', 'hunt.save',
  'network.view', 'network.connections.view', 'network.sessions.view',
  'pcap.view', 'pcap.download',
  'threat_intel.view', 'threat_intel.manage',
  'assets.view', 'assets.manage',
  'detection.view', 'detection.create', 'detection.edit', 'detection.toggle', 'detection.test',
  'reports.view', 'report.generate', 'report.export', 'dashboard.customize', 'evidence.export',
  'audit.view', 'settings.view', 'settings.edit', 'response.contain',
  'users.view', 'users.create', 'users.update', 'users.delete', 'users.disable', 'users.reset_password', 'users.force_password_change', 'users.revoke_sessions',
  'roles.view', 'roles.manage',
  'sessions.view', 'sessions.revoke',
  'security.settings',
] as const
export type Permission = (typeof PERMISSIONS)[number]

export interface RoleDef { key: string; label: string; description: string; permissions: Permission[]; builtin: boolean }

/** Read access to the telemetry-backed pages. */
const VIEW: Permission[] = ['dashboard.view', 'alerts.view', 'incidents.view', 'investigation.view', 'network.view', 'network.connections.view', 'network.sessions.view', 'threat_intel.view', 'assets.view', 'detection.view', 'reports.view']
const HUNT: Permission[] = ['investigation.create', 'investigation.edit', 'hunt.run', 'hunt.save', 'evidence.export', 'pcap.view']
const TRIAGE: Permission[] = ['alert.acknowledge', 'alert.false_positive', 'incident.create', 'incident.update', 'incident.comment', 'dashboard.customize', 'report.generate', 'report.export']
const ANALYST: Permission[] = [...VIEW, ...HUNT, ...TRIAGE]
const SECURITY_ADMIN: Permission[] = [
  ...ANALYST, 'alert.assign', 'alert.suppress', 'alert.escalate', 'incident.assign', 'incident.close', 'pcap.download', 'threat_intel.manage', 'assets.manage',
  'detection.create', 'detection.edit', 'detection.toggle', 'detection.test', 'settings.view', 'settings.edit', 'response.contain',
  'audit.view', 'users.view', 'users.create', 'users.update', 'users.disable', 'users.reset_password', 'users.force_password_change', 'users.revoke_sessions',
  'roles.view', 'sessions.view', 'sessions.revoke', 'security.settings',
]

/**
 * Built-in roles. Keys are stable identifiers. Seeded once and never overwritten at start-up; an administrator edits them in the UI.
 * SUPER_ADMIN is special: it always resolves to every permission (see rolePermissions).
 */
export const DEFAULT_ROLES: RoleDef[] = [
  { key: 'super_admin', label: 'Super Admin', description: 'Full NDR administration', permissions: [...PERMISSIONS], builtin: true },
  { key: 'security_admin', label: 'Security Admin', description: 'Security configuration and user management', permissions: SECURITY_ADMIN, builtin: true },
  { key: 'soc_manager', label: 'SOC Manager', description: 'Alerts, incidents, investigations and reports; assigns and closes work', permissions: [...ANALYST, 'alert.assign', 'alert.escalate', 'incident.assign', 'incident.close', 'pcap.download', 'threat_intel.manage', 'detection.create', 'detection.edit', 'detection.toggle', 'detection.test', 'audit.view', 'users.view', 'roles.view', 'sessions.view'], builtin: true },
  { key: 'soc_analyst', label: 'SOC Analyst', description: 'Alerts, investigations, network telemetry and threat hunting', permissions: ANALYST, builtin: true },
  { key: 'threat_hunter', label: 'Threat Hunter', description: 'Threat hunting and investigation', permissions: [...VIEW, ...HUNT, 'detection.test', 'report.generate', 'dashboard.customize'], builtin: true },
  { key: 'incident_responder', label: 'Incident Responder', description: 'Incident management and response', permissions: [...VIEW, ...HUNT, ...TRIAGE, 'incident.assign', 'incident.close', 'alert.escalate', 'response.contain', 'pcap.download'], builtin: true },
  { key: 'viewer', label: 'Viewer', description: 'Read-only access', permissions: VIEW, builtin: true },
  { key: 'auditor', label: 'Auditor', description: 'Audit and compliance visibility', permissions: ['dashboard.view', 'incidents.view', 'reports.view', 'report.export', 'audit.view', 'users.view', 'roles.view', 'sessions.view'], builtin: true },
]

/** Version of the built-in role definitions. Bumping it merges newly introduced permissions into stored built-in roles once. */
export const RBAC_VERSION = 2

export const isPermission = (p: unknown): p is Permission => typeof p === 'string' && (PERMISSIONS as readonly string[]).includes(p)

/** Permission a data route needs, by exact path. Anything under /api/ that is not listed here falls back to dashboard.view. */
export const ROUTE_PERMISSION: Record<string, Permission> = {
  'GET /api/health': 'dashboard.view', 'GET /api/schema': 'dashboard.view', 'GET /api/freshness': 'dashboard.view',
  'GET /api/detections/catalog': 'detection.view',
  'POST /api/kpis': 'dashboard.view', 'POST /api/timeseries': 'dashboard.view', 'POST /api/top': 'dashboard.view', 'POST /api/count': 'dashboard.view',
  'POST /api/events': 'network.connections.view', 'POST /api/event': 'network.connections.view',
  'POST /api/session': 'network.sessions.view', 'POST /api/graph': 'network.view',
  'POST /api/apps': 'network.view', 'POST /api/firewalls': 'network.view', 'POST /api/rules': 'network.view',
  'POST /api/user-activity': 'assets.view', 'POST /api/assets': 'assets.view',
  'POST /api/hunt': 'hunt.run', 'POST /api/search': 'investigation.view',
  'POST /api/threats': 'alerts.view',
  'GET /api/ndr/health': 'dashboard.view', 'GET /api/ndr/data-sources': 'dashboard.view', 'POST /api/ndr/threat-events': 'alerts.view',
  'POST /api/alerts/list': 'alerts.view', 'POST /api/alerts/get': 'alerts.view', 'POST /api/alerts/act': 'alerts.view',
  'POST /api/incidents/list': 'incidents.view', 'POST /api/incidents/get': 'incidents.view', 'POST /api/incidents/create': 'incidents.view', 'POST /api/incidents/update': 'incidents.view',
  'POST /api/workflow/list': 'dashboard.view', 'POST /api/workflow/put': 'dashboard.view', 'POST /api/workflow/delete': 'dashboard.view',
}
