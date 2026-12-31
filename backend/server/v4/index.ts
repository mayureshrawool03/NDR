// Route table for the v4 API: /api/v4/*. Same session, CSRF and RBAC rules as the rest of the API (enforced in server/index.ts).
// Added here: per-user rate limits (stricter for heavy aggregations), request metrics, SQL text only for permitted roles, and result caching.
import { hit } from '../auth/rateLimit.ts'
import { ApiError, queryCsv } from '../ch.ts'
import { cached } from '../cache.ts'
import type { Ctx, Handler } from '../routes.ts'
import { analytics } from './analytics.ts'
import { record, type Reply } from './common.ts'
import { eventDetail, events, exportQuery, overview, timeseries, top, type H } from './explore.ts'
import { firewall } from './firewall.ts'
import { configLogs, systemLogs } from './syslogs.ts'
import { flowExport as sourceExport, srcDst, srcDstDetail } from './flows.ts'
import { dstDns, dstDnsExport } from './flowDnsPanel.ts'
import { awsExport, awsLookup, awsPanel, awsRefresh, awsStatus } from '../aws/panel.ts'
import { trafficAnalysis, trafficExport } from '../aws/traffic.ts'
import { countries, flows, ensureLocationIndex } from './geoApi.ts'
import { mapIncidents } from './mapIncidents.ts'
import { graphFlow, graphNeighbors } from './graph.ts'
import { health } from './health.ts'
import { hunt, huntFields } from './hunt.ts'
import { ipProfile } from './ip.ts'
import { cmdOverview, cmdList, cmdAlert, cmdIp, cmdBulkAssign, cmdStatus } from './command.ts'
import { globalSearch } from './globalSearch.ts'
import { EXTERNAL_ZONES, FIELDS } from './model.ts'
import { threatDetail, threatSummary } from './threats.ts'
import { audit } from '../auth/audit.ts'
import { ML_DEFS } from './ml.ts'
import * as nf from '../notify/api.ts'
import * as adm from '../notify/adminApi.ts'
import { assetDetail, assetList } from './assets.ts'
import * as aiApi from '../ai/api.ts'
import * as inv from '../inventory/api.ts'
import { attackerProfile } from './attacker.ts'
import { attackOverview } from './attackOverview.ts'
import * as intelApi from '../intel/api.ts'
import { intelConfig } from '../intel/config.ts'
import * as ti from '../ti/api.ts'
import { attackEvents } from '../attack/api.ts'

interface Def { perm: string; h: H; heavy?: boolean; cache?: boolean }

const meta: H = async (_b, ctx) => {
  await ensureLocationIndex()
  void ctx
  return {
    data: {
      fields: FIELDS.filter((f) => f.id !== 'raw_message').map((f) => ({ id: f.id, label: f.label, group: f.group, type: f.type, traffic: !!f.traffic, threat: !!f.threat })),
      external_zones: EXTERNAL_ZONES,
      geo: { source: 'Firewall-recorded src_location / dst_location (PAN-OS GeoIP at log time)', city: null, asn: null, note: 'Country is not attribution. VPNs, proxies, cloud hosting, NAT and database errors distort it.' },
      reputation: { provider: 'abuseipdb', enabled: intelConfig().enabled, note: 'Reputation is context about an address, never proof about traffic, and a failed or missing lookup is never shown as clean.' },
      limits: { max_range_days: 31, max_page_size: 500, max_offset: 10_000, max_export_rows: 50_000 },
    },
    meta: { queries: [], sql_visible: false },
  }
}

// Permissions: reuse the existing catalogue (see auth/permissions.ts).
export const DEFS: Record<string, Def> = {
  'GET /api/v4/meta': { perm: 'dashboard.view', h: meta },
  'POST /api/v4/overview': { perm: 'dashboard.view', h: overview, cache: true, heavy: true },
  'POST /api/v4/timeseries': { perm: 'dashboard.view', h: timeseries, cache: true },
  'POST /api/v4/top': { perm: 'dashboard.view', h: top, cache: true },
  'POST /api/v4/events': { perm: 'network.connections.view', h: events },
  'POST /api/v4/event': { perm: 'network.connections.view', h: eventDetail },
  'POST /api/v4/flows/src-dst': { perm: 'network.connections.view', h: srcDst, cache: true, heavy: true },
  'POST /api/v4/flows/src-dst/destinations': { perm: 'network.connections.view', h: srcDstDetail, cache: true, heavy: true },
  'POST /api/v4/flows/dns': { perm: 'network.connections.view', h: dstDns, heavy: true },   // not cached: DNS results arrive while the panel is open
  'POST /api/v4/aws/addresses': { perm: 'network.connections.view', h: awsPanel, heavy: true },   // not cached: the feed, alert context and role-dependent fields change independently of the query
  'POST /api/v4/aws/traffic': { perm: 'network.connections.view', h: trafficAnalysis, heavy: true },
  'POST /api/v4/aws/lookup': { perm: 'network.connections.view', h: awsLookup },
  'GET /api/v4/aws/feed': { perm: 'network.connections.view', h: awsStatus },
  'POST /api/v4/aws/refresh': { perm: 'settings.edit', h: awsRefresh },
  'POST /api/v4/threats/summary': { perm: 'alerts.view', h: threatSummary, cache: true },
  'POST /api/v4/threats/detail': { perm: 'alerts.view', h: threatDetail, heavy: true },
  'POST /api/v4/geo/countries': { perm: 'network.view', h: countries, cache: true },
  'POST /api/v4/geo/flows': { perm: 'network.view', h: flows, cache: true },
  'POST /api/v4/geo/incidents': { perm: 'alerts.view', h: mapIncidents, heavy: true },   // not cached: the threat-intelligence part depends on the caller's permissions
  'POST /api/v4/ip': { perm: 'investigation.view', h: ipProfile, heavy: true },
  'POST /api/v4/search': { perm: 'dashboard.view', h: globalSearch },   // each source inside checks its own permission and reports 'denied'; never cached (results depend on the caller)
  'POST /api/v4/analytics': { perm: 'network.view', h: analytics, cache: true, heavy: true },
  'POST /api/v4/firewall': { perm: 'network.view', h: firewall, cache: true, heavy: true },
  'POST /api/v4/system-logs': { perm: 'network.view', h: systemLogs, cache: true },
  'POST /api/v4/config-logs': { perm: 'network.view', h: configLogs, cache: true },
  'GET /api/v4/hunt/fields': { perm: 'hunt.run', h: huntFields },
  'POST /api/v4/hunt': { perm: 'hunt.run', h: hunt, heavy: true },
  'POST /api/v4/graph/flow': { perm: 'network.view', h: graphFlow, cache: true, heavy: true },
  'POST /api/v4/graph/neighbors': { perm: 'network.view', h: graphNeighbors, heavy: true },
  'GET /api/v4/health': { perm: 'dashboard.view', h: health },
  'POST /api/v4/health': { perm: 'dashboard.view', h: health },
}

// ML detections, direction analytics, alert lifecycle and notification administration. Alert and notification handlers read PostgreSQL, so they are never cached.
Object.assign(DEFS, ML_DEFS, {
  'POST /api/v4/ml/alerts': { perm: 'alerts.view', h: nf.alertsList },
  'POST /api/v4/ml/alert': { perm: 'alerts.view', h: nf.alertGet },
  'POST /api/v4/ml/alert/act': { perm: 'alerts.view', h: nf.alertAct },          // the handler requires the specific alert.* permission for the action
  'POST /api/v4/ml/notify/settings': { perm: 'settings.view', h: nf.notifySettings },
  'POST /api/v4/ml/notify/settings/update': { perm: 'settings.edit', h: nf.notifySettingsUpdate },
  'POST /api/v4/ml/notify/test': { perm: 'settings.edit', h: nf.notifyTest },
  'POST /api/v4/ml/notify/outbox': { perm: 'alerts.view', h: nf.notifyOutbox },
  'POST /api/v4/ml/notify/retry': { perm: 'settings.edit', h: nf.notifyRetry },
  'POST /api/v4/ml/retrain': { perm: 'settings.edit', h: nf.mlRetrain },
  'POST /api/v4/ml/rollback': { perm: 'settings.edit', h: nf.mlRollback },
  'POST /api/v4/ml/alert/assign': { perm: 'alerts.view', h: adm.alertAssign },        // the handler requires alert.assign
  'POST /api/v4/ml/alert/note': { perm: 'alerts.view', h: adm.alertNote },            // the handler requires incident.comment
  'POST /api/v4/ml/assignees': { perm: 'alerts.view', h: adm.assignees },
  'POST /api/v4/ml/ops': { perm: 'dashboard.view', h: adm.opsStatus, heavy: true },
  'POST /api/v4/ml/ops/settings/update': { perm: 'settings.edit', h: adm.opsSettingsUpdate },
  'POST /api/v4/ml/rules': { perm: 'detection.view', h: adm.rulesList },
  'POST /api/v4/ml/rules/update': { perm: 'detection.view', h: adm.ruleUpdate },      // the handler requires detection.edit (thresholds) and/or detection.toggle (enable/disable)
  'POST /api/v4/ml/rules/reset': { perm: 'detection.edit', h: adm.ruleReset },
  'POST /api/v4/ml/rules/history': { perm: 'detection.view', h: adm.ruleHistory },
  'POST /api/v4/ml/allowlist': { perm: 'detection.view', h: adm.allowList },
  'POST /api/v4/ml/allowlist/add': { perm: 'detection.edit', h: adm.allowAdd },
  'POST /api/v4/ml/allowlist/remove': { perm: 'detection.edit', h: adm.allowRemove },
  'POST /api/v4/ml/backtest': { perm: 'detection.test', h: adm.backtestRequest },
  'POST /api/v4/ml/backtests': { perm: 'detection.view', h: adm.backtestList },
  'POST /api/v4/assets': { perm: 'assets.view', h: assetList, heavy: true },
  'POST /api/v4/asset': { perm: 'assets.view', h: assetDetail, heavy: true },
  'POST /api/v4/attacks/overview': { perm: 'alerts.view', h: attackOverview },
  'POST /api/v4/command/overview': { perm: 'alerts.view', h: cmdOverview, heavy: true },
  'POST /api/v4/command/list': { perm: 'alerts.view', h: cmdList, heavy: true },
  'POST /api/v4/command/alert': { perm: 'alerts.view', h: cmdAlert, heavy: true },
  'POST /api/v4/command/ip': { perm: 'investigation.view', h: cmdIp, heavy: true },
  'POST /api/v4/command/bulk-assign': { perm: 'alerts.view', h: cmdBulkAssign },    // the handler requires alert.assign for every alert
  'POST /api/v4/command/status': { perm: 'alerts.view', h: cmdStatus },
  'POST /api/v4/attack/events': { perm: 'alerts.view', h: attackEvents },
  'POST /api/v4/attacker': { perm: 'investigation.view', h: attackerProfile, heavy: true },
  'POST /api/v4/inventory': { perm: 'assets.view', h: inv.inventoryList },
  'POST /api/v4/inventory/import': { perm: 'assets.view', h: inv.inventoryImport },          // the handler requires assets.manage
  'POST /api/v4/inventory/delete': { perm: 'assets.view', h: inv.inventoryDelete },        // the handler requires assets.manage
  'POST /api/v4/inventory/resolve': { perm: 'assets.view', h: inv.inventoryResolve },
  'POST /api/v4/inventory/unresolved': { perm: 'assets.view', h: inv.inventoryUnresolved, heavy: true },
  'POST /api/v4/intel/ip': { perm: 'investigation.view', h: intelApi.intelIp },
  'POST /api/v4/intel/status': { perm: 'dashboard.view', h: intelApi.intelStatusApi },
  // CSIRT-Fin threat intelligence, detection, hunting, block safety and the audited enforcement workflow (docs/CSIRT_FIN.md). Each handler that changes state checks a more specific permission itself.
  'POST /api/v4/ti/overview': { perm: 'threat_intel.view', h: ti.overview },
  'POST /api/v4/ti/coverage': { perm: 'threat_intel.view', h: ti.coverage },
  'POST /api/v4/ti/iocs': { perm: 'threat_intel.view', h: ti.iocList },
  'POST /api/v4/ti/ioc': { perm: 'threat_intel.view', h: ti.iocDetail },
  'POST /api/v4/ti/ioc/import': { perm: 'threat_intel.view', h: ti.iocImport },             // the handler requires threat_intel.manage
  'POST /api/v4/ti/ioc/review': { perm: 'threat_intel.view', h: ti.iocReview },             // the handler requires threat_intel.manage
  'POST /api/v4/ti/imports': { perm: 'threat_intel.view', h: ti.importsList },
  'POST /api/v4/ti/import': { perm: 'threat_intel.view', h: ti.importDetail },
  'POST /api/v4/ti/detections': { perm: 'threat_intel.view', h: ti.detections },
  'POST /api/v4/ti/critical': { perm: 'threat_intel.view', h: ti.criticalAlerts },
  'POST /api/v4/ti/detection': { perm: 'threat_intel.view', h: ti.detectionDetail },
  'POST /api/v4/ti/detection/status': { perm: 'threat_intel.view', h: ti.detectionStatus }, // the handler requires alert.acknowledge / alert.false_positive
  'POST /api/v4/ti/scan': { perm: 'threat_intel.view', h: ti.scanNow, heavy: true },        // the handler requires threat_intel.manage
  'POST /api/v4/ti/rules': { perm: 'detection.view', h: ti.rulesList },
  'POST /api/v4/ti/rules/update': { perm: 'detection.view', h: ti.ruleUpdate },             // the handler requires detection.edit and/or detection.toggle
  'POST /api/v4/ti/rules/reset': { perm: 'detection.edit', h: ti.ruleReset },
  'POST /api/v4/ti/hosts': { perm: 'investigation.view', h: ti.hostsList },
  'POST /api/v4/ti/host': { perm: 'investigation.view', h: ti.hostProfile, heavy: true },
  'POST /api/v4/ti/host/status': { perm: 'investigation.view', h: ti.hostStatus },         // the handler requires incident.update
  'POST /api/v4/ti/host/note': { perm: 'investigation.view', h: ti.hostNote },             // the handler requires incident.comment
  'POST /api/v4/ti/host/verdict': { perm: 'investigation.view', h: ti.hostVerdict },       // the handler requires response.contain
  'POST /api/v4/ti/host/verdict/clear': { perm: 'investigation.view', h: ti.hostVerdictClear },
  'POST /api/v4/ti/hunt/meta': { perm: 'hunt.run', h: ti.huntMeta },
  'POST /api/v4/ti/hunt/run': { perm: 'hunt.run', h: ti.huntRun, heavy: true },
  'POST /api/v4/ti/hunts': { perm: 'hunt.run', h: ti.huntsList },
  'POST /api/v4/ti/hunt': { perm: 'hunt.run', h: ti.huntGet },
  'POST /api/v4/ti/hunt/promote': { perm: 'hunt.run', h: ti.huntPromote },                // the handler requires threat_intel.manage
  'POST /api/v4/ti/safety/assess': { perm: 'threat_intel.view', h: ti.safetyAssess, heavy: true },
  'POST /api/v4/ti/safety/config': { perm: 'threat_intel.view', h: ti.safetyConfig },
  'POST /api/v4/ti/safety/protected/add': { perm: 'threat_intel.view', h: ti.protectedAdd },     // the handler requires threat_intel.manage
  'POST /api/v4/ti/safety/protected/remove': { perm: 'threat_intel.view', h: ti.protectedRemove },
  'POST /api/v4/ti/providers/reload': { perm: 'settings.view', h: ti.providersReload },    // the handler requires settings.edit
  'POST /api/v4/ti/health/targets': { perm: 'threat_intel.view', h: ti.healthTargets },
  'POST /api/v4/ti/health/targets/save': { perm: 'settings.view', h: ti.healthTargetSave }, // the handler requires settings.edit
  'POST /api/v4/ti/health/targets/delete': { perm: 'settings.view', h: ti.healthTargetDelete },
  'POST /api/v4/ti/health/run': { perm: 'threat_intel.view', h: ti.healthRun },            // the handler requires threat_intel.manage
  'POST /api/v4/ti/enforce/requests': { perm: 'threat_intel.view', h: ti.enfList },
  'POST /api/v4/ti/enforce/request': { perm: 'threat_intel.view', h: ti.enfGet },
  'POST /api/v4/ti/enforce/create': { perm: 'threat_intel.view', h: ti.enfCreate, heavy: true },   // the handler requires threat_intel.manage
  'POST /api/v4/ti/enforce/submit': { perm: 'threat_intel.view', h: ti.enfSubmit, heavy: true },
  'POST /api/v4/ti/enforce/approve': { perm: 'threat_intel.view', h: ti.enfApprove, heavy: true }, // the handler requires response.contain and a second person
  'POST /api/v4/ti/enforce/reject': { perm: 'threat_intel.view', h: ti.enfReject },
  'POST /api/v4/ti/enforce/cancel': { perm: 'threat_intel.view', h: ti.enfCancel },
  'POST /api/v4/ti/enforce/export': { perm: 'threat_intel.view', h: ti.enfExport },
  'POST /api/v4/ti/enforce/precheck': { perm: 'threat_intel.view', h: ti.enfPrecheck },
  'POST /api/v4/ti/enforce/apply': { perm: 'threat_intel.view', h: ti.enfApply },
  'POST /api/v4/ti/enforce/postcheck': { perm: 'threat_intel.view', h: ti.enfPostcheck },
  'POST /api/v4/ti/enforce/rollback': { perm: 'threat_intel.view', h: ti.enfRollback },
  'POST /api/v4/ti/audit': { perm: 'threat_intel.view', h: ti.enfAudit },
  'POST /api/v4/ti/timeline': { perm: 'threat_intel.view', h: ti.timeline },
  'POST /api/v4/ti/incidents': { perm: 'threat_intel.view', h: ti.incidentsList },
  'POST /api/v4/ti/ai': { perm: 'investigation.view', h: ti.aiExplain },
  'POST /api/v4/ti/ai/get': { perm: 'investigation.view', h: ti.aiGet },
  'POST /api/v4/ti/notify': { perm: 'settings.view', h: ti.notifyGet },
  'POST /api/v4/ti/notify/update': { perm: 'settings.view', h: ti.notifyUpdate },           // the handler requires settings.edit
  'POST /api/v4/ti/notify/test': { perm: 'settings.view', h: ti.notifyTest },
  'POST /api/v4/ml/ai/analysis': { perm: 'alerts.view', h: aiApi.aiAnalysis },
  'POST /api/v4/ml/ai/status': { perm: 'detection.view', h: aiApi.aiStatus },
  'POST /api/v4/ml/ai/analyze': { perm: 'alerts.view', h: aiApi.aiAnalyze },          // the handler requires alert.acknowledge
} satisfies Record<string, Def>)

export const V4_PERMISSION: Record<string, string> = Object.fromEntries(Object.entries(DEFS).map(([k, v]) => [k, v.perm]))

const GENERAL_PER_MIN = Number(process.env.NDR_V4_RATE_PER_MIN ?? 600)
const HEAVY_PER_MIN = Number(process.env.NDR_V4_HEAVY_PER_MIN ?? 90)

function wrap(route: string, d: Def): Handler {
  const run = d.cache ? cached(`v4:${route}`, d.h as Handler) : (d.h as Handler)
  return async (body, ctx: Ctx) => {
    const t0 = Date.now()
    try {
      const g = hit(`v4:${ctx.user}`, GENERAL_PER_MIN, 60)
      if (!g.ok) throw new ApiError('rate_limited', `Too many requests. Try again in ${g.retryAfter} s.`, 429)
      if (d.heavy) { const h = hit(`v4h:${ctx.user}`, HEAVY_PER_MIN, 60); if (!h.ok) throw new ApiError('rate_limited', `Too many expensive queries. Try again in ${h.retryAfter} s.`, 429) }
      const r = (await run(body ?? {}, ctx)) as Reply
      // cached replies are shared between users; SQL text is shown only to roles that may see it
      const allow = ctx.permissions.has('hunt.run') || ctx.permissions.has('settings.view')
      const out: Reply = r?.meta?.queries ? { ...r, meta: { ...r.meta, sql_visible: allow, queries: allow ? r.meta.queries : r.meta.queries.map((q) => ({ ...q, sql: undefined })) } } : r
      record(route, Date.now() - t0, undefined, ctx.user)
      return out
    } catch (e) {
      const err = e instanceof ApiError ? e : new ApiError('internal', (e as Error)?.message ?? 'Internal error', 500)
      record(route, Date.now() - t0, { kind: err.kind, message: err.message }, ctx.user)
      throw e
    }
  }
}

export const v4Routes: Record<string, Handler> = Object.fromEntries(Object.entries(DEFS).map(([k, d]) => [k, wrap(k, d)]))

/** Downloads of the Source -> Destination page (permission checks are in server/index.ts). */
export const flowExport = (body: Record<string, any>, user: string, canInventory = false, canAlerts = false) => (body?.format === 'awstraffic' ? trafficExport(body, user, canInventory) : body?.format === 'aws' ? awsExport(body, user, canAlerts) : body?.format === 'dns' ? dstDnsExport(body, user, canInventory) : sourceExport(body, user, canInventory))

/** CSV export: rate-limited, size-capped, audited. Called from server/index.ts after the permission check. */
export async function v4Export(body: Record<string, any>, user: string): Promise<Response> {
  const g = hit(`v4x:${user}`, 10, 60)
  if (!g.ok) throw new ApiError('rate_limited', `Too many exports. Try again in ${g.retryAfter} s.`, 429)
  const t0 = Date.now()
  try {
    const { sql, params, kind, rows } = await exportQuery(body)
    audit({ type: 'DATA_EXPORTED', loginId: user, meta: { kind, from: body.scope?.from ?? null, to: body.scope?.to ?? null, max_rows: rows } }).catch((e) => console.warn('audit failed:', (e as Error).message))
    const res = await queryCsv(sql, params)
    record('POST /api/v4/export', Date.now() - t0, undefined, user)
    return res
  } catch (e) {
    const err = e instanceof ApiError ? e : new ApiError('internal', (e as Error).message, 500)
    record('POST /api/v4/export', Date.now() - t0, { kind: err.kind, message: err.message }, user)
    throw e
  }
}
