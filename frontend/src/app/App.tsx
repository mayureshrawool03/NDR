import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { useAuth } from '@/lib/auth'
import { Shell } from './Shell'
import { Login, ChangePassword } from './Login'
import { SkelBlock } from '@/ui'

const Overview = lazy(() => import('@/pages/Overview'))
const Live = lazy(() => import('@/pages/Live'))
const SourceDestinations = lazy(() => import('@/pages/SourceDestinations'))
const Threats = lazy(() => import('@/pages/Threats'))
const ThreatDetail = lazy(() => import('@/pages/ThreatDetail'))
const MapPage = lazy(() => import('@/pages/MapPage'))
const MapTraffic = lazy(() => import('@/pages/MapTraffic'))
const IpIntel = lazy(() => import('@/pages/IpIntel'))
const Analytics = lazy(() => import('@/pages/Analytics'))
const Firewall = lazy(() => import('@/pages/Firewall'))
const SystemLogs = lazy(() => import('@/pages/SystemLogs'))
const ConfigLogs = lazy(() => import('@/pages/ConfigLogs'))
const LogDetail = lazy(() => import('@/pages/LogDetail'))
const Hunt = lazy(() => import('@/pages/Hunt'))
const Explorer = lazy(() => import('@/pages/Explorer'))
const Reports = lazy(() => import('@/pages/Reports'))
const Health = lazy(() => import('@/pages/Health'))
const Users = lazy(() => import('@/pages/Users'))
const Traffic = lazy(() => import('@/pages/Traffic'))
const MlOverview = lazy(() => import('@/pages/MlOverview'))
const MlDetections = lazy(() => import('@/pages/MlDetections'))
const MlAlert = lazy(() => import('@/pages/MlAlert'))
const MlIncidents = lazy(() => import('@/pages/MlIncidents'))
const AlertCenter = lazy(() => import('@/pages/AlertCenter'))
const MlModels = lazy(() => import('@/pages/MlModels'))
const MlBaseline = lazy(() => import('@/pages/MlBaseline'))
const Notifications = lazy(() => import('@/pages/Notifications'))
const Rules = lazy(() => import('@/pages/Rules'))
const Assets = lazy(() => import('@/pages/Assets'))
const Servers = lazy(() => import('@/pages/Servers'))
const Attacker = lazy(() => import('@/pages/Attacker'))
const AttackOverview = lazy(() => import('@/pages/AttackOverview'))
const AttackLive = lazy(() => import('@/pages/AttackLive'))
const SearchResults = lazy(() => import('@/pages/SearchResults'))
const CriticalAlerts = lazy(() => import('@/pages/CriticalAlerts'))
const CriticalLegacy = lazy(() => import('@/pages/CriticalLegacy'))
const TiIntel = lazy(() => import('@/pages/ti/Intel'))
const TiFindings = lazy(() => import('@/pages/ti/Findings'))
const TiHosts = lazy(() => import('@/pages/ti/Hosts'))
const TiHunt = lazy(() => import('@/pages/ti/Hunt'))
const TiSafety = lazy(() => import('@/pages/ti/Safety'))
const TiTimeline = lazy(() => import('@/pages/ti/Timeline'))
const TiAudit = lazy(() => import('@/pages/ti/Timeline').then((m) => ({ default: m.Audit })))
const TiCoverage = lazy(() => import('@/pages/ti/Coverage'))
const AssetDetail = lazy(() => import('@/pages/Assets').then((m) => ({ default: m.AssetDetail })))

export function App() {
  const { state } = useAuth()
  if (state.status === 'loading') return <div className="login-wrap"><div style={{ width: 280 }}><SkelBlock rows={4} /></div></div>
  if (state.status === 'anon') return <Login reason={state.reason} />
  if (state.me.password_change_required) return <ChangePassword forced />
  return (
    <Shell>
      <Suspense fallback={<div className="page"><SkelBlock rows={8} h={18} /></div>}>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/live" element={<Live />} />
          <Route path="/flows" element={<SourceDestinations />} />
          <Route path="/threats" element={<Threats />} />
          <Route path="/threats/detail" element={<ThreatDetail />} />
          <Route path="/map" element={<MapPage />} />
          <Route path="/map/traffic" element={<MapTraffic />} />
          <Route path="/ip" element={<IpIntel />} />
          <Route path="/ip/:ip" element={<IpIntel />} />
          <Route path="/analytics" element={<Analytics />} />
          <Route path="/firewall" element={<Firewall />} />
          <Route path="/system-logs" element={<SystemLogs />} />
          <Route path="/config-logs" element={<ConfigLogs />} />
          <Route path="/system-logs/event" element={<LogDetail kind="system" />} />
          <Route path="/config-logs/event" element={<LogDetail kind="config" />} />
          <Route path="/hunt" element={<Hunt />} />
          <Route path="/explorer" element={<Explorer />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/health" element={<Health />} />
          <Route path="/traffic/:dir" element={<Traffic />} />
          <Route path="/ml" element={<MlOverview />} />
          <Route path="/ml/detections" element={<MlDetections />} />
          <Route path="/ml/alerts" element={<AlertCenter />} />
          <Route path="/ml/alerts/:id" element={<MlAlert />} />
          <Route path="/ml/incidents" element={<MlIncidents />} />
          <Route path="/ml/incidents/:id" element={<MlAlert />} />
          <Route path="/ml/models" element={<MlModels />} />
          <Route path="/ml/baseline/:ip" element={<MlBaseline />} />
          <Route path="/ml/notifications" element={<Notifications />} />
          <Route path="/ml/rules" element={<Rules />} />
          <Route path="/attacks" element={<AttackOverview />} />
          <Route path="/attack-live" element={<AttackLive />} />
          <Route path="/attackers" element={<Attacker />} />
          <Route path="/attackers/:ip" element={<Attacker />} />
          <Route path="/servers" element={<Servers />} />
          <Route path="/assets" element={<Assets />} />
          <Route path="/assets/:ip" element={<AssetDetail />} />
          <Route path="/search" element={<SearchResults />} />
          <Route path="/critical" element={<CriticalAlerts />} />
          <Route path="/critical/legacy" element={<CriticalLegacy />} />
          <Route path="/ti" element={<TiIntel />} />
          <Route path="/ti/matches" element={<TiFindings page="matches" />} />
          <Route path="/ti/outbound" element={<TiFindings page="outbound" />} />
          <Route path="/ti/c2" element={<TiFindings page="c2" />} />
          <Route path="/ti/behavior" element={<TiFindings page="behavior" />} />
          <Route path="/ti/hosts" element={<TiHosts />} />
          <Route path="/ti/hosts/:ip" element={<TiHosts />} />
          <Route path="/ti/hunt" element={<TiHunt />} />
          <Route path="/ti/safety" element={<TiSafety />} />
          <Route path="/ti/timeline" element={<TiTimeline />} />
          <Route path="/ti/audit" element={<TiAudit />} />
          <Route path="/ti/coverage" element={<TiCoverage />} />
          <Route path="/users" element={<Users />} />
          <Route path="/account/password" element={<ChangePassword />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </Shell>
  )
}
