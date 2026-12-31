import { useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowDownLeft, ArrowUpRight, ChevronRight, Globe2, MapPinOff, Network, RefreshCw, ShieldAlert, X } from 'lucide-react'
import { ErrorBox, Empty, Skel, SevBadge } from '@/ui'
import { Ent } from '@/ui/entity'
import { ThreatMap } from '@/charts/ThreatMap'
import { useApi } from '@/lib/queries'
import { RANGES, useNowSec, useScope } from '@/lib/scope'
import { fmtAge, fmtCompact, fmtDur, fmtFull, fmtInt, fmtTime } from '@/lib/format'
import {
  DIR_OPTIONS, DIR_WORD, EW_FOCUS, SEV_FILTERS, STATUS_WORD, UNPLACED_FOCUS, confLabel, inFocus, layoutOf, placeLabel, sevLabel,
  type Dir, type MapData, type MapIncident, type Place,
} from '@/lib/threatmap'
import type { ApiError } from '@/lib/api'

const SHORT_RANGE: Record<string, string> = { '5m': '5 min', '15m': '15 min', '1h': '1 h', '24h': '24 h', '7d': '7 d' }
const LIST_PAGE = 30

// ---- URL-held state (the investigation is linkable and Back walks it); keys are prefixed so they never collide with the console's field filters
const K = { sev: 'm_sev', type: 'm_type', dir: 'm_dir', zone: 'm_zone', site: 'm_site', focus: 'm_flow', sel: 'm_sel' } as const
const list = (v: string | null) => (v ? v.split('|').filter(Boolean) : [])

export default function MapPage() {
  const s = useScope(); const [sp, setSp] = useSearchParams(); const nav = useNavigate()
  const sev = list(sp.get(K.sev)), type = list(sp.get(K.type)), zone = list(sp.get(K.zone)), site = list(sp.get(K.site))
  const dir = (sp.get(K.dir) ?? '') as Dir | '', focus = sp.get(K.focus) ?? '', selKey = sp.get(K.sel) ?? ''
  const [shown, setShown] = useState(LIST_PAGE)
  const set = (p: Record<string, string | string[] | null>, replace = true) => { setShown(LIST_PAGE); setSp((cur) => { const n = new URLSearchParams(cur); for (const [k, v] of Object.entries(p)) { const x = Array.isArray(v) ? v.join('|') : v; if (!x) n.delete(k); else n.set(k, x) } return n }, { replace }) }
  const toggle = (k: string, cur: string[], v: string) => set({ [k]: cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v], [K.focus]: null, [K.sel]: null })

  const q = useApi<MapData>('/api/v4/geo/incidents', { scope: { from: s.from, to: s.to, filters: {} }, severity: sev, type, direction: dir || undefined, zone, site })
  const d = q.data?.data
  const layout = useMemo(() => layoutOf(d?.incidents ?? [], !!d?.home), [d])
  const inScope = useMemo(() => (d?.incidents ?? []).filter((i) => inFocus(i, focus)), [d, focus])
  const selected = (d?.incidents ?? []).find((i) => i.key === selKey) ?? null
  const filtersOn = !!(sev.length || type.length || dir || zone.length || site.length)
  const clearAll = () => set({ [K.sev]: null, [K.type]: null, [K.dir]: null, [K.zone]: null, [K.site]: null, [K.focus]: null, [K.sel]: null })
  const pickFlow = (id: string) => set({ [K.focus]: id === focus ? null : id, [K.sel]: null })

  const forbidden = q.isError && (q.error as ApiError).status === 403
  return (
    <div className="page tm">
      <div className="page-head">
        <div><h1>Threat investigation map</h1><p>Suspicious network activity grouped into incidents. Locations are the firewall's GeoIP estimates and never identify an attacker.</p></div>
        <div className="grow" />
        <div className="seg" role="group" aria-label="Time range">{RANGES.map((r) => <button key={r.id} className={s.rangeId === r.id ? 'on' : ''} onClick={() => s.setRange(r.id)} aria-pressed={s.rangeId === r.id} title={r.label}>{SHORT_RANGE[r.id]}</button>)}</div>
        <button className="btn icon" onClick={() => void q.refetch()} aria-label="Refresh map" title="Refresh"><RefreshCw size={14} className={q.isFetching ? 'spin' : ''} /></button>
        <button className="btn" onClick={() => nav({ pathname: '/map/traffic', search: location.search })} title="Country-level traffic and threat counts from the firewall logs"><Globe2 size={14} /> Country traffic view</button>
      </div>
      {s.custom && <div className="note" style={{ marginBottom: 10 }}>Custom range: {fmtFull(s.from)} → {fmtFull(s.to)}.</div>}

      <Counters d={d} loading={q.isPending} selectSev={() => set({ [K.sev]: ['critical', 'high'], [K.focus]: null, [K.sel]: null })} />
      <Filters d={d} sev={sev} type={type} dir={dir} zone={zone} site={site} toggle={toggle} set={set} on={filtersOn} clear={clearAll} />

      {forbidden ? (
        <div className="panel"><div className="body"><Empty title="Your role cannot view detections" hint={<>This map needs permission to view alerts. The country-level traffic view is still available.</>} action={<button className="btn" onClick={() => nav('/map/traffic')}>Open country traffic view</button>} /></div></div>
      ) : (
        <div className="tm-grid">
          <section className={`tm-map panel ${q.isFetching && !q.isPending ? 'refreshing' : ''}`} aria-label="Map of suspicious activity">
            {q.isPending ? <div className="tm-skel"><Skel h={520} /><span className="dim">Loading detections…</span></div>
              : q.isError && !d ? <div style={{ padding: 16 }}><ErrorBox error={q.error} onRetry={() => void q.refetch()} what="the map" /></div>
              : d ? <>
                {q.isError && <div className="note warn" style={{ margin: 8 }}>Showing the last successful result. Refresh failed: {q.error.message}</div>}
                <div className="tm-canvas">
                  <ThreatMap flows={layout.flows} nodes={layout.nodes} home={d.home} eastWest={layout.eastWest.length} focus={focus}
                    onFlow={pickFlow} onCountry={(c) => set({ [K.focus]: c === focus ? null : c, [K.sel]: null })} onHome={() => set({ [K.focus]: focus === EW_FOCUS ? null : EW_FOCUS, [K.sel]: null })}
                    height="clamp(340px, 62vh, 680px)" label="World map of suspicious network flows grouped by incident" />
                  {d.incidents.length === 0 && <MapEmpty d={d} filtersOn={filtersOn} clear={clearAll} />}
                  <Legend />
                </div>
                <MapFoot d={d} layoutUnplaced={layout.unplaced.length} focus={focus} setFocus={(f) => set({ [K.focus]: f || null, [K.sel]: null })} />
              </> : null}
          </section>
          <aside className="tm-side panel" aria-label="Incident details">
            {selected ? <Detail i={selected} close={() => set({ [K.sel]: null })} />
              : <IncidentList rows={inScope} loading={q.isPending} focus={focus} clearFocus={() => set({ [K.focus]: null })} shown={shown} more={() => setShown((n) => n + LIST_PAGE)} pick={(i) => set({ [K.sel]: i.key }, false)} total={d?.total ?? 0} truncated={!!d?.truncated} />}
          </aside>
        </div>
      )}
      {d && <details className="tm-method"><summary>How this map is built</summary><ul><li>{d.method.scope}</li><li>{d.method.grouping}</li><li>{d.method.location}</li>{d.home && <li>{d.home.basis}</li>}</ul></details>}
    </div>
  )
}

// ---------------------------------------------------------------- counters
function Counters({ d, loading, selectSev }: { d?: MapData; loading: boolean; selectSev: () => void }) {
  const c = d?.counters
  const items: { k: string; label: string; v?: number; tone?: string; hint: string; onClick?: () => void }[] = [
    { k: 'inc', label: 'Active incidents', v: c?.active_incidents, hint: 'Incidents seen in this time range that are not resolved or marked false positive' },
    { k: 'ast', label: 'Affected assets', v: c?.affected_assets, hint: 'Distinct internal addresses involved in an active incident' },
    { k: 'hi', label: 'High severity', v: c?.high_severity, tone: 'hot', hint: 'Active incidents rated high or critical. Click to filter.', onClick: selectSev },
    { k: 'ext', label: 'Suspicious external destinations', v: c?.external_destinations, hint: 'Distinct public addresses on the other end of an active incident' },
  ]
  return (
    <div className="tm-counters" role="group" aria-label="Summary for the selected time range">
      {items.map((i) => {
        const body = <><span className="v num">{loading ? <Skel w={48} h={24} /> : fmtCompact(i.v ?? 0)}</span><span className="l" title={i.hint}>{i.label}</span></>
        return i.onClick ? <button key={i.k} className={`tm-c ${i.tone ?? ''}`} onClick={i.onClick}>{body}</button> : <div key={i.k} className={`tm-c ${i.tone ?? ''}`}>{body}</div>
      })}
    </div>
  )
}

// ---------------------------------------------------------------- filters
function Filters({ d, sev, type, dir, zone, site, toggle, set, on, clear }: { d?: MapData; sev: string[]; type: string[]; dir: string; zone: string[]; site: string[]; toggle: (k: string, cur: string[], v: string) => void; set: (p: Record<string, string | string[] | null>) => void; on: boolean; clear: () => void }) {
  return (
    <div className="tm-filters" role="group" aria-label="Map filters">
      <div className="fg" role="group" aria-label="Severity">
        <span className="fl">Severity</span>
        <div className="chips">{SEV_FILTERS.map((v) => <button key={v} className={`chip sev-${v} ${sev.includes(v) ? 'on' : ''}`} aria-pressed={sev.includes(v)} onClick={() => toggle(K.sev, sev, v)}><i />{sevLabel(v)}</button>)}</div>
      </div>
      <div className="fg" role="group" aria-label="Direction">
        <span className="fl">Direction</span>
        <div className="seg"><button className={!dir ? 'on' : ''} onClick={() => set({ [K.dir]: null, [K.focus]: null, [K.sel]: null })} aria-pressed={!dir}>All</button>
          {DIR_OPTIONS.map((o) => <button key={o.id} className={dir === o.id ? 'on' : ''} title={o.hint} aria-pressed={dir === o.id} onClick={() => set({ [K.dir]: dir === o.id ? null : o.id, [K.focus]: null, [K.sel]: null })}>{o.id === 'inbound' ? <ArrowDownLeft size={12} /> : o.id === 'outbound' ? <ArrowUpRight size={12} /> : <Network size={12} />} {o.label}</button>)}</div>
      </div>
      {d && d.zones.length > 0 && <label className="fg"><span className="fl">Network segment</span><select className="select" value={zone[0] ?? ''} onChange={(e) => set({ [K.zone]: e.target.value || null, [K.focus]: null, [K.sel]: null })} aria-label="Network segment (firewall zone)"><option value="">All zones</option>{d.zones.map((z) => <option key={z.id} value={z.id}>{z.id} ({z.n})</option>)}</select></label>}
      {d && d.sites.length > 1 && <label className="fg"><span className="fl">Site</span><select className="select" value={site[0] ?? ''} onChange={(e) => set({ [K.site]: e.target.value || null, [K.focus]: null, [K.sel]: null })} aria-label="Site (firewall)"><option value="">All sites</option>{d.sites.map((z) => <option key={z.id} value={z.id}>{z.id} ({z.n})</option>)}</select></label>}
      <div className="fg types" role="group" aria-label="Detection type">
        <span className="fl">Detection type</span>
        <div className="chips">{(d?.types ?? []).map((t) => <button key={t.id} className={`chip ${type.includes(t.id) ? 'on' : ''}`} aria-pressed={type.includes(t.id)} disabled={!t.n && !type.includes(t.id)} onClick={() => toggle(K.type, type, t.id)}>{t.label}<b className="num">{fmtInt(t.n)}</b></button>)}
          {!d && <Skel w={320} h={24} />}</div>
      </div>
      {on && <button className="btn sm ghost" onClick={clear}><X size={12} /> Clear filters</button>}
    </div>
  )
}

// ---------------------------------------------------------------- map furniture
function Legend() {
  return (
    <div className="tm-legend" aria-label="Legend">
      <div><i className="ar" /> Arrow points to the receiving end</div>
      <div className="sevs">{(['critical', 'high', 'medium', 'low'] as const).map((s) => <span key={s}><i style={{ background: `var(--sev-${s})` }} />{sevLabel(s)}</span>)}</div>
      <div className="dim">Line width = incidents · locations are estimates</div>
    </div>
  )
}
function MapEmpty({ d, filtersOn, clear }: { d: MapData; filtersOn: boolean; clear: () => void }) {
  const down = (['ml', 'ti'] as const).filter((k) => !d.sources[k].available)
  return (
    <div className="tm-empty"><div className="card">
      <ShieldAlert size={22} className="dim" />
      <b>{filtersOn ? 'No incidents match these filters' : 'No suspicious activity in this time range'}</b>
      <div className="muted">{filtersOn ? 'Widen the filters or the time range.' : 'Nothing was detected above the configured thresholds. That is not a guarantee that nothing happened.'}</div>
      {down.length > 0 && <div className="note warn">{down.map((k) => `${k === 'ml' ? 'Behavioural detections' : 'Threat intelligence'}: ${d.sources[k].reason}`).join(' ')}</div>}
      {filtersOn && <button className="btn sm" onClick={clear}>Clear filters</button>}
    </div></div>
  )
}
function MapFoot({ d, layoutUnplaced, focus, setFocus }: { d: MapData; layoutUnplaced: number; focus: string; setFocus: (f: string) => void }) {
  const down = (['ml', 'ti'] as const).filter((k) => !d.sources[k].available)
  return (
    <div className="tm-foot">
      {layoutUnplaced > 0 && <button className={`link ${focus === UNPLACED_FOCUS ? 'on' : ''}`} onClick={() => setFocus(focus === UNPLACED_FOCUS ? '' : UNPLACED_FOCUS)} title="The firewall did not record a country for the external address, or the incident has no external end"><MapPinOff size={13} /> {fmtInt(layoutUnplaced)} not drawn: location unknown</button>}
      {!d.home && d.incidents.length > 0 && <span className="dim">The firewall recorded no location for inbound destinations, so the internal network cannot be anchored on the map. Incidents are listed.</span>}
      {down.map((k) => <span key={k} className="dim" title={d.sources[k].reason}>{k === 'ml' ? 'Behavioural detections' : 'Threat intelligence'} unavailable</span>)}
      <span className="grow" />
      {d.truncated && <span className="dim">Showing the {fmtInt(d.incidents.length)} highest-severity of {fmtInt(d.total)} incidents</span>}
    </div>
  )
}

// ---------------------------------------------------------------- incident list (side panel, default)
function IncidentList({ rows, loading, focus, clearFocus, shown, more, pick, total, truncated }: { rows: MapIncident[]; loading: boolean; focus: string; clearFocus: () => void; shown: number; more: () => void; pick: (i: MapIncident) => void; total: number; truncated: boolean }) {
  const now = useNowSec()
  const title = !focus ? 'Incidents' : focus === EW_FOCUS ? 'East-west incidents' : focus === UNPLACED_FOCUS ? 'Incidents not drawn on the map' : `Incidents · ${focus.includes('|') ? `${DIR_WORD[focus.split('|')[0]]} ${focus.split('|')[1]}` : focus}`
  return (
    <>
      <header className="tm-sh"><div><h3>{title}</h3><div className="sub">{loading ? 'Loading…' : `${fmtInt(rows.length)}${!focus && truncated ? ` of ${fmtInt(total)}` : ''} · highest severity first`}</div></div><div className="grow" />{focus && <button className="btn sm ghost" onClick={clearFocus}><X size={12} /> Show all</button>}</header>
      <div className="tm-list">
        {loading ? Array.from({ length: 6 }, (_, i) => <div key={i} className="tm-row"><Skel h={36} /></div>)
          : rows.length === 0 ? <Empty title="No incidents to list" hint={focus ? 'Nothing matches this map selection.' : 'Select a path or marker on the map, or adjust the filters.'} />
          : rows.slice(0, shown).map((i) => (
            <button key={i.key} className={`tm-row sev-${i.severity}`} onClick={() => pick(i)}>
              <span className="bar" />
              <span className="main">
                <span className="t trunc">{i.type_labels.join(' · ')}</span>
                <span className="r trunc">{i.asset ?? 'Unknown asset'} {dirArrow(i.direction)} {peerText(i)}</span>
              </span>
              <span className="meta"><SevBadge s={i.severity} /><span className="dim">{fmtAge(now - i.last_seen)}</span></span>
              <ChevronRight size={14} className="dim" />
            </button>))}
        {rows.length > shown && <button className="btn sm" style={{ margin: 8 }} onClick={more}>Show {Math.min(LIST_PAGE, rows.length - shown)} more</button>}
      </div>
    </>
  )
}
const dirArrow = (d: string) => (d === 'inbound' ? '←' : d === 'outbound' ? '→' : d === 'east_west' ? '↔' : '–')
const peerText = (i: MapIncident) => i.peer ?? (i.direction === 'east_west' ? 'internal peer' : 'unknown peer')

// ---------------------------------------------------------------- detail panel
function Detail({ i, close }: { i: MapIncident; close: () => void }) {
  const nav = useNavigate()
  const dur = i.last_seen - i.first_seen
  // Behavioural incidents carry no confidence on the list; the existing assessment states it with its reason, so it is read from there.
  const asm = useApi<{ available: boolean; assessment?: { confidence: { level: 'low' | 'medium' | 'high'; reason: string }; outcome: { label: string } } }>('/api/v4/ml/incident', { id: i.id }, { enabled: i.source === 'ml' && /^[A-Za-z0-9_-]{6,64}$/.test(i.id), stale: 60_000 })
  const a = asm.data?.data.available ? asm.data.data.assessment : undefined
  const conf = i.confidence.level ? { level: i.confidence.level, why: i.confidence.basis } : a ? { level: a.confidence.level, why: a.confidence.reason } : null
  const peerP = i.direction === 'inbound' ? i.src : i.direction === 'outbound' ? i.dst : null
  return (
    <>
      <header className="tm-sh"><div className="grow" style={{ minWidth: 0 }}><h3>{i.type_labels.join(' · ')}</h3><div className="sub">{i.source === 'ml' ? 'Behavioural / rule detection' : 'Threat-intelligence finding'} · {DIR_WORD[i.direction]}</div></div><button className="btn sm icon ghost" onClick={close} aria-label="Back to incident list"><X size={15} /></button></header>
      <div className="tm-detail">
        <div className="gauges">
          <Gauge label="Severity" value={sevLabel(i.severity)} steps={['low', 'medium', 'high', 'critical'].indexOf(i.severity) + 1} of={4} tone={i.severity} />
          <Gauge label="Confidence" value={conf ? confLabel(conf.level) : asm.isPending && i.source === 'ml' ? 'Loading…' : 'Not rated'} steps={conf ? ['low', 'medium', 'high'].indexOf(conf.level) + 1 : 0} of={3} tone="conf" hint={conf?.why ?? 'This detection type does not carry a confidence rating.'} />
        </div>
        {i.risk != null && <div className="dim" style={{ marginTop: -4 }} title="0-100 ranking score, not a probability">Risk score {i.risk}</div>}
        <Sect title="Why it was flagged"><p className="why">{i.reason}</p>{conf && <p className="dim">{conf.why}</p>}{a && <p className="dim">Assessed outcome: {a.outcome.label}</p>}</Sect>
        <Sect title="Source → destination">
          <div className="route">
            <End role="Source" ip={i.src_ip} place={i.src} />
            <span className="arrow" aria-label={DIR_WORD[i.direction]}>{i.direction === 'east_west' ? '↔' : '→'}</span>
            <End role="Destination" ip={i.dst_ip} place={i.dst} />
          </div>
          {peerP && peerP.kind !== 'internal' && <p className="dim est">{peerP.certainty === 'estimated' ? 'The country is the firewall\'s GeoIP estimate for the external address. It does not show who operates it or where they are.' : 'The firewall did not record a location for the external address, so none is shown.'}</p>}
        </Sect>
        <Sect title="Affected asset">
          <div className="kv"><span>Address</span><span>{i.asset ? <Ent type="ip" value={i.asset} /> : <span className="dim">Not available</span>}{i.asset_label && <span className="dim"> · {i.asset_label}</span>}</span></div>
          <div className="kv"><span>Network segment</span><span>{i.zone ?? <span className="dim">Not recorded</span>}</span></div>
          {i.site && <div className="kv"><span>Site / firewall</span><span>{i.site}</span></div>}
        </Sect>
        <Sect title="Timing">
          <div className="kv"><span>First seen</span><span className="num" title={fmtFull(i.first_seen)}>{fmtTime(i.first_seen)}</span></div>
          <div className="kv"><span>Last seen</span><span className="num" title={fmtFull(i.last_seen)}>{fmtTime(i.last_seen)}</span></div>
          <div className="kv"><span>Active for</span><span className="num">{dur > 0 ? fmtDur(dur) : 'a single observation window'}</span></div>
          <div className="kv"><span>Observations</span><span className="num">{fmtInt(i.events)}</span></div>
          <div className="kv"><span>Status</span><span>{STATUS_WORD[i.status] ?? i.status}</span></div>
        </Sect>
        <div className="actions">
          <button className="btn primary" onClick={() => nav(i.link)}><ShieldAlert size={14} /> Open investigation</button>
          {i.peer && <button className="btn" onClick={() => nav(`/ip/${encodeURIComponent(i.peer!)}`)}>IP intelligence</button>}
        </div>
      </div>
    </>
  )
}
const Sect = ({ title, children }: { title: string; children: React.ReactNode }) => <section className="sect"><h4>{title}</h4>{children}</section>
function End({ role, ip, place }: { role: string; ip: string | null; place: Place }) {
  return (
    <div className="end"><span className="dim">{role}</span>{ip ? <Ent type="ip" value={ip} /> : <span className="dim">Not recorded</span>}
      <span className={`loc ${place.certainty}`} title={place.certainty === 'estimated' ? 'Firewall GeoIP estimate; not attribution' : place.certainty === 'unknown' ? 'No location recorded' : 'Private address space'}>{placeLabel(place)}</span></div>
  )
}
function Gauge({ label, value, steps, of, tone, hint }: { label: string; value: string; steps: number; of: number; tone: string; hint?: string }) {
  return (
    <div className="gauge" title={hint}>
      <span className="dim">{label}</span>
      <div className="meter" role="img" aria-label={`${label}: ${value}`}>{Array.from({ length: of }, (_, k) => <i key={k} className={k < steps ? `on ${tone}` : ''} />)}</div>
      <b className={steps ? '' : 'dim'}>{value}</b>
    </div>
  )
}
