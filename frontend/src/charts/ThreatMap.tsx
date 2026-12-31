import { useEffect, useState } from 'react'
import { EChart, TOOLTIP, type Theme } from './EChart'
import { loadWorld } from './index'
import { mixHex, SEV_RANK, type Flow, type Node } from '@/lib/threatmap'
import { fmtInt } from '@/lib/format'

const reduced = () => typeof window !== 'undefined' && !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches

/**
 * Threat investigation map. Colour = severity, arrowhead = traffic direction (it points at the receiving end), width = number of incidents.
 * Only high and critical flows carry a moving marker, and none move when the user prefers reduced motion.
 * Selecting a flow dims the rest instead of redrawing, so the analyst keeps their place.
 */
export function ThreatMap({ flows, nodes, home, eastWest, focus, onFlow, onCountry, onHome, height, label }: {
  flows: Flow[]; nodes: Node[]; home: { name: string; lonlat: [number, number] } | null; eastWest: number
  focus: string; onFlow: (id: string) => void; onCountry: (name: string) => void; onHome: () => void; height: number | string; label: string
}) {
  const [ready, setReady] = useState(false); const [err, setErr] = useState<string | null>(null)
  useEffect(() => { loadWorld().then(() => setReady(true), (e) => setErr(e.message)) }, [])
  if (err) return <div className="errbox"><b>The map could not be loaded</b><div className="m">{err}</div></div>
  if (!ready) return <div className="skel" style={{ height }} />
  const motion = !reduced()
  const sel = (f: Flow) => !focus || focus === f.id || focus === f.country
  const anyFocus = !!focus && flows.some(sel)

  const build = (t: Theme) => {
    const sevColor = (s: string) => t.sev[s] ?? t.sev.informational
    const width = (n: number) => Math.min(5, 1.1 + Math.log2(1 + n) * 0.7)
    const lineOf = (f: Flow) => {
      const from = f.dir === 'inbound' ? f.lonlat : home!.lonlat, to = f.dir === 'inbound' ? home!.lonlat : f.lonlat
      const on = !anyFocus || sel(f)
      return { id: f.id, coords: [from, to], lineStyle: { color: sevColor(f.sev), width: width(f.incidents.length) + (anyFocus && on ? 1 : 0), opacity: on ? 0.85 : 0.14, curveness: f.dir === 'inbound' ? 0.22 : -0.22 },
        tip: `<b>${f.dir === 'inbound' ? 'Inbound' : 'Outbound'}</b> · ${f.dir === 'inbound' ? `${f.country} (estimated) → internal network` : `internal network → ${f.country} (estimated)`}<br/>${fmtInt(f.incidents.length)} incident${f.incidents.length === 1 ? '' : 's'} · worst severity <b style="color:${sevColor(f.sev)}">${f.sev}</b><br/>${fmtInt(f.assets)} internal asset${f.assets === 1 ? '' : 's'} · ${fmtInt(f.peers)} external address${f.peers === 1 ? '' : 'es'}<br/><span style="opacity:.7">Country is the firewall's GeoIP estimate, not attribution. Click to inspect.</span>` }
    }
    const series: any[] = [
      { type: 'lines', coordinateSystem: 'geo', zlevel: 2, symbol: ['none', 'arrow'], symbolSize: 8, data: home ? flows.map(lineOf) : [], emphasis: { lineStyle: { opacity: 1 } } },
    ]
    if (home && motion) {
      const hot = flows.filter((f) => SEV_RANK[f.sev] >= 4 && (!anyFocus || sel(f)))
      if (hot.length) series.push({ type: 'lines', coordinateSystem: 'geo', zlevel: 3, silent: true, data: hot.map((f) => ({ coords: f.dir === 'inbound' ? [f.lonlat, home.lonlat] : [home.lonlat, f.lonlat], lineStyle: { curveness: f.dir === 'inbound' ? 0.22 : -0.22 } })),
        effect: { show: true, period: 7, trailLength: 0.12, symbol: 'circle', symbolSize: 3.5, color: t.text }, lineStyle: { width: 0, opacity: 0 } })
    }
    series.push({ type: 'scatter', coordinateSystem: 'geo', zlevel: 4, data: nodes.map((n) => ({ name: n.country, value: [...n.lonlat, n.incidents], symbolSize: 7 + Math.min(11, Math.log2(1 + n.incidents) * 3), itemStyle: { color: sevColor(n.sev), borderColor: t.bg, borderWidth: 1.5, opacity: !anyFocus || focus === n.country || flows.some((f) => f.country === n.country && sel(f)) ? 1 : 0.3 }, tip: `<b>${n.country}</b> (estimated location)<br/>${fmtInt(n.incidents)} incident${n.incidents === 1 ? '' : 's'} with an external address here` })) })
    if (home) {
      series.push({ type: eastWest && motion ? 'effectScatter' : 'scatter', coordinateSystem: 'geo', zlevel: 5, ...(eastWest && motion ? { rippleEffect: { period: 5, scale: 3, brushType: 'stroke' } } : {}),
        data: [{ name: 'home', value: home.lonlat, symbol: 'diamond', symbolSize: 15, itemStyle: { color: t.accent, borderColor: t.text, borderWidth: 1.5 },
          label: { show: true, position: 'bottom', distance: 8, color: t.text, fontSize: 11.5, fontWeight: 600, formatter: eastWest ? `Internal network · ${fmtInt(eastWest)} east-west` : 'Internal network', textBorderColor: t.bg, textBorderWidth: 3 },
          tip: `<b>Internal network</b><br/>Drawn near ${home.name} for orientation only. It is not a site coordinate.${eastWest ? `<br/>${fmtInt(eastWest)} east-west incident${eastWest === 1 ? '' : 's'} stay inside the network. Click to list them.` : ''}` }] })
    }
    return {
      animation: false,
      tooltip: { ...TOOLTIP(t), trigger: 'item', formatter: (p: any) => p.data?.tip ?? '' },
      geo: { map: 'world', roam: true, zoom: 1.25, center: [60, 22], scaleLimit: { min: 1, max: 12 }, top: 6, bottom: 6, silent: false,
        itemStyle: { areaColor: mixHex(t.s3, t.bg, 0.25), borderColor: t.bg, borderWidth: 0.5 }, label: { show: false }, emphasis: { disabled: true }, select: { disabled: true },
        regions: nodes.map((n) => ({ name: n.country, itemStyle: { areaColor: mixHex(t.s3, sevColor(n.sev), 0.28) } })) },
      series,
    }
  }
  const click = (p: any) => {
    if (p.seriesType === 'lines' && p.data?.id) onFlow(p.data.id)
    else if (p.seriesType === 'scatter' && p.name === 'home') onHome()
    else if (p.seriesType === 'effectScatter') onHome()
    else if (p.seriesType === 'scatter' && p.name) onCountry(p.name)
  }
  return <EChart build={build} height={height} deps={[flows, nodes, home, eastWest, focus]} ariaLabel={label} onClick={click} />
}
