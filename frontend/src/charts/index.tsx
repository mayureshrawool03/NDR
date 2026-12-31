import { useEffect, useState } from 'react'
import { feature } from 'topojson-client'
import { EChart, echarts, TOOLTIP, type Theme } from './EChart'
import { fmtAxis, fmtBytes, fmtCompact, fmtInt, fmtFull } from '@/lib/format'

// ---------------------------------------------------------------- time series
export interface SeriesDef { key: string; name: string; color: (t: Theme) => string; type?: 'bar' | 'line'; stack?: string; yFmt?: 'int' | 'bytes' }
export function TimeChart({ points, series, interval, from, to, onBucket, height = 240, yFmt = 'int', legend = true, label }: {
  points: Record<string, number>[]; series: SeriesDef[]; interval: number; from: number; to: number; onBucket?: (t: number) => void; height?: number; yFmt?: 'int' | 'bytes'; legend?: boolean; label: string
}) {
  const span = to - from
  const fmtY = (v: number) => (yFmt === 'bytes' ? fmtBytes(v, 0) : fmtCompact(v))
  const build = (t: Theme) => ({
    animation: false, color: series.map((s) => s.color(t)),
    grid: { left: 8, right: 14, top: legend && series.length > 1 ? 30 : 10, bottom: 4, containLabel: true },
    legend: legend && series.length > 1 ? { top: 0, left: 0, icon: 'roundRect', itemWidth: 10, itemHeight: 10, textStyle: { color: t.text2, fontSize: 12 } } : { show: false },
    tooltip: { ...TOOLTIP(t), trigger: 'axis', axisPointer: { type: 'line', lineStyle: { color: t.lineStrong } },
      formatter: (ps: any[]) => `<div style="color:${t.text2};margin-bottom:4px">${fmtFull(ps[0].value[0] / 1000)}<span style="color:${t.text3}"> · bucket ${interval >= 3600 ? interval / 3600 + ' h' : interval >= 60 ? interval / 60 + ' min' : interval + ' s'}</span></div>` +
        ps.map((p) => `<div style="display:flex;gap:14px;justify-content:space-between"><span>${p.marker}${p.seriesName}</span><b>${yFmt === 'bytes' ? fmtBytes(p.value[1]) : fmtInt(p.value[1])}</b></div>`).join('') },
    xAxis: { type: 'time', min: from * 1000, max: to * 1000, axisLine: { lineStyle: { color: t.lineStrong } }, axisTick: { show: false }, axisLabel: { color: t.text3, fontSize: 11, hideOverlap: true, formatter: (v: number) => fmtAxis(v, span) }, splitLine: { show: false } },
    yAxis: { type: 'value', axisLabel: { color: t.text3, fontSize: 11, formatter: fmtY }, splitLine: { lineStyle: { color: t.line } }, axisLine: { show: false } },
    series: series.map((s, i) => ({
      name: s.name, type: s.type ?? 'bar', stack: s.stack, symbol: 'none', barMaxWidth: 22, barCategoryGap: '12%',
      itemStyle: s.type === 'line' ? undefined : { borderRadius: [2, 2, 0, 0], borderColor: t.surface, borderWidth: s.stack ? 1 : 0 },
      lineStyle: { width: 2 }, emphasis: { focus: 'none' }, color: series[i].color(t),
      data: points.map((p) => [p.t * 1000, p[s.key] ?? 0]),
    })),
  })
  return <EChart build={build} height={height} deps={[points, series.map((s) => s.key).join(), interval, from, to]} ariaLabel={label}
    onClick={onBucket ? (p) => { const v = p?.value?.[0]; if (v) onBucket(Math.floor(v / 1000)) } : undefined} />
}

// ---------------------------------------------------------------- donut
export function Donut({ data, onSelect, height = 200, label, center }: { data: { name: string; value: number; color?: string }[]; onSelect?: (name: string) => void; height?: number; label: string; center?: string }) {
  const build = (t: Theme) => ({
    animation: false, color: t.cat,
    tooltip: { ...TOOLTIP(t), trigger: 'item', formatter: (p: any) => `${p.marker}${p.name}<br/><b>${fmtInt(p.value)}</b> · ${p.percent.toFixed(1)}%` },
    legend: { orient: 'vertical', right: 0, top: 'middle', icon: 'roundRect', itemWidth: 10, itemHeight: 10, textStyle: { color: t.text2, fontSize: 12 }, formatter: (n: string) => (n.length > 22 ? n.slice(0, 21) + '…' : n) },
    title: center ? { text: center, left: '28%', top: 'center', textAlign: 'center', textVerticalAlign: 'middle', textStyle: { color: t.text2, fontSize: 12, fontWeight: 500 } } : undefined,
    series: [{ type: 'pie', radius: ['52%', '78%'], center: ['30%', '50%'], avoidLabelOverlap: true, label: { show: false }, itemStyle: { borderColor: t.surface, borderWidth: 2 }, data: data.map((d) => ({ ...d, itemStyle: d.color ? { color: d.color } : undefined })) }],
  })
  return <EChart build={build} height={height} deps={[data]} ariaLabel={label} onClick={onSelect ? (p) => p.name && onSelect(p.name) : undefined} />
}

// ---------------------------------------------------------------- world map
let mapReady: Promise<void> | null = null
export function loadWorld(): Promise<void> {
  mapReady ??= fetch('/geo/countries-50m.json').then((r) => { if (!r.ok) throw new Error(`Map data not found (${r.status})`); return r.json() }).then((topo) => {
    const fc = feature(topo, topo.objects.countries) as unknown as GeoJSON.FeatureCollection
    // Rings that cross the antimeridian (Russia, Fiji, ...) otherwise draw a flat stripe across the whole map: unwrap them past +180.
    const unwrap = (ring: number[][]) => { if (ring.some((pt, i) => i > 0 && Math.abs(pt[0] - ring[i - 1][0]) > 180)) ring.forEach((pt) => { if (pt[0] < 0) pt[0] += 360 }) }
    for (const f of fc.features) {
      const g = f.geometry as GeoJSON.Polygon | GeoJSON.MultiPolygon | null
      if (g?.type === 'Polygon') g.coordinates.forEach(unwrap)
      else if (g?.type === 'MultiPolygon') g.coordinates.forEach((poly) => poly.forEach(unwrap))
    }
    echarts.registerMap('world', fc as never)
  }).catch((e) => { mapReady = null; throw e })
  return mapReady
}
export interface MapCountry { key: string; value: number; label: string; tip: string }
export interface MapArc { from: [number, number]; to: [number, number]; value: number; threat: boolean; tip: string }
export function WorldMap({ countries, arcs, hue, onCountry, height = 480, selected, label }: { countries: MapCountry[]; arcs: MapArc[]; hue: 'traffic' | 'threat'; onCountry?: (key: string) => void; height?: number; selected?: string; label: string }) {
  const [ready, setReady] = useState(false); const [err, setErr] = useState<string | null>(null)
  useEffect(() => { loadWorld().then(() => setReady(true), (e) => setErr(e.message)) }, [])
  if (err) return <div className="errbox"><b>The map could not be loaded</b><div className="m">{err}</div></div>
  if (!ready) return <div className="skel" style={{ height }} />
  const max = Math.max(1, ...countries.map((c) => Math.log10(1 + c.value)))
  const build = (t: Theme) => {
    const hot = hue === 'threat' ? t.sev.critical : t.accent
    return {
      animation: false,
      tooltip: { ...TOOLTIP(t), trigger: 'item', formatter: (p: any) => p.data?.tip ?? (p.seriesType === 'lines' ? p.data.tip : p.name) },
      visualMap: { show: false, min: 0, max, seriesIndex: 0, inRange: { color: [t.s3, hue === 'threat' ? '#7d2a2e' : '#2b5a8f', hot] } },
      geo: { map: 'world', roam: true, zoom: 1.15, scaleLimit: { min: 1, max: 14 }, top: 8, bottom: 8, itemStyle: { areaColor: t.s3, borderColor: t.bg, borderWidth: 0.5 }, label: { show: false }, emphasis: { label: { show: true, color: t.text, fontSize: 12, fontWeight: 600 }, itemStyle: { areaColor: t.lineStrong, borderColor: t.text, borderWidth: 1 } }, select: { disabled: true } },
      series: [
        { type: 'map', geoIndex: 0, data: countries.map((c) => ({ name: c.key, value: Math.log10(1 + c.value), tip: c.tip, itemStyle: selected === c.key ? { borderColor: t.text, borderWidth: 1.5 } : undefined })) },
        { type: 'lines', coordinateSystem: 'geo', zlevel: 2, silent: false, blendMode: 'normal', symbol: ['none', 'arrow'], symbolSize: 6,
          data: arcs.map((a) => ({ coords: [a.from, a.to], tip: a.tip, lineStyle: { color: a.threat ? t.sev.critical : t.accent, opacity: a.threat ? 0.9 : 0.5, width: Math.min(4, 0.8 + Math.log10(1 + a.value) * 0.6), curveness: 0.22 } })), effect: { show: false } },
      ],
    }
  }
  return <EChart build={build} height={height} deps={[countries, arcs, hue, selected]} ariaLabel={label} onClick={onCountry ? (p) => p.seriesType === 'map' && p.name && onCountry(p.name) : undefined} />
}

// ---------------------------------------------------------------- sankey
export function Sankey({ rows, dims, onNode, height, metric }: { rows: { keys: string[]; events: number; bytes: number }[]; dims: string[]; onNode?: (dim: number, name: string) => void; height?: number; metric: 'events' | 'bytes' }) {
  const fmtV = (v: number) => (metric === 'bytes' ? fmtBytes(v) : fmtInt(v))
  const label = (id: string) => id.slice(id.indexOf(' ') + 1)
  const layout = (() => {
    const per = new Map<number, Map<string, number>>(); const total = new Map<number, number>()
    for (const r of rows) { const v = metric === 'bytes' ? r.bytes : r.events; if (!v) continue; r.keys.forEach((k, i) => { const m = per.get(i) ?? new Map(); m.set(k, (m.get(k) ?? 0) + v); per.set(i, m); total.set(i, (total.get(i) ?? 0) + v) }) }
    const maxNodes = Math.max(1, ...[...per.values()].map((m) => m.size))
    return { per, total, h: height ?? Math.min(1500, Math.max(560, maxNodes * 19 + 60, (typeof window === 'undefined' ? 0 : window.innerHeight - 300))) }
  })()
  const build = (t: Theme) => {
    const nodes = new Map<string, { name: string; depth: number; value?: number; itemStyle: { color: string } }>()
    const links = new Map<string, { source: string; target: string; value: number }>()
    for (const r of rows) {
      const v = metric === 'bytes' ? r.bytes : r.events
      if (!v) continue
      r.keys.forEach((k, i) => { const id = `${i} ${k}`; if (!nodes.has(id)) nodes.set(id, { name: id, depth: i, itemStyle: { color: t.cat[i % t.cat.length] } }) })
      for (let i = 0; i < r.keys.length - 1; i++) {
        const s = `${i} ${r.keys[i]}`, d = `${i + 1} ${r.keys[i + 1]}`, id = s + '>' + d
        const cur = links.get(id); if (cur) cur.value += v; else links.set(id, { source: s, target: d, value: v })
      }
    }
    // Label only the nodes that have room (largest first per column); the rest stay available through the tooltip.
    const slots = Math.max(6, Math.floor((layout.h - 40) / 17)); const hidden = new Set<string>()
    layout.per.forEach((m, i) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(slots).forEach(([k]) => hidden.add(`${i} ${k}`)))
    const tipOf = (id: string) => { const [d, ...rest] = id.split(' '); const dep = Number(d); const val = layout.per.get(dep)?.get(rest.join(' ')) ?? 0; const tot = layout.total.get(dep) || 1; return `<b>${rest.join(' ')}</b><br/>${dims[dep] ?? ''}<br/>${fmtV(val)} · ${((val / tot) * 100).toFixed(1)}% of this column` }
    return {
      animation: false,
      tooltip: { ...TOOLTIP(t), trigger: 'item', formatter: (p: any) => (p.dataType === 'edge' ? `${label(p.data.source)} → ${label(p.data.target)}<br/><b>${fmtV(p.value)}</b>` : tipOf(p.name)) },
      series: [{ type: 'sankey', left: 8, right: 230, top: 26, bottom: 8, nodeWidth: 14, nodeGap: 12, nodeAlign: 'justify', draggable: false, emphasis: { focus: 'adjacency' }, lineStyle: { color: 'gradient', opacity: 0.32, curveness: 0.5 },
        label: { color: t.text, fontSize: 11.5, formatter: (p: any) => { if (hidden.has(p.name)) return ''; const n = label(p.name); const val = layout.per.get(p.data.depth)?.get(n) ?? 0; return `${n.length > 30 ? n.slice(0, 29) + '…' : n}  {v|${fmtCompactV(val, metric)}}` }, rich: { v: { color: t.text3, fontSize: 10.5 } } },
        data: [...nodes.values()], links: [...links.values()] }],
      graphic: dims.map((d, i) => ({ type: 'text', left: `${8 + (i / Math.max(1, dims.length - 1)) * 70}%`, top: 2, style: { text: d.toUpperCase(), fill: t.text3, fontSize: 10.5, fontWeight: 600 } })),
    }
  }
  return <EChart build={build} height={layout.h} deps={[rows, dims, metric]} ariaLabel="Connection flow diagram" onClick={onNode ? (p) => { if (p.dataType === 'node') { const id = String(p.name); const i = id.indexOf(' '); onNode(Number(id.slice(0, i)), id.slice(i + 1)) } } : undefined} />
}
const fmtCompactV = (v: number, metric: 'events' | 'bytes') => (metric === 'bytes' ? fmtBytes(v, 0) : fmtCompact(v))

// ---------------------------------------------------------------- relationship graph
export interface GNode { id: string; type: string; value: string; label: string }
export interface GEdge { source: string; target: string; rel: string; events: number; bytes: number; denied: number; kind: string }
const TYPES = ['ip', 'port', 'application', 'rule', 'threat', 'country']
export function RelGraph({ nodes, edges, center, onNode, height = 520 }: { nodes: GNode[]; edges: GEdge[]; center: string; onNode: (n: GNode) => void; height?: number }) {
  const build = (t: Theme) => {
    const col: Record<string, string> = { ip: t.cat[0], port: t.cat[3], application: t.cat[2], rule: t.cat[6], threat: t.sev.critical, country: t.cat[4] }
    const deg = new Map<string, number>(); for (const e of edges) { deg.set(e.source, (deg.get(e.source) ?? 0) + e.events); deg.set(e.target, (deg.get(e.target) ?? 0) + e.events) }
    return {
      animation: false,
      tooltip: { ...TOOLTIP(t), formatter: (p: any) => p.dataType === 'edge' ? `${p.data.rel}<br/><b>${fmtInt(p.data.events)}</b> events${p.data.bytes ? ` · ${fmtBytes(p.data.bytes)}` : ''}${p.data.denied ? ` · ${fmtInt(p.data.denied)} denied` : ''}<br/><span style="color:${t.text3}">${p.data.kind} logs</span>` : `${p.data.type}: ${p.data.value}` },
      legend: { top: 0, left: 0, icon: 'circle', itemWidth: 9, itemHeight: 9, textStyle: { color: t.text2, fontSize: 12 }, data: TYPES.filter((x) => nodes.some((n) => n.type === x)) },
      series: [{ type: 'graph', layout: 'force', roam: true, draggable: true, force: { repulsion: 420, edgeLength: [70, 170], gravity: 0.08 }, categories: TYPES.map((n) => ({ name: n, itemStyle: { color: col[n] } })),
        label: { show: true, position: 'right', color: t.text2, fontSize: 11, formatter: (p: any) => (p.data.value.length > 24 ? p.data.value.slice(0, 23) + '…' : p.data.value) },
        edgeSymbol: ['none', 'arrow'], edgeSymbolSize: 6, lineStyle: { color: t.lineStrong, opacity: 0.8 }, emphasis: { focus: 'adjacency', lineStyle: { width: 2.5 } },
        data: nodes.map((n) => ({ ...n, name: n.id, category: Math.max(0, TYPES.indexOf(n.type)), symbolSize: n.id === center ? 30 : 11 + Math.min(14, Math.log10(1 + (deg.get(n.id) ?? 0)) * 3), itemStyle: n.id === center ? { borderColor: t.text, borderWidth: 2 } : undefined })),
        edges: edges.map((e) => ({ ...e, lineStyle: { width: 0.8 + Math.min(3.5, Math.log10(1 + e.events) * 0.7), color: e.denied > e.events / 2 ? t.sev.medium : e.kind === 'threat' ? t.sev.critical : t.lineStrong } })) }],
    }
  }
  return <EChart build={build} height={height} deps={[nodes, edges, center]} ariaLabel="Relationship graph" onClick={(p) => { if (p.dataType === 'node') onNode(p.data as GNode) }} />
}
