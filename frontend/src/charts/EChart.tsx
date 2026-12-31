import { useEffect, useRef } from 'react'
import * as echarts from 'echarts/core'
import { BarChart, LineChart, PieChart, SankeyChart, GraphChart, MapChart, LinesChart, ScatterChart, EffectScatterChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent, GeoComponent, VisualMapComponent, MarkLineComponent, MarkAreaComponent, DatasetComponent, AxisPointerComponent, DataZoomComponent, TitleComponent, GraphicComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
echarts.use([BarChart, LineChart, PieChart, SankeyChart, GraphChart, MapChart, LinesChart, ScatterChart, EffectScatterChart, GridComponent, TooltipComponent, LegendComponent, GeoComponent, VisualMapComponent, MarkLineComponent, MarkAreaComponent, DatasetComponent, AxisPointerComponent, DataZoomComponent, TitleComponent, GraphicComponent, CanvasRenderer])
export { echarts }

const css = (n: string) => getComputedStyle(document.documentElement).getPropertyValue(n).trim()
export const theme = () => ({
  text: css('--text'), text2: css('--text-2'), text3: css('--text-3'), line: css('--line'), lineStrong: css('--line-strong'), surface: css('--s1'), s2: css('--s2'), s3: css('--s3'), bg: css('--bg'),
  accent: css('--accent'), allow: css('--allow'), deny: css('--deny'),
  cat: ['--c1', '--c2', '--c3', '--c4', '--c5', '--c6', '--c7', '--c8'].map(css),
  sev: { critical: css('--sev-critical'), high: css('--sev-high'), medium: css('--sev-medium'), low: css('--sev-low'), informational: css('--sev-info') } as Record<string, string>,
})
export type Theme = ReturnType<typeof theme>
export const TOOLTIP = (t: Theme) => ({ backgroundColor: t.surface, borderColor: t.lineStrong, borderWidth: 1, textStyle: { color: t.text, fontSize: 12 }, extraCssText: 'box-shadow:0 8px 24px rgba(0,0,0,.35);border-radius:6px;', confine: true })

/** Wraps an ECharts instance: rebuilds the option when the theme changes, resizes with its container, forwards click events. */
export function EChart({ build, height = 260, onClick, deps, ariaLabel }: { build: (t: Theme) => echarts.EChartsCoreOption; height?: number | string; onClick?: (p: any) => void; deps: unknown[]; ariaLabel?: string }) {
  const el = useRef<HTMLDivElement>(null)
  const inst = useRef<echarts.ECharts | null>(null)
  const clickRef = useRef(onClick); clickRef.current = onClick
  const buildRef = useRef(build); buildRef.current = build
  useEffect(() => {
    const c = echarts.init(el.current!, undefined, { renderer: 'canvas' })
    inst.current = c
    c.on('click', (p) => clickRef.current?.(p))
    const ro = new ResizeObserver(() => c.resize()); ro.observe(el.current!)
    const mo = new MutationObserver(() => c.setOption(buildRef.current(theme()), true)); mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
    return () => { ro.disconnect(); mo.disconnect(); c.dispose(); inst.current = null }
  }, [])
  useEffect(() => { inst.current?.setOption(buildRef.current(theme()), true) }, deps) // eslint-disable-line react-hooks/exhaustive-deps
  return <div ref={el} style={{ width: '100%', height }} role="img" aria-label={ariaLabel} />
}
