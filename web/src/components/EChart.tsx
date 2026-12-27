import { LineChart, PieChart } from 'echarts/charts'
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components'
import * as echarts from 'echarts/core'
import type { EChartsCoreOption } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { useEffect, useRef } from 'react'
import { cssVar, useTheme } from '../lib/theme'

echarts.use([LineChart, PieChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer])

export interface ChartInk {
  text: string
  muted: string
  line: string
  surface: string
  elevated: string
  mono: string
  color: (cssVariable: string) => string
  /** 面积图的竖直渐变，自上而下淡出 */
  fade: (cssVariable: string, from: number) => object
}

/** 设计变量均为 #rrggbb，追加两位十六进制透明度 */
export const alpha = (hex: string, a: number) =>
  hex +
  Math.round(a * 255)
    .toString(16)
    .padStart(2, '0')

function ink(): ChartInk {
  return {
    text: cssVar('--text-primary'),
    muted: cssVar('--text-secondary'),
    line: cssVar('--border-subtle'),
    surface: cssVar('--bg-surface'),
    elevated: cssVar('--bg-elevated'),
    mono: cssVar('--font-mono'),
    color: cssVar,
    fade: (v, from) => ({
      type: 'linear',
      x: 0,
      y: 0,
      x2: 0,
      y2: 1,
      colorStops: [
        { offset: 0, color: alpha(cssVar(v), from) },
        { offset: 1, color: alpha(cssVar(v), 0) },
      ],
    }),
  }
}

export const tooltipStyle = (t: ChartInk) => ({
  backgroundColor: alpha(t.elevated, 0.86),
  borderColor: t.line,
  borderWidth: 1,
  padding: [8, 12],
  textStyle: { color: t.text, fontSize: 12 },
  extraCssText: 'box-shadow: var(--shadow-pop); border-radius: 10px; backdrop-filter: blur(12px);',
})

/** build 应由调用方用 useCallback 保持稳定，数据变化时才重建配置 */
export function EChart({ build, label, className }: { build: (t: ChartInk) => EChartsCoreOption; label: string; className: string }) {
  const el = useRef<HTMLDivElement>(null)
  const chart = useRef<echarts.ECharts | null>(null)
  const theme = useTheme()

  useEffect(() => {
    const c = echarts.init(el.current!)
    chart.current = c
    const ro = new ResizeObserver(() => c.resize())
    ro.observe(el.current!)
    return () => {
      ro.disconnect()
      c.dispose()
      chart.current = null
    }
  }, [])

  useEffect(() => {
    const animation = !matchMedia('(prefers-reduced-motion: reduce)').matches
    chart.current?.setOption({ animation, animationDuration: 300, animationDurationUpdate: 200, ...build(ink()) }, { notMerge: true })
  }, [build, theme])

  return <div ref={el} role="img" aria-label={label} className={className} />
}
