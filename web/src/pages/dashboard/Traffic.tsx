import type { EChartsCoreOption } from 'echarts/core'
import { Activity, Crosshair, ShieldCheck } from 'lucide-react'
import { useCallback, useMemo, useState } from 'react'
import { openDrill } from '../../components/DrillModal'
import { EChart, tooltipStyle, type ChartInk } from '../../components/EChart'
import { Button, Empty, Panel } from '../../components/ui'
import { WriteOnly } from '../../lib/access'
import { clock, compact, dec1, dec2, int } from '../../lib/format'
import { bucketize, bucketLabel, type Bucket } from '../../lib/timeline'
import type { Overview, Range } from '../../lib/types'

export function Traffic({ d, range, rangeLabel, remote }: { d: Overview; range: Range; rangeLabel: string; remote: boolean }) {
  const { points, step } = useMemo(() => bucketize(d.timeline ?? [], range), [d.timeline, range])
  const unit = bucketLabel(step)
  const peak = points.reduce<Bucket | null>((m, p) => (p.requests > (m?.requests ?? 0) ? p : m), null)
  const [dual, setDual] = useState(true)
  const build = useCallback((t: ChartInk) => trafficOption(t, points, range, unit, dual), [points, range, unit, dual])
  const empty = d.kpi.total_requests === 0

  return (
    <Panel
      className="xl:col-span-8"
      title="流量与拦截趋势"
      icon={Activity}
      bodyClass="px-3 pb-4 sm:px-5"
      actions={
        d.traffic_state !== 'unavailable' && !empty && (
          <div className="flex items-center gap-3">
            {peak && !d.kpi.minute_at && <p className="hidden text-xs text-ink-2 sm:block">
              峰值 <span className="num text-ink">{int(peak.requests)}</span> 次/{unit}，<span className="num text-ink">{clock(peak.t).slice(0, 5)}</span>
            </p>}
            <button type="button" aria-label="双轴显示" aria-pressed={dual} onClick={() => setDual(!dual)}
              className="min-h-9 rounded-control border border-line px-3 text-[13px] hover:bg-hover max-md:min-h-11 aria-pressed:bg-accent-soft aria-pressed:text-accent-text">
              双轴
            </button>
          </div>
        )
      }
    >
      {d.traffic_state === 'unavailable' ? (
        <div className="h-[240px] sm:h-[320px]">
          <Empty icon={Activity} title="流量暂无数据">请确认节点在线并已升级到 v1.5.3 或更高版本。首次同步完成后会自动更新。</Empty>
        </div>
      ) : empty && (remote || d.traffic_state === 'partial') ? (
        <div className="h-[240px] sm:h-[320px]">
          <Empty icon={Activity} title="所选时段内没有请求">已上报的流量为零，可以切换时间范围查看。</Empty>
        </div>
      ) : empty ? (
        <div className="h-[240px] sm:h-[320px]">
          <Empty
            icon={ShieldCheck}
            title="这段时间还没有流量"
            action={
              <WriteOnly>
                <Button variant="primary" icon={Crosshair} onClick={openDrill}>
                  一键安全演练
                </Button>
              </WriteOnly>
            }
          >
            把域名解析到 墨关 MoGate 后，这里会显示请求与拦截趋势。<WriteOnly>也可以先运行一次安全演练，生成演示数据。</WriteOnly>
          </Empty>
        </div>
      ) : (
        <>
          {d.kpi.minute_at && (
            <p className="flex flex-wrap gap-x-5 gap-y-1 px-1 py-3 text-xs text-ink-2">
              <span title="仅含已上报数据">上一分钟（{clock(d.kpi.minute_at).slice(0, 5)} 起）平均 <span className="num text-ink">{dec2(d.kpi.minute_qps)}</span> QPS</span>
              <span title="仅含已上报数据">{rangeLabel}最高一分钟平均 <span className="num text-ink">{dec2(d.kpi.peak_minute_qps)}</span> QPS</span>
            </p>
          )}
          <EChart
            build={build}
            className="h-[240px] sm:h-[320px] w-full"
            label={`总流量与拦截量趋势，共 ${int(d.kpi.total_requests)} 次请求，拦截 ${int(d.kpi.blocked_requests)} 次`}
          />
        </>
      )}
    </Panel>
  )
}

const pad = (n: number) => String(n).padStart(2, '0')
function tick(t: number, range: Range) {
  const x = new Date(t)
  const hm = `${pad(x.getHours())}:${pad(x.getMinutes())}`
  return range === '7d' ? `${pad(x.getMonth() + 1)}-${pad(x.getDate())} ${hm}` : hm
}

function trafficOption(t: ChartInk, points: Bucket[], range: Range, unit: string, dual: boolean): EChartsCoreOption {
  const cyan = t.color('--accent-primary')
  const red = t.color('--status-danger')
  const series = (name: string, v: string, data: number[]) => ({
    type: 'line',
    name,
    data,
    smooth: 0.35,
    smoothMonotone: 'x',
    showSymbol: false,
    symbol: 'circle',
    symbolSize: 8,
    color: t.color(v),
    lineStyle: { width: 2 },
    areaStyle: { color: t.fade(v, 0.12) },
    emphasis: { itemStyle: { color: t.color(v), borderColor: t.surface, borderWidth: 2 }, lineStyle: { width: 2 } },
  })
  const axis = (right: boolean) => ({
    type: 'value',
    min: 0,
    minInterval: 1,
    splitNumber: 4,
    splitLine: { show: !right, lineStyle: { color: t.line, type: 'dashed' } },
    axisLabel: { color: right ? red : t.muted, fontFamily: t.mono, fontSize: 11, formatter: compact },
  })
  return {
    grid: { left: 4, right: 18, top: 40, bottom: 4, containLabel: true },
    legend: { top: 0, left: 0, icon: 'roundRect', itemWidth: 10, itemHeight: 3, itemGap: 20, inactiveColor: t.line, textStyle: { color: t.text, fontSize: 12 } },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'line', lineStyle: { color: t.muted, type: 'solid', width: 1, opacity: 0.4 } },
      ...tooltipStyle(t),
      formatter: (ps: { dataIndex: number }[]) => {
        const p = points[ps[0].dataIndex]
        const row = (color: string, name: string, v: string) =>
          `<div style="display:flex;align-items:center;gap:8px;line-height:1.8"><i style="width:10px;height:3px;border-radius:2px;background:${color}"></i><span>${name}</span><b style="margin-left:auto;padding-left:20px;font-family:${t.mono.replaceAll('"', "'")}">${v}</b></div>`
        const rate = p.requests ? (p.blocked / p.requests) * 100 : 0
        return `<div style="color:${t.muted};margin-bottom:2px">${tick(p.t, range)} 起，每 ${unit}</div>${row(cyan, '总流量', `${int(p.requests)} 次`)}${row(red, '拦截量', `${int(p.blocked)} 次`)}${row('transparent', '拦截率', `${dec1(rate)}%`)}`
      },
    },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: points.map((p) => tick(p.t, range)),
      axisLine: { lineStyle: { color: t.line } },
      axisTick: { show: false },
      axisLabel: { color: t.muted, fontFamily: t.mono, fontSize: 11, hideOverlap: true },
    },
    yAxis: dual ? [axis(false), axis(true)] : [axis(false)],
    series: [
      series(dual ? '总流量（左轴）' : '总流量', '--accent-primary', points.map((p) => p.requests)),
      { ...series(dual ? '拦截量（右轴）' : '拦截量', '--status-danger', points.map((p) => p.blocked)), yAxisIndex: dual ? 1 : 0 },
    ],
  }
}
