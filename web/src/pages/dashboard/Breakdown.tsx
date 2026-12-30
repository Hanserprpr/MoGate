import type { EChartsCoreOption } from 'echarts/core'
import { Bug, ChartPie, ShieldCheck } from 'lucide-react'
import { useCallback, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { EChart, tooltipStyle, type ChartInk } from '../../components/EChart'
import { Bar, cx, Empty, Panel } from '../../components/ui'
import { dec1, int } from '../../lib/format'
import { attackColor, attackLabel, engineMeta } from '../../lib/meta'
import type { Overview } from '../../lib/types'

const CONTRIBUTORS = ['coraza', 'semantic', 'crowdsec', 'cc', 'openappsec', 'ipfilter', 'custom', 'geo', 'challenge', 'vibeguard', 'trap', 'dlp']

export function Contribution({ d, eventsURL }: { d: Overview; eventsURL: string }) {
  const [hidden, setHidden] = useState<string[]>([])
  const rows = useMemo(() => {
    const src = d.engine_breakdown ?? []
    const keys = [...CONTRIBUTORS, ...src.map((e) => e.engine).filter((k) => !CONTRIBUTORS.includes(k))]
    return keys.map((k) => ({ key: k, ...engineMeta(k), count: src.find((e) => e.engine === k)?.count ?? 0 }))
  }, [d.engine_breakdown])
  const all = rows.reduce((s, r) => s + r.count, 0)
  const hits = rows.filter((r) => r.count > 0)
  const shown = useMemo(() => rows.filter((r) => r.count > 0 && !hidden.includes(r.key)), [rows, hidden])
  const total = shown.reduce((s, r) => s + r.count, 0)
  const build = useCallback(
    (t: ChartInk): EChartsCoreOption => ({
      tooltip: { trigger: 'item', ...tooltipStyle(t), formatter: (p: { name: string; value: number; percent: number }) => `${p.name}：${int(p.value)} 次，占 ${dec1(p.percent)}%` },
      series: [
        {
          type: 'pie',
          radius: ['80%', '94%'],
          padAngle: 2,
          minAngle: 4,
          label: { show: false },
          itemStyle: { borderRadius: 3 },
          emphasis: { scaleSize: 3 },
          data: shown.map((r) => ({ name: r.label, value: r.count, itemStyle: { color: t.color(r.color) } })),
        },
      ],
    }),
    [shown],
  )
  const toggle = (key: string) => setHidden((h) => (h.includes(key) ? h.filter((k) => k !== key) : [...h, key]))
  return (
    <Panel title="引擎防御贡献" icon={ChartPie} bodyClass="@container p-5">
      {all ? (
        <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-4 @md:gap-x-6">
          <div className="relative size-28 shrink-0 @md:size-44">
            <EChart className="size-full" build={build} label={`各引擎命中次数：${hits.map((r) => `${r.label} ${r.count}`).join('，')}`} />
            <p className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="num text-lg leading-tight font-semibold tracking-tight @md:text-2xl">{int(total)}</span>
              <span className="text-xs text-ink-2">{hidden.length ? '所选引擎命中' : '总命中次数'}</span>
            </p>
          </div>
          <ul className="min-w-48 flex-1 space-y-0.5">
            {hits.map((r) => {
              const on = !hidden.includes(r.key)
              return (
                <li key={r.key} className="flex items-center gap-2">
                  <button
                    type="button"
                    aria-pressed={on}
                    title={on ? '点击从图中隐藏' : '点击重新显示'}
                    onClick={() => toggle(r.key)}
                    className={cx('flex min-h-8 w-full items-center gap-2 rounded-control px-1.5 text-[13px] transition-colors hover:bg-hover max-md:min-h-11', !on && 'text-ink-3 line-through')}
                  >
                    <span className="size-2 rounded-[2px]" style={{ background: on ? `var(${r.color})` : 'var(--border-strong)' }} aria-hidden />
                    <span className="whitespace-nowrap">{r.short}</span>
                    <span className="num ml-auto">{int(r.count)}</span>
                    <span className="num w-11 text-right text-xs text-ink-2">{on && total ? `${dec1((r.count / total) * 100)}%` : '—'}</span>
                  </button>
                  <Link className="shrink-0 text-xs text-accent-text hover:underline" aria-label={r.label + '攻击日志'} to={eventsURL + '&engine=' + encodeURIComponent(r.key)}>日志</Link>
                </li>
              )
            })}
            {hits.length < rows.length && <li className="px-1.5 pt-1 text-xs text-ink-2">其余 {rows.length - hits.length} 个引擎没有命中</li>}
          </ul>
        </div>
      ) : (
        <NoHits />
      )}
    </Panel>
  )
}

const Total = ({ n }: { n: number }) => (
  <span className="text-[13px] text-ink-2">
    共 <span className="num text-ink">{int(n)}</span> 次命中（含仅记录）
  </span>
)

export const NoHits = () => (
  <div className="h-[248px]">
    <Empty icon={ShieldCheck} title="这段时间没有攻击记录" />
  </div>
)

export function AttackTypes({ d, eventsURL }: { d: Overview; eventsURL: string }) {
  const rows = [...(d.attack_types ?? [])].filter((r) => r.count > 0).sort((a, b) => b.count - a.count)
  const total = rows.reduce((s, r) => s + r.count, 0)
  return (
    <Panel title="攻击类型分布" icon={Bug} actions={<Total n={total} />} bodyClass="px-3 py-3">
      {rows.length ? (
        <ul className="max-h-[340px] overflow-y-auto">
          {rows.map((r) => (
            <li key={r.type}>
              <Link to={`${eventsURL}&attack_type=${encodeURIComponent(r.type)}`} className="block rounded-control px-2 py-1.5 -outline-offset-2 hover:bg-hover">
                <span className="mb-1 flex items-baseline gap-2 text-[13px]">
                  <span className="size-2 shrink-0 self-center rounded-[2px]" style={{ background: `var(${attackColor(r.type)})` }} aria-hidden />
                  <span className="mr-auto">{attackLabel(r.type)}</span>
                  <span className="num">{int(r.count)}</span>
                  <span className="num w-12 text-right text-xs text-ink-2">{dec1((r.count / total) * 100)}%</span>
                </span>
                <Bar ratio={r.count / rows[0].count} color={attackColor(r.type)} />
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <NoHits />
      )}
    </Panel>
  )
}
