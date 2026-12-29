import { Activity, ArrowDown, ArrowUp, Ban, Radar, ShieldBan, type LucideIcon } from 'lucide-react'
import { useMemo, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { condense, Sparkline } from '../../components/Sparkline'
import { Badge, tone } from '../../components/ui'
import { dec1, int } from '../../lib/format'
import { isLoopback } from '../../lib/form'
import { bucketize } from '../../lib/timeline'
import type { Overview, Range } from '../../lib/types'

export function Kpis({ d, range, rangeLabel }: { d: Overview; range: Range; rangeLabel: string }) {
  const { requests, blocked } = useMemo(() => {
    const { points } = bucketize(d.timeline ?? [], range)
    return { requests: points.map((p) => p.requests), blocked: points.map((p) => p.blocked) }
  }, [d.timeline, range])
  const missing = d.traffic_state === 'unavailable'
  const k = d.kpi
  const top = (d.top_ips ?? []).filter(row => !isLoopback(row.ip))
  const banned = top.filter((t) => t.banned).length
  return (
    <div className="card grid grid-cols-2 divide-line xl:grid-cols-4">
      <Kpi label="总请求数" scope={rangeLabel} value={missing ? '—' : int(k.total_requests)} icon={Activity} color="--accent-primary" chart={!missing && <Sparkline values={condense(requests)} color="--accent-primary" />}>
        {missing ? '暂无数据' : <Trend values={requests} />}
      </Kpi>
      <Kpi label="拦截攻击" scope={rangeLabel} value={missing ? '—' : int(k.blocked_requests)} icon={ShieldBan} color="--status-danger" chart={!missing && <Sparkline values={condense(blocked)} color="--status-danger" />}>
        {missing ? '暂无数据' : <Trend values={blocked} bad />}
      </Kpi>
      <Kpi label="独立攻击 IP" scope={rangeLabel} value={int(k.unique_attack_ips)} icon={Radar} color="--status-warning" chart={<IpBars counts={top.map((t) => t.count)} />}>
        {d.excluded_ip_hits == null ? '按来源地址去重' : '已排除回环与自测'}
      </Kpi>
      <Kpi
        label="生效封禁"
        scope="此刻生效"
        value={int(k.active_bans)}
        icon={Ban}
        color="--accent-primary"
        chart={
          top.length > 0 && (
            <div className="flex h-9 flex-col justify-end gap-1.5">
              <span className="text-xs text-ink-2">
                攻击前 {top.length} 的 IP 已封禁 <span className="num text-ink">{banned}</span> 个
              </span>
              <span className="flex gap-1" aria-hidden>
                {top.map((t) => (
                  <span key={t.ip} className="h-1 flex-1 rounded-full" style={{ background: t.banned ? 'var(--accent-primary)' : 'var(--border-strong)' }} />
                ))}
              </span>
            </div>
          )
        }
      >
        <Link to="/policies?tab=ip" className="text-accent-text underline underline-offset-2">
          管理 IP 名单
        </Link>
      </Kpi>
    </div>
  )
}

interface KpiProps {
  label: string
  scope: string
  value: string
  icon: LucideIcon
  color: string
  chart: ReactNode
  children: ReactNode
}

function Kpi({ label, scope, value, icon: Icon, color, chart, children }: KpiProps) {
  return (
    <section className="flex min-w-0 flex-col border-line p-3 even:border-l max-xl:nth-[n+3]:border-t sm:p-5 xl:not-first:border-l" style={tone(color)}>
      <div className="flex items-center gap-2">
        <h2 className="mr-auto flex flex-wrap items-baseline gap-x-2 text-[13px] text-ink-2">
          {label}
          <span className="text-xs text-ink-3">{scope}</span>
        </h2>
        <Icon size={18} strokeWidth={1.75} className="order-first shrink-0 text-(--tone) max-sm:hidden" aria-hidden />
      </div>
      <p className="num mt-2.5 text-[clamp(18px,5vw,24px)] leading-tight font-semibold tracking-tight break-all sm:text-[28px]">{value}</p>
      <div className="mt-3 text-xs text-ink-2">{children}</div>
      <div className="mt-auto pt-2">{chart}</div>
    </section>
  )
}

/** 所选时段后半段与前半段对比；bad 表示上升是坏事，下降是好事 */
function Trend({ values, bad }: { values: number[]; bad?: boolean }) {
  const mid = Math.floor(values.length / 2)
  const sum = (v: number[]) => v.reduce((a, b) => a + b, 0)
  const before = sum(values.slice(0, mid))
  const after = sum(values.slice(mid))
  if (!before) return <Badge>{after ? '前半段没有记录' : '暂无变化'}</Badge>
  const change = ((after - before) / before) * 100
  return (
    <Badge icon={change < 0 ? ArrowDown : ArrowUp} tone={!bad || !change ? 'neutral' : change < 0 ? 'accent' : 'danger'}>
      <span className="sr-only">{change < 0 ? '下降' : '上升'}</span>
      <span className="num">{dec1(Math.abs(change))}%</span> 较前半段
    </Badge>
  )
}

/** 攻击次数最多的 IP 的次数对比，已按次数降序 */
function IpBars({ counts }: { counts: number[] }) {
  const max = counts[0] || 1
  return (
    <div className="flex h-9 items-end gap-1" aria-hidden>
      {counts.slice(0, 10).map((c, i) => (
        <span key={i} className="max-w-8 flex-1 rounded-t-[2px] bg-(--tone)/45" style={{ height: `${Math.max(6, (c / max) * 100)}%` }} />
      ))}
    </div>
  )
}
