import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { cx, Segmented } from '../../components/ui'
import { dec1, dec2, duration, mb } from '../../lib/format'
import { useQuery } from '../../lib/hooks'
import { useLive } from '../../lib/live'
import { attackLabel } from '../../lib/meta'
import { RANGES } from '../../lib/timeline'
import type { Health, Overview, Range, Site } from '../../lib/types'

const ALERT_MS = 8000

/** 收到新的拦截事件后保持数秒告警态；进入页面前已有的事件不触发 */
function useAlert() {
  const latest = useLive((s) => s.events.find((e) => e.action === 'blocked'))
  const seen = useRef(latest?.id)
  const [on, setOn] = useState(false)
  useEffect(() => {
    if (!latest || latest.id === seen.current) return
    seen.current = latest.id
    setOn(true)
  }, [latest])
  useEffect(() => {
    if (!on) return
    const id = setTimeout(() => setOn(false), ALERT_MS)
    return () => clearTimeout(id)
  }, [on, latest])
  return on ? latest : undefined
}

/** 「CC 攻击」「IP 黑名单」等标签后不宜再接「攻击」二字 */
const alertTitle = (type: string) => (/^(sqli|xss|rce|lfi)$/i.test(type) ? `刚拦截 ${attackLabel(type)}攻击` : `刚拦截攻击：${attackLabel(type)}`)

interface StatusBarProps {
  d: Overview
  sites: Site[] | undefined
  range: Range
  rangeLabel: string
  onGuide?: () => void
  onRange: (r: Range) => void
}

export function StatusBar({ d, sites, range, rangeLabel, onRange, onGuide }: StatusBarProps) {
  const live = useLive((s) => s.metrics)
  const { data: health } = useQuery<Health>('/system/health', { interval: 60_000 })
  const attack = useAlert()
  const active = sites?.filter((s) => s.enabled && s.mode === 'protect').length
  const rss = live?.memory_rss_mb ?? health?.process_rss_mb
  const cpu = live?.cpu_percent ?? health?.cpu_percent
  // 没有任何站点在拦截时，不能显示为运行正常
  const idle = active === 0
  const meta = [
    active === undefined ? '正在读取站点状态' : `${active} 个站点防护中`,
    health && `运行 ${duration(health.uptime_seconds)}`,
    rss !== undefined && `进程 ${mb(rss)}`,
    cpu !== undefined && `CPU ${dec1(cpu)}%`,
  ].filter(Boolean)

  return (
    <section aria-label="防御状态" className="card flex min-h-[72px] flex-wrap items-center gap-x-8 gap-y-3 px-5 py-3">
      <div className="flex min-w-0 flex-1 basis-80 items-center gap-3.5">
        <span className="relative flex size-2.5 shrink-0" aria-hidden>
          {!idle && <span className={cx('absolute inset-0 animate-ping rounded-full opacity-40 motion-reduce:hidden', attack ? 'bg-danger' : 'bg-accent')} />}
          <span className={cx('relative size-2.5 rounded-full', attack ? 'bg-danger' : idle ? 'bg-warn' : 'bg-accent')} />
        </span>
        <div className="min-w-0">
          <h2 className={cx('text-[15px] leading-6 font-semibold', attack && 'text-danger-text')} role="status">
            {attack ? alertTitle(attack.attack_type) : idle ? '还没有站点处于防护状态' : '防护引擎运行正常'}
          </h2>
          <p className="text-[13px] text-ink-2">
            {attack ? (
              <>
                来自 <span className="num break-all text-ink">{attack.client_ip}</span>
              </>
            ) : idle ? (
              <Link to="/sites" className="text-accent-text underline underline-offset-2">
                前往防护站点，将站点切换为拦截模式
              </Link>
            ) : (
              <span className="tabular-nums">{meta.join(' · ')}</span>
            )}
          </p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 max-sm:w-full">
        <dl className="flex items-center gap-6 max-sm:w-full max-sm:justify-between max-sm:border-b max-sm:border-line max-sm:pb-3">
          <Metric label="实时 QPS">{dec1(live?.qps ?? d.kpi.qps)}</Metric>
          <Metric label="实时拦截" unit="次/秒">
            {dec1(live?.blocked_ps)}
          </Metric>
          <Metric label="拦截率" title={`${rangeLabel}拦截量占全部请求的比例`}>
            {dec2(d.kpi.block_rate)}%
          </Metric>
        </dl>
        {onGuide && <button type="button" className="min-h-9 text-[13px] max-sm:mr-auto text-ink-2 underline-offset-4 hover:text-accent-text hover:underline" onClick={onGuide}>新手引导</button>}
        <Segmented label="时间范围" value={range} options={RANGES.map((r) => ({ value: r.value, label: r.value, title: r.label }))} onChange={onRange} />
      </div>
    </section>
  )
}

function Metric({ label, unit, title, children }: { label: string; unit?: string; title?: string; children: ReactNode }) {
  return (
    <div title={title} className="whitespace-nowrap">
      <dt className="text-xs text-ink-3">{label}</dt>
      <dd className="mt-0.5 leading-6">
        <span className="num text-lg font-semibold tracking-tight">{children}</span>
        {unit && <span className="ml-1 text-xs text-ink-3">{unit}</span>}
      </dd>
    </div>
  )
}
