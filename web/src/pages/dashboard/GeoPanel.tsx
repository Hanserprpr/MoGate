import { EarthLock, Globe } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Flag } from '../../components/badges'
import { Bar, cx, Panel } from '../../components/ui'
import { useAccess } from '../../lib/access'
import { dec1, int } from '../../lib/format'
import { countryName } from '../../lib/meta'
import type { Overview } from '../../lib/types'
import { NoHits } from './Breakdown'

type Row = NonNullable<Overview['geo_distribution']>[number]

const regionName = (r: Row) => (r.code ? countryName(r.code) : r.name || '未知地区')

/** 按占全部攻击的比例划分强度 */
const threat = (share: number) =>
  share >= 0.3 ? { label: '高', color: '--status-danger', text: 'text-danger-text' } : share >= 0.1 ? { label: '中', color: '--status-warning', text: 'text-warn-text' } : { label: '低', color: '--engine-geo', text: 'text-ink-2' }

export function GeoPanel({ d, rangeLabel }: { d: Overview; rangeLabel: string }) {
  const { readOnly } = useAccess()
  const rows = [...(d.geo_distribution ?? [])].filter((r) => r.count > 0).sort((a, b) => b.count - a.count)
  const total = rows.reduce((n, r) => n + r.count, 0)
  return (
    <Panel
      className="min-[87.5rem]:col-span-3"
      title="GeoIP 攻击来源地理分布"
      icon={Globe}
      bodyClass="px-3 py-4"
      actions={
        <Link to="/policies?tab=geo" className="inline-flex min-h-8 items-center gap-1.5 text-[13px] text-accent-text underline-offset-2 hover:underline max-md:min-h-11">
          <EarthLock size={14} aria-hidden />
          {readOnly ? '查看地区策略' : '配置地区封禁'}
        </Link>
      }
    >
      {rows.length ? (
        <>
          <p className="px-2 pb-2 text-[13px] text-ink-2">
            {rangeLabel}来自 <span className="num text-ink">{rows.length}</span> 个地区，共 <span className="num text-ink">{int(total)}</span> 次攻击
          </p>
          <ol className="grid max-h-72 gap-x-6 overflow-y-auto min-[87.5rem]:grid-cols-3">
            {rows.map((r) => {
              const t = threat(r.count / total)
              return (
                <li key={r.code} className="group relative rounded-control px-2 py-2 transition-colors hover:bg-hover">
                  <span className="mb-1.5 flex min-h-6 items-center gap-2 text-[13px]">
                    <Flag code={r.code} />
                    <span className="mr-auto truncate">{regionName(r)}</span>
                    {!readOnly && /^[A-Z]{2}$/.test(r.code) && (
                      <Link
                        to={`/policies?tab=geo&add=${r.code}`}
                        aria-label={`封禁${regionName(r)}`}
                        className="inline-flex min-h-6 shrink-0 items-center rounded-md bg-danger-soft px-2 text-xs text-danger-text opacity-0 transition-opacity group-hover:opacity-100 focus-visible:opacity-100 max-md:min-h-11 [@media(hover:none)]:opacity-100"
                      >
                        封禁
                      </Link>
                    )}
                    <span className={cx('text-xs whitespace-nowrap', t.text)}>强度{t.label}</span>
                    <span className="num">{int(r.count)}</span>
                    <span className="num w-12 text-right text-xs text-ink-2">{dec1((r.count / total) * 100)}%</span>
                  </span>
                  <span className="bar-grow">
                    <Bar ratio={r.count / rows[0].count} color={t.color} />
                  </span>
                </li>
              )
            })}
          </ol>
        </>
      ) : (
        <NoHits />
      )}
    </Panel>
  )
}
