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

export function GeoPanel({ d, rangeLabel, eventsURL }: { eventsURL: string; d: Overview; rangeLabel: string }) {
  const { readOnly } = useAccess()
  const rows = [...(d.geo_distribution ?? [])].filter((r) => r.count > 0).sort((a, b) => b.count - a.count)
  const total = rows.reduce((n, r) => n + r.count, 0)
  return (
    <Panel
      className="xl:col-span-4"
      title="攻击来源"
      icon={Globe}
      bodyClass="px-3 pb-3"
      actions={
        <Link to="/policies?tab=geo" className="inline-flex min-h-8 items-center gap-1.5 text-[13px] text-accent-text underline-offset-2 hover:underline max-md:min-h-11">
          <EarthLock size={14} aria-hidden />
          {readOnly ? '查看地区策略' : '地区封禁'}
        </Link>
      }
    >
      {rows.length ? (
        <>
          <OriginMap rows={rows} />
          <p className="px-2 pb-2 text-[13px] text-ink-2">
            {rangeLabel}来自 <span className="num text-ink">{rows.length}</span> 个地区，共 <span className="num text-ink">{int(total)}</span> 次命中（含仅记录）
          </p>
          <ol className="max-h-40 overflow-y-auto">
            {rows.map((r) => {
              const t = threat(r.count / total)
              return (
                <li key={r.code} className="group relative rounded-control px-2 py-2 transition-colors hover:bg-hover">
                  <span className="mb-1.5 flex min-h-6 items-center gap-1.5 text-[13px]">
                    <Flag code={r.code} />
                    <Link className="mr-auto truncate text-accent-text hover:underline" title="查看该地区的攻击日志"
                      to={eventsURL + '&country=' + encodeURIComponent(r.code)}>{regionName(r)}</Link>
                    {!readOnly && /^[A-Z]{2}$/.test(r.code) && (
                      <Link
                        to={`/policies?tab=geo&add=${r.code}`}
                        aria-label={`封禁${regionName(r)}`}
                        className="inline-flex min-h-6 shrink-0 items-center rounded-md bg-danger-soft px-2 text-xs text-danger-text opacity-0 transition-opacity group-hover:opacity-100 focus-visible:opacity-100 max-md:min-h-11 [@media(hover:none)]:opacity-100"
                      >
                        封禁
                      </Link>
                    )}
                    <span className={cx('text-xs whitespace-nowrap max-sm:sr-only', t.text)}>强度{t.label}</span>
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

// 仅标注示意底图上有定位的地区，完整数据以列表为准。
const markers: Record<string, [number, number]> = {
  US: [92, 85], CA: [94, 54], MX: [80, 104], BR: [144, 143], AR: [138, 179],
  SG: [349, 137], DE: [223, 64], JP: [393, 90], GB: [200, 60], FR: [213, 72],
  ES: [206, 77], NL: [217, 58], IT: [232, 76], RU: [319, 44], IN: [312, 106],
  CN: [350, 90], KR: [376, 89], AU: [380, 174], ZA: [244, 173], ID: [359, 145],
}

function OriginMap({ rows }: { rows: Row[] }) {
  const located = rows.filter((r) => Object.hasOwn(markers, r.code))
  if (!located.length) return null
  return (
    <svg viewBox="0 0 440 222" className="mb-2 h-36 w-full text-ink-3" role="img" aria-label="部分来源地区示意图，完整统计见下方列表">
      <defs>
        <pattern id="geo-dots" width="4.4" height="4.4" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.55" fill="currentColor"/></pattern>
      </defs>
      <g fill="url(#geo-dots)" opacity=".55">
        <path d="M8 43L28 30 50 34 70 27 85 33 96 24 127 18 142 30 130 39 122 35 108 43 125 59 136 49 149 55 154 68 137 73 122 89 126 104 110 94 97 103 117 118 103 116 87 107 76 103 60 84 55 61 42 51 29 51 12 64 23 46Z M114 117L133 112 153 124 159 131 180 138 170 159 159 164 148 183 141 188 142 211 132 202 126 163 108 145 104 136Z M134 18L151 6 184 6 200 15 180 35 161 48 149 36Z"/>
        <path d="M199 79L203 70 211 70 215 60 227 61 220 46 240 27 252 31 242 43 254 46 271 33 286 36 305 20 332 18 341 28 366 25 379 33 399 32 427 43 401 54 396 71 389 58 372 72 382 83 372 91 362 89 365 101 348 112 356 124 348 130 338 115 331 105 315 126 305 102 289 96 278 111 267 118 260 97 245 89 250 77 237 73 231 85 224 75 216 74 210 82Z M202 88L219 82 237 91 254 91 269 117 281 116 265 139 263 162 244 184 232 178 228 154 220 143 221 129 201 131 186 116 188 101Z M353 166L368 158 380 151 387 157 397 149 409 174 403 192 392 195 380 185 351 189Z M328 134L355 146 361 154 338 148Z M355 138L365 128 375 141 364 149Z M383 143L392 136 413 150 402 154Z M421 206L435 181 432 199Z M201 52L205 62 198 68 195 58Z M390 77L399 74 390 96 382 96Z M267 177L274 151 279 162Z"/>
      </g>
      {located.map((r) => {
        const [x, y] = markers[r.code]
        const size = 3 + 4 * Math.sqrt(r.count / rows[0].count)
        return (
          <g key={r.code} transform={`translate(${x} ${y})`} fill="var(--accent-primary)">
            <title>{regionName(r)} · {int(r.count)}</title>
            <circle r={size * 2.2} opacity=".2" />
            <circle r={size} stroke="var(--bg-surface)" strokeWidth="1.5" />
          </g>
        )
      })}
    </svg>
  )
}
