import { useState } from 'react'
import { Link } from 'react-router-dom'
import { BanMenu } from '../../components/BanMenu'
import { Badge, Bar, Tabs } from '../../components/ui'
import { int } from '../../lib/format'
import { ipRegion } from '../../lib/meta'
import type { Overview, Range } from '../../lib/types'
import { NoHits } from './Breakdown'

type TopTab = 'ip' | 'path'

export function Threats({ d, range, onBanned }: { d: Overview; range: Range; onBanned: () => void }) {
  const [tab, setTab] = useState<TopTab>('ip')
  const ipMax = d.top_ips?.[0]?.count || 1
  const pathMax = d.top_paths?.[0]?.count || 1
  const ips = d.top_ips ?? []
  const paths = d.top_paths ?? []
  const count = { ip: ips.length, path: paths.length }[tab]
  return (
    <section className="card min-w-0 [&>[role=tablist]]:px-2">
      <h2 className="sr-only">攻击来源与目标排行</h2>
      <Tabs
        label="排行维度"
        idPrefix="top"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: 'ip', label: '攻击 IP' },
          { value: 'path', label: '受攻击路径' },
        ]}
      />
      <div role="tabpanel" id="top-panel" aria-labelledby={`top-tab-${tab}`} className="max-h-[350px] overflow-y-auto">
        {count === 0 ? (
          <NoHits />
        ) : (
          <ul className="divide-y divide-line">
            {tab === 'ip' &&
              ips.map((r) => (
                <li key={r.ip} className="flex min-h-11 items-center gap-3 px-5 py-2">
                  <Link to={`/events?ip=${encodeURIComponent(r.ip)}&range=${range}`} className="min-w-0 flex-1 hover:underline">
                    <span className="num block text-[13px] break-all">{r.ip}</span>
                    <span className="block truncate text-xs text-ink-2">{[ipRegion(r.ip, r.country), r.city].filter(Boolean).join(' ')}</span>
                  </Link>
                  <Intensity count={r.count} max={ipMax} color="--status-danger" />
                  <span className="flex w-20 justify-end">
                    {r.banned ? <Badge tone="danger">已封禁</Badge> : <BanMenu ip={r.ip} reason="态势大盘快速封禁" onDone={onBanned} />}
                  </span>
                </li>
              ))}
            {tab === 'path' &&
              paths.map((r) => (
                <li key={`${r.site_name}${r.path}`}>
                  <Link to={`/events?q=${encodeURIComponent(r.path)}&range=${range}`} className="flex min-h-11 items-center gap-3 px-5 py-2 -outline-offset-2 hover:bg-hover">
                    <span className="min-w-0 flex-1">
                      <span className="num block text-[13px] break-all">{r.path}</span>
                      <span className="block text-xs text-ink-2">{r.site_name}</span>
                    </span>
                    <Intensity count={r.count} max={pathMax} color="--status-warning" />
                  </Link>
                </li>
              ))}
          </ul>
        )}
      </div>
    </section>
  )
}

const Intensity = ({ count, max, color }: { count: number; max: number; color: string }) => (
  <span className="w-20 shrink-0">
    <span className="num mb-1 block text-right text-[13px]">{int(count)}</span>
    <Bar ratio={count / max} color={color} />
  </span>
)
