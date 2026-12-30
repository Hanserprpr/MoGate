import { ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { BanMenu } from '../../components/BanMenu'
import { Badge, Bar, Empty, Tabs } from '../../components/ui'
import { int } from '../../lib/format'
import { isLoopback } from '../../lib/form'
import { ipRegion } from '../../lib/meta'
import type { Overview } from '../../lib/types'
import { NoHits } from './Breakdown'

type TopTab = 'ip' | 'path'

export function Threats({ d, eventsURL, onBanned }: { d: Overview; eventsURL: string; onBanned: () => void }) {
  const [tab, setTab] = useState<TopTab>('ip')
  const ips = (d.top_ips ?? []).filter(row => !isLoopback(row.ip))
  const ipMax = ips[0]?.count || 1
  const pathMax = d.top_paths?.[0]?.count || 1
  const hidden = !!d.excluded_ip_hits || ips.length < (d.top_ips?.length ?? 0)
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
        {tab === 'ip' && hidden && (
          <p className="border-b border-line px-5 py-2 text-xs text-ink-2">
            {d.excluded_ip_hits ? `已排除本机回环与自测命中 ${int(d.excluded_ip_hits)} 次` : '已隐藏本机回环地址'}
            <Link className="ml-2 text-accent-text underline underline-offset-2" to={eventsURL}>查看攻击日志</Link>
          </p>
        )}
        {count === 0 ? (
          tab === 'ip' && hidden ? <Empty icon={ShieldCheck} title="暂无可排名的攻击 IP" /> : <NoHits />
        ) : (
          <ul className="divide-y divide-line">
            {tab === 'ip' &&
              ips.map((r) => (
                <li key={r.ip} className="flex min-h-11 items-center gap-3 px-5 py-2">
                  <Link to={`${eventsURL}&ip=${encodeURIComponent(r.ip)}`} className="min-w-0 flex-1 hover:underline">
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
                <li key={`${r.site_id}${r.path}`}>
                  <Link to={`${eventsURL}&site_id=${encodeURIComponent(r.site_id)}&path=${encodeURIComponent(r.path)}`} className="flex min-h-11 items-center gap-3 px-5 py-2 -outline-offset-2 hover:bg-hover">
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
