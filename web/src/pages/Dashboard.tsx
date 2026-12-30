import { Select } from '../components/Select'
import { useSites } from '../components/SiteSelect'
import { Globe, ScrollText } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { ActionTag, AttackTag } from '../components/badges'
import { useFleet } from '../components/Layout'
import { OnboardingModal } from '../components/OnboardingModal'
import { useAccess } from '../lib/access'
import { ForensicDrawer } from '../components/ForensicDrawer'
import { Async, Badge, Empty, Panel, Segmented, Skeleton, SkeletonRows } from '../components/ui'
import { MODES } from '../lib/meta'
import { qs } from '../lib/api'
import { dec1, dec2, shortDateTime } from '../lib/format'
import { scopedEngines, type EngineMap } from '../lib/engines'
import { useQuery } from '../lib/hooks'
import { useLive } from '../lib/live'
import { RANGES } from '../lib/timeline'
import type { EventPage, Overview, Range } from '../lib/types'
import { AttackTypes, Contribution } from './dashboard/Breakdown'
import { GeoPanel } from './dashboard/GeoPanel'
import { Kpis } from './dashboard/Kpis'
import { Pipeline } from './dashboard/Pipeline'
import { StatusBar } from './dashboard/StatusBar'
import { Stream } from './dashboard/Stream'
import { Threats } from './dashboard/Threats'
import { Timing } from './dashboard/Timing'
import { Traffic } from './dashboard/Traffic'

const ONBOARDING_KEY = 'mogate.onboarding_done'

export default function Dashboard() {
  const [params, setParams] = useSearchParams()
  const nodeId = params.get('node_id') ?? ''
  const range = (RANGES.find((r) => r.value === params.get('range'))?.value ?? '24h') as Range
  const onRange = (r: Range) => setParams((prev) => {
    const next = new URLSearchParams(prev)
    next.set('range', r)
    return next
  }, { replace: true })
  const nodes = useFleet().data?.items ?? []
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-end gap-2">
        {(!!nodes.length || nodeId) && (
          <label className="flex mr-auto min-w-0 items-center gap-2 text-[13px] whitespace-nowrap text-ink-2">
            节点视图
            <Select aria-label="节点视图" className="min-w-0 w-auto! max-w-56 text-[13px]" value={nodeId} onValue={(choice) => {
              const next = new URLSearchParams(params)
              if (choice) next.set('node_id', choice)
              else next.delete('node_id')
              setParams(next, { replace: true })
            }}>
              <option value="">全网汇总</option>
              <option value="local">主控本机</option>
              {nodeId && nodeId !== 'local' && !nodes.some((n) => n.id === nodeId) && <option value={nodeId}>{nodeId}</option>}
              {nodes.map((n) => <option key={n.id} value={n.id}>{n.name || n.id}</option>)}
            </Select>
          </label>
        )}
        <Segmented label="时间范围" value={range} options={RANGES.map((r) => ({ value: r.value, label: r.value, title: r.label }))} onChange={onRange} />
      </div>
      {/* 节点切换时清除上一节点的数据和弹窗，避免查询失败时误显示旧统计。 */}
      <OverviewView key={nodeId} nodeId={nodeId} range={range} />
    </div>
  )
}

function OverviewView({ nodeId, range }: { nodeId: string; range: Range }) {
  const eventsURL = `/events${qs({ range, node_id: nodeId })}`
  const fleet = useFleet().data
  const node = fleet?.items?.find((n) => n.id === nodeId)
  const q = useQuery<Overview>(`/dashboard/overview${qs({ range, node_id: nodeId })}`, { interval: 15_000, resetOnChange: true })
  const engines = useQuery<EngineMap>('/engines', { interval: 15_000 })
  const recent = useQuery<EventPage>(`/events${qs({ page: 1, page_size: 30, node_id: nodeId })}`, { interval: nodeId ? 15_000 : undefined })
  const siteQuery = useSites(30_000, nodeId)
  const { data: siteData, reload: reloadSites } = siteQuery
  const sites = siteData?.items ?? undefined
  const scopedSites = nodeId ? sites?.filter((s) => s.node_id === '*' || (s.node_id || 'local') === nodeId) : sites
  const { readOnly } = useAccess()
  const [onboarding, setOnboarding] = useState(false)
  useEffect(() => {
    if (!nodeId && !readOnly && sites?.length === 1 && sites[0].id === 'site-1' && localStorage.getItem(ONBOARDING_KEY) !== '1') {
      setOnboarding(true)
    }
  }, [sites, readOnly, nodeId])
  useEffect(() => {
    window.addEventListener('mogate:emergency-changed', reloadSites)
    return () => window.removeEventListener('mogate:emergency-changed', reloadSites)
  }, [reloadSites])
  const latest = useLive((s) => s.events.find((e) => !nodeId || (e.node_id || 'local') === nodeId)?.id)
  const [openId, setOpenId] = useState<string | null>(null)

  // 攻击密集时合并刷新，避免每条事件都重新统计
  const { reload } = q
  useEffect(() => {
    if (!latest) return
    const id = setTimeout(reload, 1500)
    return () => clearTimeout(id)
  }, [latest, reload])

  const rangeLabel = RANGES.find((r) => r.value === range)!.label

  return (
    <div className="module-stack">
      <Async q={q} skeleton={<DashboardSkeleton />}>
        {(d) => (
          <>
            <div role="group" aria-label="防护概览" className="space-y-4">
              {nodeId !== 'local' && (nodeId || fleet?.items?.length || (d.traffic_state && d.traffic_state !== 'ready')) ? (
                <section aria-label="节点状态" className="card flex flex-wrap items-center gap-4 px-5 py-3 text-[13px] text-ink-2">
                  <h2 className="mr-auto font-medium break-all text-ink">{nodeId ? node?.name || nodeId : `全网汇总 · ${fleet?.summary.online_nodes ?? '—'} 个节点在线`}</h2>
                  {d.traffic_state === 'partial' && <span role="status" className="text-warn-text">部分统计 · 仅含已上报的流量</span>}
                  {d.traffic_state === 'unavailable' && <span role="status" className="text-warn-text">流量暂无数据</span>}
                  <span title="各节点最近一次心跳时约 2 秒内的完成请求速率，取样时刻不同">瞬时 QPS <strong className="num text-ink">{d.traffic_state === 'unavailable' ? '—' : dec1(d.kpi.qps)}</strong></span>
                  <span>拦截率 <strong className="num text-ink">{d.traffic_state === 'unavailable' ? '—' : dec2(d.kpi.block_rate) + '%'}</strong></span>
                  {!readOnly && !nodeId && <button type="button" className="min-h-9 hover:text-accent-text" onClick={() => setOnboarding(true)}>新手引导</button>}
                </section>
              ) : (
                <StatusBar onGuide={readOnly ? undefined : () => setOnboarding(true)} d={d} sites={scopedSites} rangeLabel={rangeLabel} localOnly={nodeId === 'local'} />
              )}
              {d.traffic_state !== 'unavailable' && d.kpi.minute_at && (
                <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1 px-1 text-[13px] text-ink-2">
                  <span>上一分钟平均 QPS <strong className="num text-base text-ink">{dec2(d.kpi.minute_qps)}</strong></span>
                  <span>{rangeLabel}最高分钟平均 QPS <strong className="num text-ink">{dec2(d.kpi.peak_minute_qps)}</strong></span>
                  <span className="text-xs">上一分钟从 {shortDateTime(d.kpi.minute_at).slice(0, -3)} 开始 · 仅含已上报数据</span>
                </div>
              )}
              <Kpis d={d} range={range} rangeLabel={rangeLabel} />
              <Timing d={d} rangeLabel={rangeLabel} />
            </div>
            <div className="grid gap-4 xl:grid-cols-12">
              <Traffic d={d} range={range} remote={!!nodeId && nodeId !== 'local'} />
              <GeoPanel eventsURL={eventsURL} d={d} rangeLabel={rangeLabel} />
              {nodeId ? <NodeEvents recent={recent} eventsURL={eventsURL} onOpen={setOpenId} />
                : <Stream eventsURL={eventsURL} initial={recent.data?.items ?? []} loading={recent.loading && !recent.data} onOpen={setOpenId} />}
              <Panel title="防护站点" icon={Globe} className="xl:col-span-4" bodyClass="max-h-[400px] overflow-y-auto"
                actions={<Link to="/sites" className="inline-flex min-h-11 items-center text-[13px] text-accent-text">全部站点</Link>}>
                <Async q={siteQuery} skeleton={<SkeletonRows rows={4} />}>
                  {() => scopedSites?.length ? (
                    <ul className="divide-y divide-line">
                      {scopedSites.map((s) => (
                        <li key={s.id}>
                          <Link to={'/events' + qs({ site_id: s.id, node_id: nodeId, range })}
                            className="flex items-center gap-3 px-5 py-3 -outline-offset-2 hover:bg-hover">
                            <span className="mr-auto min-w-0">
                              <span className="block truncate text-sm font-medium">{s.name}</span>
                              <span className="num mt-1 block truncate text-xs text-ink-2">{s.domains?.[0] || '*'}:{s.listen_port}</span>
                            </span>
                            <Badge tone={!s.enabled ? 'neutral' : s.mode === 'protect' ? 'accent' : 'warn'}>
                              {s.enabled ? MODES.find((m) => m.value === s.mode)?.label : '已停用'}
                            </Badge>
                            <span className="shrink-0 text-xs text-accent-text">攻击日志<span className="sr-only"> · {s.name}</span></span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  ) : <Empty icon={Globe} title="当前范围暂无防护站点" />}
                </Async>
              </Panel>
            </div>
            <Pipeline eventsURL={eventsURL} d={d} engines={scopedEngines(engines.data, nodeId)} sites={scopedSites} sitesStale={!!siteQuery.error} rangeLabel={rangeLabel} />
            <div className="grid gap-4 lg:grid-cols-2 min-[87.5rem]:grid-cols-3">
              <Contribution eventsURL={eventsURL} d={d} />
              <AttackTypes d={d} eventsURL={eventsURL} />
              <Threats d={d} eventsURL={eventsURL} onBanned={q.reload} />
            </div>
          </>
        )}
      </Async>
      {!readOnly && onboarding && (
        <OnboardingModal sites={sites ?? []} onChanged={() => { void reloadSites(); void q.reload(); void recent.reload() }}
          onClose={() => {
            localStorage.setItem(ONBOARDING_KEY, '1')
            setOnboarding(false)
          }} />
      )}
      {openId && <ForensicDrawer key={openId} id={openId} onClose={() => setOpenId(null)} onChanged={q.reload} />}
    </div>
  )
}

// 全网实时流会合并未筛选的 SSE 事件，单节点视图只展示服务端按节点筛选的结果。
function NodeEvents({ recent, eventsURL, onOpen }: { recent: ReturnType<typeof useQuery<EventPage>>; eventsURL: string; onOpen: (id: string) => void }) {
  return (
    <Panel title="近期攻击事件" icon={ScrollText} className="xl:col-span-8" bodyClass="h-[400px] overflow-y-auto"
      actions={<Link className="text-[13px] text-accent-text" to={eventsURL}>查看日志</Link>}>
      <Async q={recent} skeleton={<div className="p-5"><SkeletonRows rows={7} /></div>}>
        {({ items }) => items?.length ? (
          <ul className="divide-y divide-line">
            {items.map((e) => (
              <li key={e.id}>
                <button type="button" className="block w-full px-5 py-3 text-left -outline-offset-2 hover:bg-hover" onClick={() => onOpen(e.id)}>
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="num mr-auto text-xs text-ink-2">{shortDateTime(e.timestamp)}</span>
                    <AttackTag type={e.attack_type} /><ActionTag action={e.action} />
                  </span>
                  <span className="num mt-1 block truncate text-xs">{e.client_ip} · {e.method} {e.uri}</span>
                </button>
              </li>
            ))}
          </ul>
        ) : <Empty icon={ScrollText} title="该节点暂无攻击事件" />}
      </Async>
    </Panel>
  )
}

function DashboardSkeleton() {
  return (
    <div role="status" className="space-y-4">
      <span className="sr-only">加载中</span>
      <Skeleton className="h-[72px]" />
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-44" />
        ))}
      </div>
      <div className="grid gap-4 xl:grid-cols-12">
        <Skeleton className="h-[420px] xl:col-span-8" />
        <Skeleton className="h-[420px] xl:col-span-4" />
      </div>
      <Skeleton className="h-22" />
    </div>
  )
}
