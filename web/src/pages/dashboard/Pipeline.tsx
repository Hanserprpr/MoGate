import { ChevronRight } from 'lucide-react'
import { Link } from 'react-router-dom'
import { cx, tone } from '../../components/ui'
import { engineStatus, type EngineMap } from '../../lib/engines'
import { compact, int } from '../../lib/format'
import { engineMeta } from '../../lib/meta'
import { useQuery } from '../../lib/hooks'
import { botChallenge, dlpConfig, dynamicEncrypt, geoRule, waitingRoom } from '../../lib/site'
import { roomQueue } from '../../lib/roomStats'
import type { EngineKey, GeoRuleConfig, Overview, Site } from '../../lib/types'

interface Node {
  label: string
  value: number
  /** 状态灯颜色与文字 */
  lamp: string
  note: string
  off?: boolean
  to: string
  title: string
}

/** 按请求实际经过的顺序展示各层防御，数字为该层命中的事件数 */
export function Pipeline({ d, engines, sites = [], sitesStale, rangeLabel, eventsURL }: { eventsURL: string; d: Overview; engines: EngineMap | undefined; sites?: Site[]; sitesStale?: boolean; rangeLabel: string }) {
  const missing = d.traffic_state === 'unavailable'
  const hits = (key: string) => d.engine_breakdown?.find((e) => e.engine === key)?.count ?? 0
  const live = sites.filter((s) => s.enabled)
  const rooms = live.filter((s) => s.mode !== 'bypass' && waitingRoom(s).enabled)
  const { queued, partial } = roomQueue(sitesStale ? [] : rooms)
  const queueNote = queued === null ? '排队数据不可用' : partial ? `排队小计 ${int(queued)} 人` : queued ? `排队 ${int(queued)} 人` : '无人排队'
  const encrypted = live.filter((s) => dynamicEncrypt(s).enabled).length

  const globalGeo = useQuery<GeoRuleConfig>('/rules/geo', { interval: 60_000 }).data
  const geoSites = live.filter((s) => geoRule(s.geo).enabled).length
  const geoOn = !!globalGeo?.enabled || geoSites > 0
  const dlpSites = live.filter((s) => dlpConfig(s).enabled).length
  const shields = live.filter((s) => botChallenge(s).enabled && botChallenge(s).always_on).length
  const verified = hits('challenge')

  const engineNode = (key: string, engine: EngineKey | undefined, extra: Partial<Node> = {}): Node => {
    const m = engineMeta(key)
    const st = engine ? engineStatus(engines?.[engine]) : { label: '运行中', dot: '--accent-primary' }
    return {
      label: m.short,
      value: hits(key),
      lamp: st.dot,
      note: st.label,
      off: st.label === '未启用',
      to: `${eventsURL}&engine=${key}`,
      title: `${m.label}：${st.label}，${rangeLabel}命中 ${int(hits(key))} 次`,
      ...extra,
    }
  }

  const custom = hits('custom')
  const nodes: Node[] = [
    {
      label: '入站',
      value: missing ? 0 : d.kpi.total_requests,
      lamp: '--accent-cyber',
      off: missing,
      note: missing ? '暂无数据' : '次请求',
      to: '/sites',
      title: missing ? '流量暂无数据' : `${rangeLabel}共 ${int(d.kpi.total_requests)} 次请求`,
    },
    engineNode('ipfilter', undefined, { label: 'IP 过滤' }),
    engineNode('geo', undefined, {
      label: '地区',
      ...(!geoOn && { lamp: '--text-muted', note: '未启用', off: true }),
      ...(geoOn && !globalGeo?.enabled && { note: `${geoSites} 个站点` }),
      ...(!hits('geo') && { to: '/policies?tab=geo' }),
      title: `地区封禁：${globalGeo?.enabled ? '全局策略已启用' : geoSites ? `${geoSites} 个站点单独启用` : '未启用'}，${rangeLabel}命中 ${int(hits('geo'))} 次`,
    }),
    engineNode('crowdsec', 'crowdsec'),
    engineNode('cc', 'cc', {
      label: 'CC/PoW',
      value: hits('cc') + verified,
      to: eventsURL + '&engine=cc,challenge',
      title: `CC 防护${rangeLabel}命中 ${int(hits('cc'))} 次，全站五秒盾要求验证 ${int(verified)} 次，${shields} 个站点已开启`,
      ...(rooms.length > 0 && {
        note: queueNote,
        title: `CC 防护${rangeLabel}命中 ${int(hits('cc'))} 次，五秒盾要求验证 ${int(verified)} 次；${rooms.length} 个站点启用等候室，${queueNote}${partial && queued !== null ? '（仅含已上报节点）' : ''}`,
      }),
    }),
    engineNode('coraza', 'coraza', {
      label: 'Coraza',
      // 自定义规则与 CRS 在同一引擎内执行，合并展示但单独注明命中数
      value: hits('coraza') + custom,
      to: eventsURL + '&engine=coraza,custom',
      ...(custom > 0 && {
        note: `自定义 ${int(custom)}`,
        title: `Coraza${rangeLabel}命中 ${int(hits('coraza'))} 次，自定义规则命中 ${int(custom)} 次`,
      }),
    }),
    engineNode('semantic', 'semantic'),
    {
      label: '动态加密',
      value: encrypted,
      lamp: encrypted ? '--accent-primary' : '--text-muted',
      note: encrypted ? '个站点' : '未启用',
      off: !encrypted,
      to: '/policies?tab=encrypt',
      title: `${encrypted} 个站点启用了页面动态加密`,
    },
    engineNode('dlp', undefined, {
      label: 'DLP',
      lamp: dlpSites ? '--accent-primary' : '--text-muted',
      note: dlpSites ? `${dlpSites} 个站点` : '未启用',
      off: !dlpSites,
      ...(!hits('dlp') && { to: '/policies?tab=dlp' }),
      title: `数据防泄漏：${dlpSites} 个站点启用，${rangeLabel}发现敏感信息 ${int(hits('dlp'))} 次`,
    }),
    {
      label: '站点',
      value: missing ? 0 : Math.max(0, d.kpi.total_requests - d.kpi.blocked_requests),
      lamp: '--accent-primary',
      off: missing,
      note: missing ? '暂无数据' : '次放行',
      to: '/sites',
      title: missing ? '流量暂无数据' : '未被拦截的请求，包含静态资源和代理请求',
    },
  ]
  const ml = engineNode('openappsec', 'openappsec')

  return (
    <section aria-label="检测管线与引擎状态" className="card flex flex-col gap-3 p-3 xl:min-h-22 xl:flex-row xl:items-center">
      <ol className="grid min-w-0 flex-1 grid-cols-2 gap-1 sm:grid-cols-5 2xl:flex 2xl:gap-0">
        {nodes.map((n, i) => (
          <li key={n.label} className="flex min-w-0 items-center 2xl:flex-auto">
            <Link to={n.to} title={n.title} className="min-w-0 flex-1 rounded-control px-2 py-1 transition-colors hover:bg-hover">
              <span className={cx('flex items-center gap-1.5 text-xs whitespace-nowrap', n.off ? 'text-ink-3' : 'text-ink-2')}>
                <Lamp color={n.lamp} />
                {n.label}
              </span>
              <span className={cx('num mt-0.5 block text-[15px] leading-5 font-semibold', n.off && !n.value && 'text-ink-3')}>{n.off && !n.value ? '—' : compact(n.value)}</span>
              <span className="block truncate text-[11px] leading-4 text-ink-3">{n.note}</span>
            </Link>
            {i < nodes.length - 1 && <ChevronRight size={14} className="shrink-0 text-ink-3 opacity-60 max-2xl:hidden" aria-hidden />}
          </li>
        ))}
      </ol>
      <Link
        to={ml.to}
        title={ml.title}
        className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 rounded-control bg-subtle px-3 py-2 text-xs transition-colors hover:bg-hover xl:flex-col xl:items-start xl:gap-y-1"
      >
        <span className="flex items-center gap-1.5 font-medium whitespace-nowrap">
          <Lamp color={ml.lamp} />
          open-appsec ML
        </span>
        <span className="flex items-baseline gap-1.5 whitespace-nowrap text-ink-2">
          旁路 · {ml.note}
          <span>
            命中 <span className="num font-semibold text-ink">{compact(ml.value)}</span>
          </span>
        </span>
      </Link>
    </section>
  )
}

const Lamp = ({ color }: { color: string }) => <span className="lamp shrink-0" style={tone(color)} aria-hidden />
