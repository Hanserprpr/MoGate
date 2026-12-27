import { Crosshair, RotateCw, ScrollText, Server, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useSearchParams } from 'react-router-dom'
import { ActionTag, RepeatPill, AttackTag, EngineTag, IpTag } from '../components/badges'
import { openDrill } from '../components/DrillModal'
import { ForensicDrawer } from '../components/ForensicDrawer'
import { useFleet } from '../components/Layout'
import { useSites } from '../components/SiteSelect'
import { Async, Badge, Button, cx, Empty, Field, FieldGroup, Pagination, SkeletonRows } from '../components/ui'
import { WriteOnly } from '../lib/access'
import { qs } from '../lib/api'
import { dateTime, dec1, shortDateTime } from '../lib/format'
import { useQuery } from '../lib/hooks'
import { useLive } from '../lib/live'
import { ACTION_KEYS, actionMeta, ATTACK_TYPES, attackLabel, ENGINES } from '../lib/meta'
import { RANGES, rangeStart } from '../lib/timeline'
import type { AttackEvent, EventPage, Range } from '../lib/types'

const FILTERS = ['q', 'engine', 'attack_type', 'action', 'ip', 'site_id', 'node_id', 'range', 'start', 'end']

const toIso = (local: string) => {
  const d = new Date(local)
  return Number.isNaN(d.getTime()) ? '' : d.toISOString()
}

export default function Events() {
  const [params, setParams] = useSearchParams()
  const get = (k: string) => params.get(k) ?? ''
  const page = Math.max(1, Math.floor(Number(get('page'))) || 1)
  const size = [20, 50, 100].includes(Number(get('size'))) ? Number(get('size')) : 20
  const range = get('range')
  const eventId = get('event')
  const nodeId = get('node_id')
  const [stamp, setStamp] = useState(0)

  // 抽屉的开关不应改变列表请求，因此只依赖筛选参数
  const filterKey = FILTERS.map((k) => get(k)).join('\u0000')
  const path = useMemo(() => {
    const start = RANGES.some((r) => r.value === range) ? rangeStart(range as Range).toISOString() : toIso(get('start'))
    const end = range === 'custom' ? toIso(get('end')) : ''
    return `/events${qs({
      page,
      page_size: size,
      engine: get('engine'),
      attack_type: get('attack_type'),
      action: get('action'),
      ip: get('ip'),
      site_id: get('site_id'),
      node_id: nodeId,
      q: get('q'),
      start: range ? start : '',
      end,
    })}`
  }, [filterKey, page, size, stamp])
  const badTime = range === 'custom' && Date.parse(get('start')) > Date.parse(get('end'))
  const q = useQuery<EventPage>(badTime ? null : path)

  const update = (changes: Record<string, string>, opts?: { replace?: boolean }) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
        if (!('page' in changes) && !('event' in changes)) next.delete('page')
        return next
      },
      { replace: opts?.replace ?? true },
    )

  const refresh = () => {
    setStamp((n) => n + 1)
    void q.reload()
  }

  // 列表不自动插入新行，避免正在查看的内容移位；只提示有新事件
  const live = useLive((s) => s.events)
  const newest = live.find((e) => !nodeId || (e.node_id || 'local') === nodeId)?.id
  const counts = useMemo(() => new Map(live.map((e) => [e.id, e.repeat_count ?? 1])), [live])
  const seen = useRef(newest)
  const [arrived, setArrived] = useState(0)
  useEffect(() => {
    if (newest && newest !== seen.current) setArrived((n) => n + 1)
    seen.current = newest
  }, [newest])
  useEffect(() => setArrived(0), [q.data])

  const active = FILTERS.some((k) => get(k))
  const clear = () => update(Object.fromEntries(FILTERS.map((k) => [k, ''])))

  return (
    <div className="space-y-4">
      <Filters get={get} update={update} badTime={badTime} />
      <section className="card overflow-hidden" aria-label="攻击日志列表">
        <div className="flex min-h-12 flex-wrap items-center gap-2 border-b border-line px-5 py-2">
          <span className="mr-auto text-[13px] text-ink-2" role="status">
            {badTime ? '请调整查询范围' : arrived > 0 ? `收到 ${arrived} 条新事件` : q.data ? `更新于 ${new Date().toLocaleTimeString('zh-CN', { hour12: false })}` : ''}
          </span>
          {active && (
            <Button small variant="ghost" icon={X} onClick={clear}>
              清除筛选
            </Button>
          )}
          <Button small icon={RotateCw} disabled={badTime} loading={!badTime && q.loading && !!q.data} onClick={refresh}>
            {arrived > 0 ? '显示新事件' : '刷新'}
          </Button>
          <select aria-label="每页条数" disabled={badTime} className="input w-auto! py-0.5! text-[13px]! md:min-h-7!" value={size} onChange={(e) => update({ size: e.target.value })}>
            {[20, 50, 100].map((n) => (
              <option key={n} value={n}>
                {n} 条/页
              </option>
            ))}
          </select>
        </div>
        {!badTime && <Async
          q={{ ...q, reload: refresh }}
          skeleton={
            <div className="p-5">
              <SkeletonRows rows={12} />
            </div>
          }
        >
          {(d) => {
            const items = d.items ?? []
            if (!items.length)
              return d.total > 0 ? (
                <Empty icon={ScrollText} title="这一页没有数据" action={<Button onClick={() => update({ page: '' })}>回到第一页</Button>} />
              ) : active ? (
                <Empty icon={ScrollText} title="没有符合条件的事件" action={<Button onClick={clear}>清除筛选</Button>}>
                  请放宽时间范围或减少筛选条件。
                </Empty>
              ) : (
                <Empty
                  icon={ScrollText}
                  title="还没有攻击记录"
                  action={
                    <WriteOnly>
                      <Button variant="primary" icon={Crosshair} onClick={openDrill}>
                        一键安全演练
                      </Button>
                    </WriteOnly>
                  }
                >
                  <WriteOnly>可以运行一次安全演练，生成演示数据并确认防护生效。</WriteOnly>
                </Empty>
              )
            return (
              <>
                <div className={cx('overflow-x-auto transition-opacity', q.loading && 'opacity-70')}>
                  <table className="tbl min-w-[1080px]">
                    <caption className="sr-only">攻击事件，按时间倒序</caption>
                    <thead>
                      <tr>
                        <th scope="col">时间</th>
                        <th scope="col">源 IP</th>
                        <th scope="col">站点</th>
                        <th scope="col" className="w-[34%] min-w-64">
                          请求
                        </th>
                        <th scope="col">命中引擎</th>
                        <th scope="col">攻击类型</th>
                        <th scope="col">规则 ID</th>
                        <th scope="col">动作</th>
                        <th scope="col" className="text-right!">
                          耗时
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.map((e) => (
                        <tr key={e.id} className="cursor-pointer" onClick={() => !getSelection()?.toString() && update({ event: e.id }, { replace: false })}>
                          <td className="num whitespace-nowrap" title={dateTime(e.timestamp)}>
                            {shortDateTime(e.timestamp)}
                          </td>
                          <td>
                            <IpTag ip={e.client_ip} country={e.country} />
                          </td>
                          <td className="max-w-36" title={`${e.site_name}（${e.host}）`}>
                            <span className="block truncate">{e.site_name || '—'}</span>
                            {e.node_name && <SourceBadge name={e.node_name} />}
                          </td>
                          <td className="max-w-0">
                            <button
                              type="button"
                              title={`${e.method} ${e.uri}`}
                              aria-label={`查看报文：${e.method} ${e.uri}`}
                              className="num block w-full truncate text-left hover:underline"
                              onClick={(ev) => {
                                ev.stopPropagation()
                                update({ event: e.id }, { replace: false })
                              }}
                            >
                              <span className="text-ink-2">{e.method}</span> {e.uri}
                            </button>
                          </td>
                          <td>
                            <EngineTag engine={e.engine} />
                          </td>
                          <td>
                            <span className="inline-flex items-center gap-1.5">
                              <AttackTag type={e.attack_type} />
                              <RepeatPill count={Math.max(e.repeat_count ?? 1, counts.get(e.id) ?? 1)} />
                            </span>
                          </td>
                          <td className="num max-w-32 truncate" title={e.rule_id}>
                            {e.rule_id || '—'}
                          </td>
                          <td>
                            <ActionTag action={e.action} />
                          </td>
                          <td className="num text-right whitespace-nowrap">{dec1(e.latency_ms)} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pagination page={page} size={size} total={d.total} onPage={(p) => update({ page: p > 1 ? String(p) : '' })} />
              </>
            )
          }}
        </Async>}
      </section>
      {eventId && <EventDrawer key={eventId} id={eventId} event={q.data?.items?.find((e) => e.id === eventId)} onClose={() => update({ event: '' })} />}
    </div>
  )
}

function SourceBadge({ name }: { name: string }) {
  return <Badge icon={Server}><span className="max-w-24 truncate" title={name}><span className="sr-only">来源节点 </span>{name}</span></Badge>
}

function EventDrawer({ id, event, onClose }: { id: string; event?: AttackEvent; onClose: () => void }) {
  // 直接打开详情链接时，当前列表可能没有这条记录。
  const detail = useQuery<AttackEvent>(event ? null : `/events/${encodeURIComponent(id)}`)
  const name = event?.node_name ?? detail.data?.node_name
  const root = useRef<HTMLDivElement>(null)
  const [target, setTarget] = useState<Element | null>(null)
  useEffect(() => {
    // 共享抽屉没有站点附加信息插槽。只在本抽屉异步挂载工具栏时定位一次。
    const panel = root.current?.querySelector(':scope > dialog > .panel-right')
    if (!panel || !name) return
    const attach = () => {
      const site = panel.querySelector(':scope > header + .border-b > div > div')
      if (site) {
        setTarget(site)
        observer.disconnect()
      }
    }
    const observer = new MutationObserver(attach)
    observer.observe(panel, { childList: true })
    attach()
    return () => observer.disconnect()
  }, [name])
  return (
    <div ref={root} className="contents [&_.panel-right>header+.border-b>div>div]:flex-wrap [&_.panel-right>header+.border-b>div>div]:[overflow-wrap:anywhere]">
      <ForensicDrawer id={id} onClose={onClose} />
      {name && target && createPortal(<SourceBadge name={name} />, target)}
    </div>
  )
}

function Filters({ get, update, badTime }: { get: (k: string) => string; update: (c: Record<string, string>) => void; badTime: boolean }) {
  const sites = useSites().data?.items ?? []
  const nodes = useFleet().data?.items ?? []
  const showNodes = nodes.length > 0 || !!get('node_id')
  const range = get('range')
  const select = (label: string, key: string, options: [string, string][]) => (
    <Field label={label} className="min-w-0">
      <select className="input" value={get(key)} onChange={(e) => update({ [key]: e.target.value })}>
        <option value="">{key === 'node_id' ? '全部节点' : '全部'}</option>
        {/* 地址栏带入的值不在选项中时仍如实显示 */}
        {get(key) && !options.some(([v]) => v === get(key)) && <option value={get(key)}>{get(key)}</option>}
        {options.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
    </Field>
  )
  return (
    <section aria-label="筛选" className={cx(
      'card grid gap-5 p-4 md:grid-cols-[2fr_3fr] md:gap-6',
      range !== 'custom' && (showNodes ? 'min-[86rem]:grid-cols-[2.4fr_3fr_3fr]' : 'min-[86rem]:grid-cols-[2.4fr_3fr_2fr]'),
    )}>
      <FieldGroup title="查询条件" className="grid-cols-2">
        <TextFilter label="关键词" placeholder="URI、规则、载荷" value={get('q')} onCommit={(v) => update({ q: v })} />
        <TextFilter label="源 IP" placeholder="完整 IP 地址" value={get('ip')} onCommit={(v) => update({ ip: v })} mono />
      </FieldGroup>
      <FieldGroup title="攻击特征" className="grid-cols-3">
        {select(
          '引擎',
          'engine',
          Object.entries(ENGINES).map(([k, m]) => [k, m.label]),
        )}
        {select(
          '攻击类型',
          'attack_type',
          ATTACK_TYPES.map((t) => [t, attackLabel(t)]),
        )}
        {select(
          '动作',
          'action',
          ACTION_KEYS.map((a) => [a, actionMeta(a).label]),
        )}
      </FieldGroup>
      <div className={cx('min-w-0 md:col-span-2', range !== 'custom' && 'min-[86rem]:col-span-1')}>
        <FieldGroup title="查询范围" className={cx(
          showNodes ? 'grid-cols-3' : 'grid-cols-2',
          range === 'custom' && (showNodes ? 'xl:grid-cols-[1fr_1fr_1fr_15rem_15rem]' : 'xl:grid-cols-4'),
        )}>
          {select(
            '站点',
            'site_id',
            sites.map((s) => [s.id, s.name]),
          )}
          {showNodes && select('来源节点', 'node_id', [['local', '主控本机'], ...nodes.map((n): [string, string] => [n.id, n.name || n.id])])}
          <Field label="时间范围" className="min-w-0">
            <select className="input" value={range} onChange={(e) => update({ range: e.target.value, ...(e.target.value === 'custom' ? {} : { start: '', end: '' }) })}>
              <option value="">全部时间</option>
              {RANGES.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
              <option value="custom">自定义时间</option>
            </select>
          </Field>
          {range === 'custom' && (
            <div className="col-span-full grid gap-3 sm:grid-cols-2 xl:contents">
              <Field label="开始时间" className="min-w-0">
                <input type="datetime-local" className="input num" value={get('start')} max={get('end') || undefined} onChange={(e) => update({ start: e.target.value })} />
              </Field>
              <Field label="结束时间" className="min-w-0" error={badTime ? '开始时间晚于结束时间，请调整' : undefined}>
                <input type="datetime-local" className="input num" value={get('end')} min={get('start') || undefined} onChange={(e) => update({ end: e.target.value })} />
              </Field>
            </div>
          )}
        </FieldGroup>
      </div>
    </section>
  )
}

/** 停止输入后提交；输入法组词期间不提交 */
function TextFilter({ label, placeholder, value, onCommit, mono }: { label: string; placeholder: string; value: string; onCommit: (v: string) => void; mono?: boolean }) {
  const [text, setText] = useState(value)
  const composing = useRef(false)
  const commit = useRef(onCommit)
  commit.current = onCommit
  useEffect(() => setText(value), [value])
  useEffect(() => {
    if (text.trim() === value) return
    const id = setTimeout(() => !composing.current && commit.current(text.trim()), 350)
    return () => clearTimeout(id)
  }, [text, value])
  return (
    <Field label={label} className="min-w-0">
      <input
        type="search"
        className={cx('input', mono && 'num')}
        placeholder={placeholder}
        value={text}
        spellCheck={false}
        onCompositionStart={() => (composing.current = true)}
        onCompositionEnd={(e) => {
          composing.current = false
          setText(e.currentTarget.value)
          commit.current(e.currentTarget.value.trim())
        }}
        onChange={(e) => setText(e.target.value)}
      />
    </Field>
  )
}
