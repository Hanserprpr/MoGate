import { Select } from '../components/Select'
import { ArrowDown, ArrowUp, ChevronRight, Crosshair, Download, RotateCw, ScrollText, Server, SlidersHorizontal, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import '../styles/events-next.css'
import { useSearchParams } from 'react-router-dom'
import { ActionTag, RepeatPill, AttackTag, EngineTag, IpTag } from '../components/badges'
import { openDrill } from '../components/DrillModal'
import { ForensicDrawer } from '../components/ForensicDrawer'
import { useFleet } from '../components/Layout'
import { useSites } from '../components/SiteSelect'
import { Async, Badge, Button, cx, Empty, Field, Pagination, SkeletonRows } from '../components/ui'
import { WriteOnly } from '../lib/access'
import { COUNTRIES } from '../lib/countries'
import { toast } from '../lib/toast'
import { saveLines } from '../lib/logs'
import { api, errorText, qs } from '../lib/api'
import { dateTime, dec1, int, shortDateTime } from '../lib/format'
import { useQuery } from '../lib/hooks'
import { useLive } from '../lib/live'
import { ACTION_KEYS, actionMeta, ATTACK_TYPES, attackLabel, ENGINES } from '../lib/meta'
import { RANGES, rangeStart } from '../lib/timeline'
import type { EventPage, Range } from '../lib/types'

const extraFields = [
  ['状态码', 'status', '如 403'], ['规则 ID', 'rule_id', '精确匹配'], ['请求路径', 'path', '不含查询串'],
  ['最小耗时（ms）', 'min_latency_ms', '如 100'], ['JA3', 'ja3_hash', '完整指纹'], ['JA4', 'ja4', '完整指纹'],
] as const
const FILTERS = ['country', 'method', ...extraFields.map(([,key]) => key), 'q', 'engine', 'attack_type', 'action', 'ip', 'site_id', 'node_id', 'range', 'start', 'end']

const toIso = (local: string) => {
  const d = new Date(local)
  return Number.isNaN(d.getTime()) ? '' : d.toISOString()
}

export default function Events() {
  const [params, setParams] = useSearchParams()
  const get = (k: string) => params.get(k) ?? ''
  const page = Math.max(1, Math.floor(Number(get('page'))) || 1)
  const size = [20, 50, 100].includes(Number(get('size'))) ? Number(get('size')) : 20
  const ascending = get('page_order') === 'asc'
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
      order: ascending ? 'asc' : 'desc',
      country: get('country'),
      method: get('method'),
      ...Object.fromEntries(extraFields.map(([,key]) => [key, get(key)])),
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
  }, [filterKey, page, size, stamp, ascending])
  const badTime = range === 'custom' && Date.parse(get('start')) > Date.parse(get('end'))
  const q = useQuery<EventPage>(badTime ? null : path, { resetOnChange: true })
  const updatedAt = useMemo(() => q.data ? new Date().toLocaleTimeString('zh-CN', { hour12: false }) : '', [q.data])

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
    // 相对时间需滚动起点，path 变化会触发查询。其他情况只重载当前请求。
    if (RANGES.some((r) => r.value === range)) setStamp((n) => n + 1)
    else void q.reload()
  }

  // 列表不自动插入新行，避免正在查看的内容移位；只提示有新事件
  const live = useLive((s) => s.events)
  const newest = live[0]?.id
  const counts = useMemo(() => new Map(live.map((e) => [e.id, e.repeat_count ?? 1])), [live])
  // SSE summaries omit payloads and User-Agent. Confirm new matches against
  // the same server filter, coalescing bursts into one query by insertion order.
  const [arrived, setArrived] = useState(0)
  const latest = useRef(newest)
  latest.current = newest
  const last = useRef(newest)
  useEffect(() => {
    setArrived(0)
    last.current = newest
    if (!q.data || badTime) return
    const query = new URLSearchParams(path.split('?')[1])
    if (q.data.watermark === undefined) return
    query.set('after', String(q.data.watermark))
    query.set('page', '1')
    query.set('page_size', '1')
    const ctl = new AbortController()
    let pending = false
    const timer = setInterval(async () => {
      const id = latest.current
      if (pending || !id || id === last.current || document.hidden) return
      pending = true
      try {
        const data = await api.get<EventPage>('/events?' + query, ctl.signal)
        if (!ctl.signal.aborted) {
          last.current = id
          setArrived(data.total)
        }
      } catch { /* Retry on the next tick without moving the list. */ }
      finally { pending = false }
    }, 3000)
    return () => { clearInterval(timer); ctl.abort() }
  }, [path, q.data, badTime])
  const [exporting, setExporting] = useState(false)
  const exportRows = async () => {
    if (!q.data || exporting) return
    const query = new URLSearchParams(path.split('?')[1])
    query.set('page_size', '500')
    if (q.data.watermark) query.set('through', String(q.data.watermark))
    setExporting(true)
    try {
      const rows = new Map<string, NonNullable<EventPage['items']>[number]>()
      for (let page = 1; page <= 20; page++) {
        query.set('page', String(page))
        const data = await api.get<EventPage>('/events?' + query)
        if (data.total > 10000) throw new Error('超过 10,000 条，请缩小时间范围后导出')
        for (const row of data.items ?? []) rows.set(row.id, row)
        if (page * 500 >= data.total) {
          if (rows.size !== data.total) throw new Error('数据已变化，请刷新后重新导出')
          saveLines('events', [...rows.values()])
          break
        }
      }
    } catch (err) { toast.error(errorText(err)) }
    finally { setExporting(false) }
  }

  const active = FILTERS.some((k) => get(k))
  const [reset, setReset] = useState(0)
  const clear = () => {
    setReset((n) => n + 1)
    update(Object.fromEntries(FILTERS.map((k) => [k, ''])))
  }

  return (
    <div className="events-next">
      <section className="card overflow-hidden" aria-label="攻击日志列表">
        <Filters get={get} update={update} badTime={badTime} reset={reset} />
        <div className="events-tools flex min-h-12 flex-wrap items-center gap-2 border-y border-line px-3 py-2 sm:px-5">
          <span className="mr-auto flex flex-wrap items-center gap-x-3 text-[13px] text-ink-2 max-sm:w-full" role="status">
            {q.data && !badTime && <span>共 <strong className="num text-ink">{int(q.data.total)}</strong> 条</span>}
            {badTime ? '请调整查询范围' : q.loading ? '正在查询…' : arrived > 0 ? <span className="text-accent-text">收到 {arrived} 条新事件</span> : updatedAt && `更新于 ${updatedAt}`}
          </span>
          <Button small icon={Download} disabled={!q.data?.total || badTime || q.loading} loading={exporting}
            title="导出筛选范围内的事件摘要，最多 10,000 条 JSONL" onClick={exportRows}>导出筛选结果</Button>
          <Button small variant="ghost" icon={ascending ? ArrowUp : ArrowDown} aria-pressed={ascending}
            title="按全部筛选结果的时间排序" onClick={() => update({ page_order: ascending ? '' : 'asc' })}>
            {ascending ? '最早优先' : '最新优先'}
          </Button>
          {active && (
            <Button small variant="ghost" icon={X} onClick={clear}>
              清除筛选
            </Button>
          )}
          <Button small icon={RotateCw} disabled={badTime || q.loading} loading={!badTime && q.loading && !!q.data} onClick={() => {
            if (arrived && (page !== 1 || ascending)) update({page: '', page_order: ''})
            else refresh()
          }}>
            {arrived > 0 ? '显示新事件' : '刷新'}
          </Button>
          <Select aria-label="每页条数" disabled={badTime} className="w-auto! py-0.5! text-[13px] md:min-h-7" value={size} onValue={(choice) => update({ size: choice })}>
            {[20, 50, 100].map((n) => (
              <option key={n} value={n}>
                {n} 条/页
              </option>
            ))}
          </Select>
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
                <table className={cx('tbl events-table table-fixed transition-opacity', q.loading && 'opacity-70')}>
                  <caption className="sr-only">攻击事件，按时间{ascending ? '升序' : '降序'}</caption>
                  <thead>
                    <tr>
                      <th scope="col" className="w-25">时间</th>
                      <th scope="col" className="w-[19%]">源 IP / 地区</th>
                      <th scope="col">站点 / 请求</th>
                      <th scope="col" className="w-[16%]">攻击类型</th>
                      <th scope="col" className="w-[17%]">命中引擎 / 规则 ID</th>
                      <th scope="col" className="w-42">动作 / 耗时</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((e) => (
                      <tr
                        key={e.id}
                        className="cursor-pointer"
                        onClick={(ev) => {
                          if (getSelection()?.toString()) return
                          ev.currentTarget.querySelector('button')?.focus({ preventScroll: true })
                          update({ event: e.id }, { replace: false })
                        }}
                      >
                        <td className="events-time num" title={dateTime(e.timestamp)}>
                          <span>{shortDateTime(e.timestamp).split(' ')[1]}</span>
                          <span className="text-xs text-ink-2">{shortDateTime(e.timestamp).split(' ')[0]}</span>
                        </td>
                        <td className="events-ip">
                          <IpTag ip={e.client_ip} country={e.country} />
                        </td>
                        <td className="events-target">
                          <span className="flex items-center gap-2">
                            <span className="truncate font-medium" title={`${e.site_name}（${e.host}）`}>{e.site_name || e.host || '—'}</span>
                            {e.node_name && <Badge icon={Server}><span className="max-w-20 truncate" title={e.node_name}><span className="sr-only">来源节点 </span>{e.node_name}</span></Badge>}
                          </span>
                          <button
                            type="button"
                            title={`${e.method} ${e.uri}`}
                            aria-label={e.engine === 'botmonitor' ? `查看观察摘要 ${e.uri}` : `查看报文：${e.method} ${e.uri}`}
                            className="num mt-1 block w-full truncate text-left text-xs text-ink-2 hover:underline"
                            onClick={(ev) => {
                              ev.stopPropagation()
                              ev.currentTarget.focus({ preventScroll: true })
                              update({ event: e.id }, { replace: false })
                            }}
                          >
                            <span className="text-cyber-text">{e.method}</span> {e.uri}
                          </button>
                        </td>
                        <td className="events-kind">
                          <span className="inline-flex flex-wrap items-center gap-1.5">
                            <AttackTag type={e.attack_type} />
                            <RepeatPill count={Math.max(e.repeat_count ?? 1, counts.get(e.id) ?? 1)} />
                          </span>
                        </td>
                        <td className="events-engine">
                          <EngineTag engine={e.engine} />
                          <span className="num block truncate text-xs text-ink-2" title={e.rule_id}>
                            <span className="sr-only">规则 ID </span>{e.rule_id || '—'}
                          </span>
                        </td>
                        <td className="events-action">
                          <span className="flex items-center justify-between gap-1">
                            <span className="grid justify-items-start gap-1">
                              <span className="flex items-center gap-1"><ActionTag action={e.action} />{e.status_code > 0 && <span className="num text-xs whitespace-nowrap">{e.status_code}</span>}</span>
                              <span className="num text-xs text-ink-2">{dec1(e.latency_ms)} ms</span>
                            </span>
                            <ChevronRight size={15} className="text-ink-3" aria-hidden />
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <Pagination page={page} size={size} total={d.total} onPage={(p) => update({ page: p > 1 ? String(p) : '' })} />
              </>
            )
          }}
        </Async>}
      </section>
      {eventId && <ForensicDrawer key={eventId} id={eventId} nodeName={q.data?.items?.find((e) => e.id === eventId)?.node_name} onClose={() => update({ event: '' })} />}
    </div>
  )
}

function Filters({ get, update, badTime, reset }: {
  get: (k: string) => string
  update: (c: Record<string, string>) => void
  badTime: boolean
  reset: number
}) {
  const [expanded, setExpanded] = useState(false)
  const sites = useSites().data?.items ?? []
  const nodes = useFleet().data?.items ?? []
  const showNodes = nodes.length > 0 || !!get('node_id')
  const range = get('range')
  const advanced: [string, string, [string, string][]][] = [
    ['来源国家 / 地区', 'country', COUNTRIES.map(c => [c.code, c.name + ' · ' + c.code])],
    ['请求方法', 'method', ['GET','POST','PUT','DELETE','PATCH','OPTIONS','HEAD','CONNECT','TRACE'].map(v => [v,v])],
    ['引擎', 'engine', [['coraza,custom','Coraza 与自定义规则'], ['cc,challenge','CC 与人机验证'], ...Object.entries(ENGINES).map(([k, m]): [string,string] => [k, m.label])]],
    ['攻击类型', 'attack_type', ATTACK_TYPES.map((t) => [t, attackLabel(t)])],
    ['动作', 'action', [...ACTION_KEYS, 'challenged', 'allowed'].map((a) => [a, actionMeta(a).label])],
  ]
  if (showNodes) advanced.push(['来源节点', 'node_id', [['local', '主控本机'], ...nodes.map((n): [string, string] => [n.id, n.name || n.id])]])
  const active = [['源 IP', 'ip', get('ip')], ...extraFields.map(([label,key]) => [label,key,get(key)]), ...advanced.map(([label, key, options]) =>
    [label, key, options.find(([v]) => v === get(key))?.[1] ?? get(key)]
  )].filter(([,key]) => get(key))
  const select = (label: string, key: string, options: [string, string][]) => (
    <Field key={key} label={label} className="min-w-0">
      <Select value={get(key)} onValue={(choice) => update({ [key]: choice })}>
        <option value="">{key === 'node_id' ? '全部节点' : '全部' + label}</option>
        {/* 地址栏带入的值不在选项中时仍如实显示 */}
        {get(key) && !options.some(([v]) => v === get(key)) && <option value={get(key)}>{get(key)}</option>}
        {options.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </Select>
    </Field>
  )
  return (
    <section aria-label="筛选" className="space-y-3 p-3 sm:p-5">
      <div className="events-filters grid items-end gap-3">
        <TextFilter key={reset} label="关键词" placeholder="搜索 IP、URI、规则、载荷" value={get('q')} onCommit={(v) => update({ q: v })} />
        {select('站点', 'site_id', sites.map((s) => [s.id, s.name]))}
        <Field label="时间范围" className="min-w-0">
          <Select value={range} onValue={(choice) => update({ range: choice, ...(choice === 'custom' ? {} : { start: '', end: '' }) })}>
            <option value="">全部时间</option>
            {RANGES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
            <option value="custom">自定义时间</option>
          </Select>
        </Field>
        <Button icon={SlidersHorizontal} aria-controls="events-advanced" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
          {expanded ? '收起筛选' : '更多筛选'}{active.length > 0 && <span className="num text-accent-text">{active.length}</span>}
        </Button>
      </div>
      {range === 'custom' && (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="开始时间" className="min-w-0">
            <input type="datetime-local" className="input num" value={get('start')} max={get('end') || undefined} onChange={(e) => update({ start: e.target.value })} />
          </Field>
          <Field label="结束时间" className="min-w-0" error={badTime ? '开始时间晚于结束时间，请调整' : undefined}>
            <input type="datetime-local" className="input num" value={get('end')} min={get('start') || undefined} onChange={(e) => update({ end: e.target.value })} />
          </Field>
        </div>
      )}
      <div id="events-advanced" hidden={!expanded}>
        <div className={cx('grid grid-cols-2 gap-3', showNodes ? 'lg:grid-cols-5' : 'lg:grid-cols-4')}>
          <TextFilter key={reset} label="源 IP" placeholder="完整 IP 地址" value={get('ip')} onCommit={(v) => update({ ip: v })} mono />
          {advanced.map(([label, key, options]) => select(label, key, options))}
          {extraFields.map(([label,key,placeholder]) => <TextFilter key={reset + key} label={label} placeholder={placeholder} value={get(key)} onCommit={v => update({ [key]: v })} mono />)}
        </div>
      </div>
      {!expanded && active.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {active.map(([label, key, value]) => (
            <button key={key} type="button" className="inline-flex min-h-8 max-w-full items-center gap-2 rounded-control bg-accent-soft px-2 text-[13px] text-accent-text hover:underline max-md:min-h-11"
              aria-label={`移除筛选：${label} ${value}`} onClick={() => update({ [key]: '' })}>
              <span className="truncate">{label} · {value}</span><X size={14} className="shrink-0" aria-hidden />
            </button>
          ))}
        </div>
      )}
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
