import { SitePicker, useSitePick } from '../../components/SitePicker'
import { useSites } from '../../components/SiteSelect'
import { DoorOpen, Hourglass, MonitorPlay, SlidersHorizontal, Users } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { confirmAction } from '../../components/Feedback'
import { SaveBar } from '../../components/SaveBar'
import { WaitingRoomFields } from '../../components/SiteFeatures'
import { Async, Badge, Bar, Button, cx, Empty, Panel, Skeleton, Switch, tone } from '../../components/ui'
import { useAccess, WriteOnly, WriteFields } from '../../lib/access'
import { api, ApiError } from '../../lib/api'
import { collect } from '../../lib/form'
import { duration, int, shortDateTime } from '../../lib/format'
import { useAction, useDebounced, useForm, useQuery } from '../../lib/hooks'
import { roomErrors, shieldEnabled, waitingRoom } from '../../lib/site'
import { roomStats } from '../../lib/roomStats'
import { watchRooms, type RoomFeed } from '../../lib/roomFeed'
import type { Settings, Site, WaitingRoomConfig } from '../../lib/types'
import { renderWaitingPage } from '../../lib/waitingpage'

const isActive = (s: Site) => s.enabled && !!s.waiting_room?.enabled && s.mode !== 'bypass'

function useRoomFeed(sites: Site[] | null | undefined) {
  // Replacing a deployment must discard the previous node's measurements.
  const scope = (sites ?? []).filter(isActive).map(s => JSON.stringify([s.id, s.node_id, s.updated_at])).join(',')
  const [feed, setFeed] = useState<RoomFeed & { scope: string }>({ scope: '' })
  const current = useRef<ReturnType<typeof watchRooms> | null>(null)
  useEffect(() => {
    if (!scope) {
      setFeed({ scope: '' })
      return
    }
    const watcher = watchRooms(api.get, next => setFeed({ scope, ...next }))
    current.current = watcher
    return () => {
      watcher.dispose()
      current.current = null
    }
  }, [scope])
  const live: RoomFeed = scope && feed.scope === scope ? feed : {}
  return { live, refresh: () => current.current?.refresh() }
}

export function WaitingRoomTab() {
  const q = useSites(30_000)

  const update = (next: Site) => q.setData((d) => ({ items: (d.items ?? []).map((s) => (s.id === next.id ? { ...s, ...next, requests_24h: s.requests_24h, blocked_24h: s.blocked_24h } : s)) }))

  return (
    <Async q={q} skeleton={<Skeleton className="h-96" />}>
      {({ items }) => (items?.length ? <Rooms items={items} onUpdate={update} /> : <NoSites />)}
    </Async>
  )
}

const configured = (s: Site) => waitingRoom(s).enabled

function Rooms({ items, onUpdate }: { items: Site[]; onUpdate: (s: Site) => void }) {
  const { live, refresh } = useRoomFeed(items)
  const [site, pick] = useSitePick(items, configured)
  // 编辑中的内容按站点保存，供预览使用
  const [drafts, setDrafts] = useState<Record<string, WaitingRoomConfig | null>>({})
  const setDraft = useCallback((id: string, draft: WaitingRoomConfig | null) => setDrafts((d) => ({ ...d, [id]: draft })), [])
  const queued = (s: Site) => (isActive(s) && live.samples?.get(s.id)?.queued_users) || 0
  const others = items.filter((s) => s.id !== site.id && queued(s) > 0)
  return (
    <div className="module-stack">
      <SitePicker items={items} site={site} onPick={pick} on={configured} what="等候室"
        state={(s) => (queued(s) ? `${int(queued(s))} 个会话排队` : configured(s) ? '已启用' : '未启用')} />
      {live.error && (
        <div role="alert" className="flex flex-wrap items-center gap-2 rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
          <span className="flex-1">无法刷新等候室人数。{live.error}</span>
          <Button small variant="ghost" onClick={refresh}>重试</Button>
        </div>
      )}
      {others.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
          <span>其他站点正在排队</span>
          {others.map((s) => <Button key={s.id} small className="max-md:min-h-11!" onClick={() => pick(s.id)}>{s.name} · {int(queued(s))}</Button>)}
        </div>
      )}
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_min(48%,30rem)]">
        <div className="min-w-0 space-y-4">
          {live.legacy && <p className="text-xs text-ink-2">主控未提供实时统计，当前每 5 秒刷新站点数据。</p>}
          {items.map((s) => (
            <RoomCard key={s.id} active={s.id === site.id} site={s} onUpdate={onUpdate} onDraft={setDraft} live={live} onReload={refresh} />
          ))}
          <div className="space-y-1 text-[13px] leading-5 text-ink-2">
            <p><strong className="font-medium text-ink">前台在线</strong>统计已收到前台心跳的会话。多个标签页共享一张通行证时只计一次。</p>
            <p><strong className="font-medium text-ink">有效通行</strong>包含临时名额和前台在线会话。首次放行最多占位 15 秒，收到心跳后转为正式占位。最后一次心跳后最多 45 秒释放名额。</p>
          </div>
        </div>
        <Preview name={site.name} config={drafts[site.id] ?? waitingRoom(site)} />
      </div>
    </div>
  )
}

export const NoSites = () => (
  <div className="card">
    <Empty
      icon={Hourglass}
      title="还没有防护站点"
      action={
        <WriteOnly>
          <Link to="/sites" className="text-accent-text underline underline-offset-2">
            前往新建站点
          </Link>
        </WriteOnly>
      }
    >
      这项防护按站点配置，请先添加一个站点。
    </Empty>
  </div>
)

interface RoomCardProps {
  /** 是否为当前所选站点。切到其他站点时只隐藏，未保存的配置仍保留 */
  active: boolean
  site: Site
  onUpdate: (s: Site) => void
  onDraft: (id: string, c: WaitingRoomConfig | null) => void
  live: RoomFeed
  onReload: () => Promise<void> | undefined
}

function RoomCard({ active, site: s, onUpdate, onDraft, live, onReload }: RoomCardProps) {
  const { readOnly } = useAccess()
  const [open, setOpen] = useState(false)
  const draft = useCallback((c: WaitingRoomConfig) => onDraft(s.id, c), [s.id, onDraft])
  const room = waitingRoom(s)
  const enabled = isActive(s)
  const shield = shieldEnabled(s.bot_challenge)
  const { pending, run } = useAction()
  const { data, online, label, partial, canClear } = roomStats(s, live.samples?.get(s.id) ?? null)
  const status = !enabled ? '' : live.error ? '读取失败' : !live.samples ? '读取中' : label
  const capacity = data?.max_concurrent || room.max_concurrent
  const load = data ? data.active_users / capacity : 0
  const color = load >= 1 ? '--status-danger' : load >= 0.8 ? '--status-warning' : '--engine-waiting'

  const put = async (waiting_room: WaitingRoomConfig) => {
    const next = await api.put<Site>(`/sites/${s.id}`, { waiting_room })
    onUpdate(next)
  }

  const clear = async () => {
    if (!data || !canClear || pending) return
    const ok = await confirmAction({
      title: `清空「${s.name}」的等候队列？`,
      body: `${s.node_id === '*' ? '此操作影响主控和全部节点。' : ''}最近统计有 ${int(data.queued_users)} 个排队会话、${int(data.active_users)} 个有效通行会话${online == null ? '（前台在线未上报）' : `（其中前台在线 ${int(online)} 个）`}。执行时将清空队列并收回全部有效通行凭证，包括后台页面的凭证。再次访问时需重新获取通行资格。`,
      action: '清空队列',
      danger: true,
    })
    if (!ok) return
    await run('clear', async () => {
      try {
        const result = await api.post(`/sites/${s.id}/waiting-room/clear`)
        if (result == null) throw new Error()
      } catch (e) {
        if (e instanceof ApiError && e.status >= 400 && e.status < 500) throw e
        throw new Error('未收到完整回执，清空结果未知。请先核对各节点人数，不要重复清空。')
      } finally {
        await onReload()
      }
    }, `「${s.name}」的队列已清空，通行凭证已收回`)
  }

  if (!active && !open) return null
  return (
    <article hidden={!active} className="card @container" style={tone(room.enabled ? '--engine-waiting' : '--text-muted')} aria-label={s.name}>
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2 px-5 pt-5">
        <span className="tile">
          <Hourglass size={17} aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h2 className="truncate font-semibold">{s.name}</h2>
          <p className="num truncate text-xs text-ink-2">{(s.domains ?? []).join(', ')}</p>
        </div>
        {!!data?.queued_users && <Badge tone="warn">排队中</Badge>}
        {room.enabled && !s.enabled && <Badge>站点已停用</Badge>}
        {room.enabled && s.enabled && s.mode === 'bypass' && <Badge>已旁路</Badge>}
        <Switch
          label={`为 ${s.name} 启用等候室`}
          checked={room.enabled}
          disabled={readOnly || !!pending}
          onChange={(enabled) => run('toggle', () => put({ ...room, enabled }), `「${s.name}」已${enabled ? '启用' : '停用'}等候室`)}
        />
      </header>

      {enabled && (status || data?.sampled_at || data?.total_nodes) && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-5 pt-3 text-xs text-ink-2">
          <span role="status" className="text-warn-text empty:hidden">{status}{partial && ' · 仅含已上报节点'}</span>
          {data?.total_nodes != null && <span>已上报 {data.reporting_nodes} / {data.total_nodes} 个节点</span>}
          {data?.sampled_at && <span>{data.total_nodes ? '最早采样' : '采样'} {shortDateTime(data.sampled_at)}</span>}
        </div>
      )}
      <dl className={cx('grid grid-cols-[1fr_1.3fr] gap-x-4 gap-y-3 px-5 py-4 @min-[31rem]:grid-cols-[1fr_1.5fr_1fr_1fr]', !room.enabled && 'grayscale')}>
        <div>
          <dt className="text-[13px] text-ink-2">前台在线</dt>
          <dd className="flex flex-wrap items-baseline gap-x-1">
            <span className="num text-xl font-semibold">{online == null ? '—' : int(online)}</span>
            {data && online == null && <span className="text-xs text-ink-2">未上报</span>}
          </dd>
        </div>
        <div>
          <dt className="text-[13px] text-ink-2">有效通行 / 上限</dt>
          <dd className="num text-xl font-semibold">
            {data ? int(data.active_users) : '—'}
            {(data || s.node_id !== '*') && <span className="text-sm font-normal text-ink-2"> / {int(capacity)}</span>}
            {data && <span className="mt-1 block"><Bar ratio={load} color={color} /></span>}
          </dd>
        </div>
        <Stat label={partial ? '排队小计' : '正在排队'} value={data ? int(data.queued_users) : '—'} warn={!!data?.queued_users} />
        <Stat label="平均等待" value={data?.avg_wait_sec == null ? '—' : duration(data.avg_wait_sec)} />
      </dl>

      <footer className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3">
        <Button small icon={SlidersHorizontal} aria-expanded={open} onClick={() => {
          setOpen(!open)
          if (open) onDraft(s.id, null)
        }}>
          {open ? '收起配置' : readOnly ? '查看配置' : '编辑配置'}
        </Button>
        <WriteOnly>
          <Button small icon={DoorOpen} loading={pending === 'clear'} disabled={!!pending || !canClear} onClick={clear}>
            {pending === 'clear' ? '等待清空回执…' : '一键清空队列'}
          </Button>
        </WriteOnly>
        <span className="ml-auto text-xs wrap-anywhere text-ink-2">
          对 <span className="num text-ink">{room.path_pattern}</span> 生效，临时占位 {duration(Math.min(15, room.session_ttl_sec))}，心跳超时 {duration(Math.min(45, room.session_ttl_sec))}
          {enabled && s.mode === 'protect' && (shield ? '，全站五秒盾已开启' : room.require_challenge && '，入场需验证')}
        </span>
      </footer>
      {open && <WriteFields><Editor room={room} shield={shield} onSave={put} onDraft={draft} /></WriteFields>}
    </article>
  )
}

const Stat = ({ label, value, warn }: { label: string; value: string; warn?: boolean }) => (
  <div>
    <dt className="text-[13px] text-ink-2">{label}</dt>
    <dd className={cx('num text-xl font-semibold', warn && 'text-warn-text')}>{value}</dd>
  </div>
)

function Editor({ room, shield, onSave, onDraft }: { room: WaitingRoomConfig; shield: boolean; onSave: (c: WaitingRoomConfig) => Promise<void>; onDraft: (c: WaitingRoomConfig) => void }) {
  const form = useForm(room, (f) => collect(roomErrors(f)))
  const { f } = form
  useEffect(() => onDraft(f), [f, onDraft])
  return (
    <form
      ref={form.ref}
      noValidate
      className="space-y-4 border-t border-line p-5"
      onSubmit={(e) => {
        e.preventDefault()
        // 启用状态由卡片上的开关单独保存，以最新值为准
        void form.submit((v) => onSave({ ...v, path_pattern: v.path_pattern.trim(), enabled: room.enabled }), '等候室配置已保存')
      }}
    >
      <WaitingRoomFields value={f} shield={shield} onChange={form.set} errors={form.errors} />
      <SaveBar form={form} label="保存配置" />
    </form>
  )
}

function Preview({ name, config }: { name: string; config: WaitingRoomConfig }) {
  const settings = useQuery<Settings>(useAccess().admin ? '/system/settings' : null)
  const { custom_title, custom_subtitle } = useDebounced(config, 250)
  return (
    <Panel title="排队页面预览" icon={MonitorPlay} color="--engine-waiting" className="xl:sticky xl:top-18" actions={<span className="truncate text-[13px] text-ink-2">{name}</span>}>
      <div className="overflow-hidden rounded-control border border-line-strong">
        <iframe title="等候室页面预览" sandbox="" srcDoc={renderWaitingPage({ custom_title, custom_subtitle }, settings.data?.page_theme, name)} className="block h-[26rem] w-full" />
      </div>
      <p className="mt-3 flex items-start gap-2 text-xs text-ink-2">
        <Users size={14} className="mt-0.5 shrink-0" aria-hidden />
        预览中的人数和时间为模拟数据。实际页面每 2 秒查询一次排队位置，轮到时自动进入站点。
      </p>
    </Panel>
  )
}
