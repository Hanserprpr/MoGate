import { useSites } from '../../components/SiteSelect'
import { DoorOpen, Hourglass, MonitorPlay, SlidersHorizontal, Users } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { confirmAction } from '../../components/Feedback'
import { SaveBar } from '../../components/SaveBar'
import { WaitingRoomFields } from '../../components/SiteFeatures'
import { Async, Badge, Bar, Button, cx, Empty, Panel, Skeleton, Switch, tone } from '../../components/ui'
import { useAccess, WriteOnly, WriteFields } from '../../lib/access'
import { api } from '../../lib/api'
import { collect } from '../../lib/form'
import { duration, int } from '../../lib/format'
import { useAction, useDebounced, useForm, useQuery } from '../../lib/hooks'
import { roomErrors, roomStats, waitingRoom } from '../../lib/site'
import type { Settings, Site, WaitingRoomConfig, WaitingRoomStats } from '../../lib/types'
import { renderWaitingPage } from '../../lib/waitingpage'

export function WaitingRoomTab() {
  const q = useSites(30_000)
  const [selected, setSelected] = useState<string | null>(null)
  const [draft, setDraft] = useState<WaitingRoomConfig | null>(null)

  const update = (next: Site) => q.setData((d) => ({ items: (d.items ?? []).map((s) => (s.id === next.id ? { ...s, ...next, requests_24h: s.requests_24h, blocked_24h: s.blocked_24h } : s)) }))

  return (
    <Async q={q} skeleton={<Skeleton className="h-96" />}>
      {({ items }) => {
        if (!items?.length) return <NoSites />
        const current = items.find((s) => s.id === selected) ?? items.find((s) => waitingRoom(s).enabled) ?? items[0]
        return (
          <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_min(48%,30rem)]">
            <div className="space-y-4">
              {items.map((s) => (
                <RoomCard
                  key={s.id}
                  site={s}
                  current={s.id === current.id}
                  open={s.id === selected}
                  onSelect={() => {
                    setDraft(null)
                    setSelected(s.id === selected ? null : s.id)
                  }}
                  onUpdate={update}
                  onDraft={setDraft}
                  onReload={q.reload}
                />
              ))}
            </div>
            <Preview name={current.name} config={draft ?? waitingRoom(current)} />
          </div>
        )
      }}
    </Async>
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
  site: Site
  /** 右侧预览正在展示该站点 */
  current: boolean
  open: boolean
  onSelect: () => void
  onUpdate: (s: Site) => void
  onDraft: (c: WaitingRoomConfig) => void
  onReload: () => void
}

function RoomCard({ site: s, current, open, onSelect, onUpdate, onDraft, onReload }: RoomCardProps) {
  const { readOnly } = useAccess()
  const room = waitingRoom(s)
  const live = useQuery<WaitingRoomStats>(room.enabled ? `/sites/${s.id}/waiting-room/stats` : null, { interval: 5000 })
  const { pending, run } = useAction()
  const list = roomStats(s)
  const active = room.enabled ? (live.data?.active_users ?? list.active) : 0
  const queued = room.enabled ? (live.data?.queued_users ?? list.queued) : 0
  const wait = live.data?.avg_wait_sec ?? 0
  const load = active / room.max_concurrent
  const color = load >= 1 ? '--status-danger' : load >= 0.8 ? '--status-warning' : '--engine-waiting'

  const put = async (waiting_room: WaitingRoomConfig) => onUpdate(await api.put<Site>(`/sites/${s.id}`, { waiting_room }))

  const clear = async () => {
    const ok = await confirmAction({
      title: `清空「${s.name}」的等候队列？`,
      body: `将移除 ${int(queued)} 位排队访客，并收回 ${int(active)} 位访客的通行资格。他们下次请求时会重新进入等候室。`,
      action: '清空队列',
      danger: true,
    })
    if (!ok || !(await run('clear', () => api.post(`/sites/${s.id}/waiting-room/clear`), `「${s.name}」的队列已清空`))) return
    void live.reload()
    onReload()
  }

  return (
    <article className={cx('card @container', current && 'border-(--tone)/45!')} style={tone(room.enabled ? '--engine-waiting' : '--text-muted')} aria-label={s.name}>
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2 px-5 pt-5">
        <span className="tile">
          <Hourglass size={17} aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h2 className="truncate font-semibold">{s.name}</h2>
          <p className="num truncate text-xs text-ink-2">{(s.domains ?? []).join(', ')}</p>
        </div>
        {room.enabled && queued > 0 && <Badge tone="warn">正在排队</Badge>}
        {room.enabled && !s.enabled && <Badge>站点已停用</Badge>}
        <Switch
          label={`为 ${s.name} 启用等候室`}
          checked={room.enabled}
          disabled={readOnly || !!pending}
          onChange={(enabled) => run('toggle', () => put({ ...room, enabled }), `「${s.name}」已${enabled ? '启用' : '停用'}等候室`)}
        />
      </header>

      <div className={cx('grid grid-cols-2 gap-x-6 gap-y-4 px-5 py-4 @min-[31rem]:grid-cols-[1fr_auto_auto]', !room.enabled && 'grayscale')}>
        <div className="self-end @max-[31rem]:col-span-full">
          <p className="mb-1.5 flex items-baseline justify-between gap-3 text-[13px] text-ink-2">
            活跃通行人数
            <span>
              <b className="num text-xl font-semibold text-ink">{int(active)}</b>
              <span className="num"> / {int(room.max_concurrent)}</span>
            </span>
          </p>
          <span className="block [&>span]:h-2.5">
            <Bar ratio={load} color={color} />
          </span>
        </div>
        <Stat label="当前排队人数" value={int(queued)} warn={queued > 0} />
        <Stat label="平均等待" value={duration(wait)} />
      </div>

      <footer className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3">
        <Button small icon={SlidersHorizontal} aria-expanded={open} onClick={onSelect}>
          {open ? '收起配置' : readOnly ? '查看配置' : '编辑配置'}
        </Button>
        <WriteOnly>
          <Button small icon={DoorOpen} loading={pending === 'clear'} disabled={!room.enabled || active + queued === 0} onClick={clear}>
            一键清空队列
          </Button>
        </WriteOnly>
        <span className="ml-auto text-xs wrap-anywhere text-ink-2">
          对 <span className="num text-ink">{room.path_pattern}</span> 生效，通行有效期 {duration(room.session_ttl_sec)}
        </span>
      </footer>
      {open && <WriteFields><Editor room={room} onSave={put} onDraft={onDraft} /></WriteFields>}
    </article>
  )
}

const Stat = ({ label, value, warn }: { label: string; value: string; warn?: boolean }) => (
  <div className="min-w-24 self-end">
    <p className="text-[13px] text-ink-2">{label}</p>
    <p className={cx('num text-xl leading-snug font-semibold', warn && 'text-warn-text')}>{value}</p>
  </div>
)

function Editor({ room, onSave, onDraft }: { room: WaitingRoomConfig; onSave: (c: WaitingRoomConfig) => Promise<void>; onDraft: (c: WaitingRoomConfig) => void }) {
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
        void form.submit((v) => onSave({ ...v, path_pattern: v.path_pattern.trim(), enabled: room.enabled }), '等候室配置已保存并生效')
      }}
    >
      <WaitingRoomFields value={f} onChange={form.set} errors={form.errors} />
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
