import { Crosshair, Pause, Play, Radio } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useMemo, useRef, useState } from 'react'
import { ActionTag, RepeatPill, AttackTag } from '../../components/badges'
import { openDrill } from '../../components/DrillModal'
import { Button, cx, Empty, IconButton, Panel, SkeletonRows } from '../../components/ui'
import { WriteOnly } from '../../lib/access'
import { clock } from '../../lib/format'
import { useLive } from '../../lib/live'
import type { AttackEvent } from '../../lib/types'

export function Stream({ initial, loading, onOpen, eventsURL }: { eventsURL: string; initial: AttackEvent[]; loading: boolean; onOpen: (id: string) => void }) {
  const live = useLive((s) => s.events)
  const [frozen, setFrozen] = useState<AttackEvent[] | null>(null)
  // 切回大盘时，之前已收到的事件不再重复闪烁
  const known = useRef(new Set(live.map((e) => e.id)))

  const merged = useMemo(() => {
    // 同一聚合事件可能先收到推送，随后列表返回更新的命中次数。
    const byId = new Map<string, AttackEvent>()
    for (const event of [...live, ...initial]) {
      const previous = byId.get(event.id)
      if (!previous || (event.repeat_count ?? 1) > (previous.repeat_count ?? 1)) byId.set(event.id, event)
    }
    return [...byId.values()].slice(0, 50)
  }, [live, initial])
  const list = frozen ?? merged
  const fresh = frozen ? merged.findIndex((e) => e.id === frozen[0]?.id) : 0
  const isNew = (id: string) => !known.current.has(id) && live.some((e) => e.id === id)

  return (
    <Panel
      className="xl:col-span-8"
      title="实时攻击事件流"
      icon={Radio}
      bodyClass="relative h-[400px] overflow-hidden rounded-b-card"
      actions={
        <span className="flex items-center gap-2 text-[13px] text-ink-2">
          {frozen && (fresh > 0 ? `已暂停，${fresh} 条新事件` : '已暂停')}
          <Link to={eventsURL} className="inline-flex min-h-11 items-center text-accent-text">查看日志</Link>
          <IconButton label={frozen ? '继续滚动' : '暂停滚动'} icon={frozen ? Play : Pause} onClick={() => setFrozen(frozen ? null : merged)} />
        </span>
      }
    >
      {loading ? (
        <div className="p-5">
          <SkeletonRows rows={7} className="h-11" />
        </div>
      ) : list.length === 0 ? (
        <Empty
          icon={Radio}
          title="暂无攻击事件"
          action={
            <WriteOnly>
              <Button icon={Crosshair} onClick={openDrill}>
                一键安全演练
              </Button>
            </WriteOnly>
          }
        >
          检测到攻击时会立即出现在这里。
        </Empty>
      ) : (
        <ul className="absolute inset-0 divide-y divide-line overflow-y-auto">
          {list.map((e) => (
            <li key={e.id} className={cx(isNew(e.id) && 'animate-flash')}>
              <button type="button" onClick={() => onOpen(e.id)} className="block w-full px-5 py-2.5 text-left transition-colors -outline-offset-2 hover:bg-hover">
                <span className="flex flex-wrap items-center gap-2">
                  <span className="num text-xs text-ink-3">{clock(e.timestamp)}</span>
                  <span className="inline-flex items-center gap-1.5">
                    <AttackTag type={e.attack_type} />
                    <RepeatPill count={e.repeat_count} />
                  </span>
                  <span className="ml-auto">
                    <ActionTag action={e.action} />
                  </span>
                </span>
                <span className="mt-1 flex items-baseline gap-2 text-xs text-ink-2">
                  <span className="num shrink-0 text-ink">{e.client_ip}</span>
                  <span className="num truncate">
                    {e.method} {e.uri}
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}
