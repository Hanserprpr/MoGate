import { flag } from '../lib/countries'
import { actionMeta, attackColor, attackLabel, engineMeta, ipRegion } from '../lib/meta'
import { Badge, tone } from './ui'

export function EngineTag({ engine, full }: { engine: string; full?: boolean }) {
  const m = engineMeta(engine)
  if (engine === 'semantic' || engine === 'vibeguard') {
    return (
      <span className="attack-tag gap-1" style={tone(m.color)}>
        <m.icon size={14} aria-hidden />
        {full ? m.label : m.short}
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-[13px] whitespace-nowrap">
      <m.icon size={14} style={{ color: `var(${m.color})` }} aria-hidden />
      {full ? m.label : m.short}
    </span>
  )
}

export function ActionTag({ action }: { action: string }) {
  const m = actionMeta(action)
  return (
    <Badge tone={m.tone} icon={m.icon}>
      {m.label}
    </Badge>
  )
}

export function RepeatPill({ count = 1 }: { count?: number }) {
  if (!(count > 1)) return null
  return (
    <span title={`聚合命中 ${count} 次`} className="num shrink-0 rounded-full border border-line bg-subtle px-1.5 text-xs text-ink-2">
      ×{count}
    </span>
  )
}

export const AttackTag = ({ type }: { type: string }) => (
  <span className="attack-tag" style={tone(attackColor(type))}>
    {attackLabel(type)}
  </span>
)

/** 国旗与 ISO 代码，地区名由调用方展示 */
export function Flag({ code }: { code: string }) {
  const emoji = flag(code)
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5" aria-hidden>
      {emoji && <span className="text-base leading-none">{emoji}</span>}
      <span className="num rounded bg-subtle px-1 text-[11px] leading-4 text-ink-2">{code === 'LOCAL' ? 'LAN' : code || '--'}</span>
    </span>
  )
}

export function IpTag({ ip, country }: { ip: string; country: string }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span className="num">{ip}</span>
      <span className="text-xs text-ink-3">{ipRegion(ip, country)}</span>
    </span>
  )
}
