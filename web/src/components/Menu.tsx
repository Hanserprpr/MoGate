import type { LucideIcon } from 'lucide-react'
import { useId, useRef, type KeyboardEvent, type ReactElement, type ReactNode } from 'react'
import { cx } from './ui'

interface Item {
  label: ReactNode
  icon?: LucideIcon
  danger?: boolean
  onSelect: () => void
}

interface Props {
  trigger: (props: { popoverTarget: string; 'aria-haspopup': 'menu' }) => ReactElement
  heading?: ReactNode
  items: Item[]
}

/** 下拉菜单。使用原生 popover，位于顶层，不受滚动容器与弹窗裁切。 */
export function Menu({ trigger, heading, items }: Props) {
  const id = useId()
  const menu = useRef<HTMLDivElement>(null)
  const anchor = useRef<HTMLSpanElement>(null)

  const place = () => {
    const m = menu.current!
    const a = anchor.current!.getBoundingClientRect()
    const { offsetWidth: w, offsetHeight: h } = m
    m.style.left = `${Math.max(8, Math.min(a.right - w, innerWidth - w - 8))}px`
    m.style.top = `${a.bottom + h + 12 > innerHeight && a.top > h + 12 ? a.top - h - 4 : a.bottom + 4}px`
  }

  const onKey = (e: KeyboardEvent) => {
    const list = [...menu.current!.querySelectorAll<HTMLElement>('[role=menuitem]')]
    const i = list.indexOf(document.activeElement as HTMLElement)
    const next = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: list.length - 1 }[e.key]
    if (next === undefined) return
    e.preventDefault()
    list.at(next % list.length)?.focus()
  }

  return (
    // 菜单常放在可点击的行内，阻止事件触发行操作
    <span ref={anchor} className="inline-flex" onClick={(e) => e.stopPropagation()}>
      {trigger({ popoverTarget: id, 'aria-haspopup': 'menu' })}
      <div
        ref={menu}
        id={id}
        popover="auto"
        role="menu"
        className="menu min-w-36"
        onKeyDown={onKey}
        onToggle={(e) => {
          if (e.newState !== 'open') return
          place()
          menu.current?.querySelector<HTMLElement>('[role=menuitem]')?.focus()
        }}
      >
        {heading && <div className="px-2.5 py-1.5 text-xs text-ink-2">{heading}</div>}
        {items.map((it, i) => (
          <button
            key={i}
            type="button"
            role="menuitem"
            tabIndex={-1}
            onClick={() => {
              menu.current?.hidePopover()
              it.onSelect()
            }}
            className={cx(
              'flex min-h-8 w-full items-center gap-2 rounded-[5px] px-2.5 text-left text-[13px] whitespace-nowrap hover:bg-hover focus-visible:bg-hover max-md:min-h-11',
              it.danger && 'text-danger-text',
            )}
          >
            {it.icon && <it.icon size={14} aria-hidden />}
            {it.label}
          </button>
        ))}
      </div>
    </span>
  )
}
