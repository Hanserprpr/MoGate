import * as Radix from '@radix-ui/react-select'
import { Check, ChevronDown, ChevronUp } from 'lucide-react'
import { Children, isValidElement, useState, type AriaAttributes, type ReactNode } from 'react'
import { useMediaQuery } from '../lib/hooks'
import { cx } from './ui'

interface SelectProps extends AriaAttributes {
  id?: string
  className?: string
  value: string | number
  onValue: (value: string) => void
  disabled?: boolean
  children: ReactNode
}

// Radix 保留空字符串用于清空选择。所有值统一加前缀，避免与站点 ID 等业务值冲突。
const encode = (value: string | number) => ':' + value

function menuItems(children: ReactNode) {
  return Children.map(children, (child): ReactNode => {
    if (!isValidElement<{ label?: string; value?: string | number; disabled?: boolean; children: ReactNode }>(child)) return null
    const { label, value, disabled, children: text } = child.props
    if (child.type === 'optgroup') {
      return (
        <Radix.Group>
          <Radix.Label className="px-2.5 py-1 text-xs font-medium text-ink-2">{label}</Radix.Label>
          {menuItems(text)}
        </Radix.Group>
      )
    }
    return (
      <Radix.Item value={encode(value ?? String(text))} disabled={disabled} className="select-option">
        <Radix.ItemText>{text}</Radix.ItemText>
        <Radix.ItemIndicator className="ml-auto shrink-0"><Check size={16} aria-hidden /></Radix.ItemIndicator>
      </Radix.Item>
    )
  })
}

/** 共用 option / optgroup，保留 Field 传入的标签关联、提示和校验状态。 */
export function Select({ value, onValue, children, disabled, className, ...field }: SelectProps) {
  const native = useMediaQuery('(max-width: 767px), (pointer: coarse)')
  const [trigger, setTrigger] = useState<HTMLButtonElement | null>(null)
  if (native) {
    return (
      <select {...field} className={cx('input select-native', className)} value={value} disabled={disabled}
        onChange={(e) => onValue(e.target.value)}>
        {children}
      </select>
    )
  }

  return (
    <Radix.Root value={encode(value)} disabled={disabled} onValueChange={(next) => {
      // 只读表单也会通过外层 fieldset 禁用控件。
      if (trigger && !trigger.matches(':disabled') && next.startsWith(':')) onValue(next.slice(1))
    }}>
      <Radix.Trigger {...field} ref={setTrigger} className={cx('input select-trigger', className)}>
        <span className="truncate"><Radix.Value /></span>
        <Radix.Icon asChild><ChevronDown size={16} className="shrink-0 text-ink-2" /></Radix.Icon>
      </Radix.Trigger>
      {/* 原生模态框以外的节点不可交互，菜单须挂在所属弹窗内。 */}
      <Radix.Portal container={trigger?.closest('dialog')}>
        <Radix.Content className="select-menu" position="popper" align="start" sideOffset={4} collisionPadding={8}>
          <Radix.ScrollUpButton className="flex justify-center text-ink-2"><ChevronUp size={16} /></Radix.ScrollUpButton>
          <Radix.Viewport>{menuItems(children)}</Radix.Viewport>
          <Radix.ScrollDownButton className="flex justify-center text-ink-2"><ChevronDown size={16} /></Radix.ScrollDownButton>
        </Radix.Content>
      </Radix.Portal>
    </Radix.Root>
  )
}
