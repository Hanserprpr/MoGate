import { X } from 'lucide-react'
import { useId, useLayoutEffect, useRef, type ReactNode } from 'react'
import { createStore } from '../lib/store'
import { IconButton } from './ui'

/** 当前打开的 dialog，自底向上。模态框外的元素不可交互，提示层需挂到最顶层的 dialog 内。 */
export const dialogStack = createStore<HTMLDialogElement[]>([])

const PLACEMENT = {
  right: 'justify-end',
  center: 'items-center justify-center p-3 sm:p-6',
  left: 'justify-start',
}
const PANEL = {
  right: 'panel-right h-full w-full border-l',
  center: 'panel-center max-h-full w-full rounded-card border shadow-pop',
  left: 'panel-left h-full border-r',
}

interface Props {
  title: ReactNode
  subtitle?: ReactNode
  onClose: () => void
  placement?: keyof typeof PLACEMENT
  /** 面板最大宽度 */
  width?: string
  footer?: ReactNode
  /** 标题栏下方的固定操作区 */
  toolbar?: ReactNode
  /** 标题栏下方的标签栏，自带下边线 */
  tabs?: ReactNode
  children: ReactNode
  bare?: boolean
}

/** 基于原生 dialog：焦点锁定、Esc 关闭、焦点归还与层叠顺序均由浏览器处理 */
export function Dialog({ title, subtitle, onClose, placement = 'center', width = '32rem', footer, toolbar, tabs, children, bare }: Props) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const pressedBackdrop = useRef(false)

  useLayoutEffect(() => {
    const el = ref.current!
    const opener = document.activeElement
    el.showModal()
    dialogStack.set((s) => [...s, el])
    document.documentElement.style.overflow = 'hidden'
    return () => {
      el.close()
      dialogStack.set((s) => s.filter((d) => d !== el))
      if (!dialogStack.get().length) document.documentElement.style.overflow = ''
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus()
    }
  }, [])

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      className={`overlay flex ${PLACEMENT[placement]}`}
      onCancel={(e) => {
        // 内层弹窗的 cancel 会沿 React 树冒泡，只处理自己的
        if (e.target !== e.currentTarget) return
        e.preventDefault()
        onClose()
      }}
      onMouseDown={(e) => {
        pressedBackdrop.current = e.target === e.currentTarget
      }}
      onClick={(e) => {
        // 从面板内拖选文本到遮罩上松手时不关闭
        if (pressedBackdrop.current && e.target === e.currentTarget) onClose()
      }}
    >
      <div className={`flex flex-col border-line-strong bg-elevated ${PANEL[placement]}`} style={{ maxWidth: width }}>
        {bare ? (
          <h2 id={titleId} className="sr-only">
            {title}
          </h2>
        ) : (
          <header className={`flex gap-3 border-b border-line px-4 py-3 sm:px-5 ${subtitle ? 'items-start' : 'items-center'}`}>
            <div className="min-w-0 flex-1">
              <h2 id={titleId} className="text-base font-semibold break-words">
                {title}
              </h2>
              {subtitle && <div className="text-[13px] text-ink-2">{subtitle}</div>}
            </div>
            <IconButton label="关闭" icon={X} onClick={onClose} />
          </header>
        )}
        {tabs && <div className="shrink-0 sm:[&>[role=tablist]]:px-2">{tabs}</div>}
        {toolbar && <div className="border-b border-line px-4 py-3 sm:px-5">{toolbar}</div>}
        <div className={`min-h-0 flex-1 overflow-y-auto overscroll-contain ${bare ? '' : 'px-4 py-4 sm:px-5'}`}>{children}</div>
        {footer && (
          <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-line px-4 py-3 pb-[max(12px,env(safe-area-inset-bottom))] sm:px-5">
            {footer}
          </footer>
        )}
      </div>
    </dialog>
  )
}
