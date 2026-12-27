import { CircleAlert, CircleCheck, X } from 'lucide-react'
import { createPortal } from 'react-dom'
import { createStore } from '../lib/store'
import { dismissToast, toastStore } from '../lib/toast'
import { Dialog, dialogStack } from './Dialog'
import { Button, IconButton } from './ui'

export function Toaster() {
  const toasts = toastStore.use((t) => t)
  const dialog = dialogStack.use((s) => s.at(-1))
  // 窄屏导航将提示放在菜单和账号之间，避免覆盖可点击项。
  const slot = dialog?.querySelector('[data-toast-slot]')
  // 弹窗内上移，避免盖住底部的提交按钮
  return createPortal(
    <div className={`${slot ? 'empty:hidden py-2' : 'fixed inset-x-3 z-50 sm:inset-x-auto sm:right-4 sm:items-end ' + (dialog ? 'bottom-20' : 'bottom-4')} pointer-events-none flex flex-col items-center gap-2`}>
      {toasts.map((t) => (
        <div
          key={t.id}
          role={t.kind === 'error' ? 'alert' : 'status'}
          className="panel-center pointer-events-auto flex max-w-sm items-start gap-2 rounded-card border border-line-strong bg-elevated py-2 pr-1.5 pl-3 text-sm shadow-pop"
        >
          {t.kind === 'ok' ? (
            <CircleCheck size={16} className="mt-1.5 shrink-0 text-accent-text" aria-hidden />
          ) : (
            <CircleAlert size={16} className="mt-1.5 shrink-0 text-danger-text" aria-hidden />
          )}
          <span className="py-1 break-words [overflow-wrap:anywhere]">{t.text}</span>
          <IconButton label="关闭提示" icon={X} onClick={() => dismissToast(t.id)} />
        </div>
      ))}
    </div>,
    slot ?? dialog ?? document.body,
  )
}

interface ConfirmRequest {
  title: string
  body: string
  action: string
  danger?: boolean
  resolve: (ok: boolean) => void
}

const confirmStore = createStore<ConfirmRequest | null>(null)

/** 不可恢复操作的二次确认 */
export const confirmAction = (opts: Omit<ConfirmRequest, 'resolve'>) =>
  new Promise<boolean>((resolve) => confirmStore.set({ ...opts, resolve }))

/** 有未保存修改时，关闭前确认 */
export const confirmDiscard = () =>
  confirmAction({ title: '放弃未保存的修改？', body: '关闭后，本次填写的内容将丢失。', action: '放弃修改', danger: true })

export function ConfirmHost() {
  const req = confirmStore.use((r) => r)
  if (!req) return null
  const done = (ok: boolean) => {
    confirmStore.set(null)
    req.resolve(ok)
  }
  return (
    <Dialog
      title={req.title}
      width="26rem"
      onClose={() => done(false)}
      footer={
        <>
          <Button onClick={() => done(false)}>返回</Button>
          <Button variant={req.danger ? 'danger' : 'primary'} onClick={() => done(true)}>
            {req.action}
          </Button>
        </>
      }
    >
      <p className="text-ink-2 [overflow-wrap:anywhere]">{req.body}</p>
    </Dialog>
  )
}
