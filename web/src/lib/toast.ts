import { createStore } from './store'

export interface Toast {
  id: number
  kind: 'ok' | 'error'
  text: string
}

export const toastStore = createStore<Toast[]>([])
let seq = 0

function push(kind: Toast['kind'], text: string) {
  const id = ++seq
  toastStore.set((list) => [...list.filter((t) => t.text !== text).slice(-3), { id, kind, text }])
  // 错误需要用户处理，停留更久
  setTimeout(() => dismissToast(id), kind === 'ok' ? 3500 : 9000)
}

export const dismissToast = (id: number) => toastStore.set((list) => list.filter((t) => t.id !== id))

/** 开始新操作时，之前的错误已过时 */
export const clearErrors = () => toastStore.set((list) => list.filter((t) => t.kind !== 'error'))

export const toast = {
  ok: (text: string) => push('ok', text),
  error: (text: string) => push('error', text),
}
