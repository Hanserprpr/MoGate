import { api, auth } from './api'
import { createStore } from './store'
import type { AttackEvent, MetricsTick } from './types'
import { whileVisible } from './whileVisible'

export type LiveStatus = 'connecting' | 'online' | 'offline'

interface LiveState {
  status: LiveStatus
  metrics: MetricsTick | null
  /** 本次会话收到的实时事件，最新在前 */
  events: AttackEvent[]
  /** 每次断开后重新连上时加一，页面据此补读断开期间的事件 */
  resumed: number
}

const MAX_EVENTS = 60
export const liveStore = createStore<LiveState>({ status: 'connecting', metrics: null, events: [], resumed: 0 })
export const useLive = liveStore.use

const patch = (p: Partial<LiveState>) => liveStore.set((s) => ({ ...s, ...p }))

function parse<T>(e: Event): T | null {
  try {
    return JSON.parse((e as MessageEvent<string>).data) as T
  } catch {
    return null
  }
}

/** 页面可见期间保持实时连接。返回关闭函数。 */
export function connectLive(): () => void {
  let opened = false
  const stop = whileVisible(() => stream(() => {
    if (opened) liveStore.set((s) => ({ ...s, resumed: s.resumed + 1 }))
    opened = true
  }))
  return () => {
    stop()
    patch({ status: 'connecting', metrics: null, events: [] })
  }
}

/** 建立 SSE 连接，断线后按指数退避重连。返回关闭函数。 */
function stream(onOpen: () => void): () => void {
  let es: EventSource | null = null
  let timer: ReturnType<typeof setTimeout> | undefined
  let attempt = 0
  let closed = false

  const retry = (probe: boolean) => {
    es?.close()
    es = null
    if (closed) return
    patch({ status: 'offline', metrics: null })
    // 只有 EventSource 看不到状态码，签发票据时的 401 已由 api 处理。
    if (probe && auth.token) void api.get('/auth/me').catch(() => {})
    timer = setTimeout(open, Math.min(1000 * 2 ** attempt++, 15000))
  }

  const open = async () => {
    if (closed || !auth.token) return
    try {
      const { ticket } = await api.post<{ ticket: string; expires_at: string }>('/events/stream/ticket')
      if (closed) return
      if (!ticket) return retry(false)
      es = new EventSource('/api/v1/events/stream?ticket=' + encodeURIComponent(ticket))
    } catch {
      return retry(false)
    }
    es.onopen = () => {
      attempt = 0
      patch({ status: 'online' })
      onOpen()
    }
    es.addEventListener('metrics_tick', (e) => {
      const m = parse<MetricsTick>(e)
      if (m) patch({ metrics: m, status: 'online' })
    })
    es.addEventListener('attack_event', (e) => {
      const ev = parse<AttackEvent>(e)
      if (!ev?.id) return
      liveStore.set((s) => ({
        ...s,
        events: [ev, ...s.events.filter((x) => x.id !== ev.id)].slice(0, MAX_EVENTS),
      }))
    })
    es.onerror = () => retry(true)
  }

  patch({ status: 'connecting' })
  void open()
  return () => {
    closed = true
    clearTimeout(timer)
    es?.close()
    patch({ status: 'connecting', metrics: null })
  }
}
