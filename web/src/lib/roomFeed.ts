import type { Site, WaitingRoomStats } from './types'

export type RoomFeed = {
  samples?: Map<string, WaitingRoomStats>
  error?: string
  legacy?: boolean
}

type Read = <T>(path: string, signal: AbortSignal) => Promise<T>

// One visible tab renews all active sites in one request. Never let a slow
// response started before a clear, visibility change or disposal win a race.
export function watchRooms(read: Read, update: (value: RoomFeed) => void, page = document) {
  let active: AbortController | null = null
  let timer: ReturnType<typeof setTimeout>
  let legacy = false
  let disposed = false

  async function poll() {
    if (disposed || page.visibilityState !== 'visible') return
    const controller = new AbortController()
    active = controller
    const started = Date.now()
    const timeout = setTimeout(() => controller.abort(), 10_000)
    try {
      const samples = new Map<string, WaitingRoomStats>()
      if (!legacy) {
        try {
          const { items } = await read<{ items: WaitingRoomStats[] | null }>('/waiting-room/stats', controller.signal)
          for (const sample of items ?? []) if (sample.site_id) samples.set(sample.site_id, sample)
        } catch (err) {
          if (controller.signal.aborted || !(err && typeof err === 'object' && 'status' in err && err.status === 404)) throw err
          legacy = true
        }
      }
      if (legacy) {
        const { items } = await read<{ items: Site[] | null }>('/sites', controller.signal)
        for (const site of items ?? []) if (site.waiting_room_stats) samples.set(site.id, site.waiting_room_stats)
      }
      if (active === controller) update({ samples, legacy })
    } catch (err) {
      if (active === controller) update({ error: controller.signal.aborted ? '读取超时' : err instanceof Error ? err.message : '读取失败' })
    } finally {
      clearTimeout(timeout)
      if (active === controller) {
        active = null
        // Schedule only after settling. Skip missed ticks instead of piling up requests.
        const interval = legacy ? 5000 : 1000
        const elapsed = Date.now() - started
        timer = setTimeout(poll, elapsed >= interval ? interval : interval - elapsed)
      }
    }
  }

  function stop() {
    clearTimeout(timer)
    active?.abort()
    active = null
  }

  function refresh() {
    if (disposed) return
    stop()
    update({})
    return poll()
  }
  page.addEventListener('visibilitychange', refresh)
  void poll()
  return {
    refresh,
    dispose() {
      disposed = true
      page.removeEventListener('visibilitychange', refresh)
      stop()
    },
  }
}
