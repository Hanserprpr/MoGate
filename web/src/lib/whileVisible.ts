/** 切走后保留连接的时长，避免来回切换标签页时反复重连。 */
const GRACE_MS = 5000

/**
 * 只在页面可见时保持连接。HTTP/1.1 下浏览器对同一站点最多同时开 6 条连接，
 * 后台标签页若一直占用实时连接，后打开的控制台会无法加载。
 */
export function whileVisible(start: () => () => void, page = document) {
  let stop: (() => void) | null = null
  let timer: ReturnType<typeof setTimeout> | undefined
  const sync = () => {
    clearTimeout(timer)
    if (page.visibilityState === 'visible') stop ??= start()
    else if (stop) timer = setTimeout(() => {
      stop?.()
      stop = null
    }, GRACE_MS)
  }
  page.addEventListener('visibilitychange', sync)
  sync()
  return () => {
    page.removeEventListener('visibilitychange', sync)
    clearTimeout(timer)
    stop?.()
    stop = null
  }
}
