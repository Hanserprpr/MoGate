// 旧标签页可能仍引用升级前的脚本。React.lazy 会缓存失败结果，需要重新读取入口。
export async function recoverPage(signal: AbortSignal, browser = window) {
  const { history, location } = browser
  const { href } = location
  if (history.state?.mogatePageRetried || !browser.navigator.onLine) return

  try {
    // 断网或服务不可用时保留导航。探测期间用户可能已切换到其他页面。
    const response = await browser.fetch(location.pathname, { method: 'HEAD', cache: 'no-store', signal })
    if (!response.ok || response.redirected || !response.headers.get('content-type')?.startsWith('text/html')) return
    if (signal.aborted || location.href !== href || history.state?.mogatePageRetried) return

    // 标记只属于当前历史记录，保留路由状态，持续失败时不循环刷新。
    history.replaceState({ ...history.state, mogatePageRetried: true }, '')
    location.reload()
  } catch {
    // 请求失败或浏览器限制历史记录操作时，仍可手动重新加载。
  }
}
