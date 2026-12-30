// 仅用于可重复的读取。外层信号表示切换页面、筛选或主动刷新，不能触发重试。
export async function readWithRetry<T>(read: (signal: AbortSignal) => Promise<T>, signal: AbortSignal, timeoutMs: number): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted()
    const request = new AbortController()
    const cancel = () => request.abort()
    signal.addEventListener('abort', cancel, { once: true })
    // 即使浏览器迟迟没有结束响应体读取，也要按时退出等待。
    const stopped = new Promise<never>((_, reject) => {
      request.signal.addEventListener('abort', () => reject(request.signal.reason), { once: true })
    })
    const timer = setTimeout(cancel, timeoutMs)
    try {
      const data = await Promise.race([read(request.signal), stopped])
      if (data === undefined) throw new Error('服务未返回数据，请重新加载。')
      return data
    } catch (error) {
      if (signal.aborted || !request.signal.aborted) throw error
      if (attempt > 0) throw new Error('读取超时，请检查网络后重新加载。')
    } finally {
      clearTimeout(timer)
      signal.removeEventListener('abort', cancel)
    }
  }
}
