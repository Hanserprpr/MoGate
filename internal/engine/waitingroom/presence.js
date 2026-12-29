(() => {
  const key = Symbol.for('mogate.waitingRoom.presence')
  if (window !== window.top || window[key] || !window.fetch || !window.AbortController) return
  window[key] = true
  const interval = __INTERVAL_MS__
  let timer, pending, stopped = false

  function pause() {
    clearTimeout(timer)
    if (pending) pending.abort()
    pending = null
  }

  async function pulse() {
    if (stopped || pending || document.visibilityState !== 'visible') return
    const controller = pending = new AbortController()
    const timeout = setTimeout(() => controller.abort(), interval)
    let delay = interval
    try {
      const res = await fetch(location.origin + '__ENDPOINT__', {
        method: 'POST', credentials: 'same-origin', mode: 'same-origin',
        cache: 'no-store', redirect: 'error', referrerPolicy: 'origin',
        headers: { 'X-MoGate-Presence': '1' }, signal: controller.signal
      })
      if (pending !== controller) return
      if (res.status === 410) stopped = true
      // A different tab can obtain a new pass. Never reload an expired
      // document or replay a form submission just to recover a pass.
      if (!res.ok) delay = 15000
    } catch {
      // Transient failure: retry on the next tick while still visible.
    } finally {
      clearTimeout(timeout)
      if (pending === controller) {
        pending = null
        if (!stopped && document.visibilityState === 'visible') timer = setTimeout(pulse, delay)
      }
    }
  }

  function resume() {
    pause()
    pulse()
  }
  document.addEventListener('visibilitychange', resume)
  window.addEventListener('pagehide', pause)
  window.addEventListener('pageshow', event => { if (event.persisted) resume() })
  pulse()
})()
