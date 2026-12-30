(() => {
  const key = Symbol.for('mogate.waitingRoom.presence')
  if (window !== window.top || window[key] || !window.fetch || !window.AbortController) return
  window[key] = true
  const interval = __INTERVAL_MS__
  const pollDelay = __POLL_MS__
  const retryDelay = 15000
  let timer, pending, stopped = false, queued = false, dismissed = false
  let nextJoin = 0

  function pause() {
    clearTimeout(timer)
    if (pending) pending.abort()
    pending = null
  }

  // Only contact MoGate. Never resubmit, navigate or touch the host page.
  function request(signal, path, headers) {
    return fetch(location.origin + path, {
      method: headers ? 'POST' : 'GET', headers, signal,
      credentials: 'same-origin', mode: 'same-origin', cache: 'no-store',
      redirect: 'error', referrerPolicy: 'origin'
    })
  }

  async function recover(signal) {
    // Concurrent tabs share HttpOnly cookies. Let the next heartbeat see
    // the winner's pass or ticket instead of racing to reserve a second slot.
    const join = async () => {
      if (signal.aborted) return pollDelay
      nextJoin = Date.now() + retryDelay
      const res = await request(signal, '__ENDPOINT__', {
        'X-MoGate-Presence': '1', '__RECOVERY_HEADER__': '1'
      })
      if (signal.aborted) return pollDelay
      // A dismissed challenge must not pop up again on a timer.
      if (res.status === 410) stopped = true
      if (res.status === 429 && res.headers.has('X-MoGate-Challenge')) dismissed = true
      if (res.status === 204) return 0 // confirm the new cookie with a real heartbeat
      if (res.status === 202) {
        queued = true
        return pollDelay
      }
      return retryDelay
    }
    if (!navigator.locks) return join()
    return navigator.locks.request('mogate.waitingRoom.recover', { ifAvailable: true },
      lock => lock ? join() : pollDelay)
  }

  async function tick(signal, allowPrompt) {
    if (queued) {
      const res = await request(signal, '__STATUS_PATH__')
      if (res.status === 410) stopped = true
      if (!res.ok) return retryDelay
      const status = await res.json()
      if (signal.aborted) return pollDelay
      if (!status.admitted && status.position > 0) {
        nextJoin = 0 // the browser accepted the ticket
        return pollDelay
      }
      // A promotion, another tab's pass, or a lost ticket: recheck first.
      queued = false
    }
    const res = await request(signal, '__ENDPOINT__', { 'X-MoGate-Presence': '1' })
    if (signal.aborted) return interval
    if (res.status === 204) {
      nextJoin = 0
      return interval
    }
    if (res.status === 410) stopped = true
    if (res.status !== 409 || navigator.cookieEnabled === false) return retryDelay
    // Bound retries if cookies are discarded or the server is unavailable.
    const remaining = nextJoin - Date.now()
    if (remaining > 0) return Math.min(retryDelay, remaining)
    allowPrompt()
    return recover(signal)
  }

  async function pulse() {
    if (stopped || dismissed || pending || document.visibilityState !== 'visible') return
    const controller = pending = new AbortController()
    let timeout = setTimeout(() => controller.abort(), Math.max(interval, 3000))
    let delay = queued ? pollDelay : interval
    try {
      delay = await tick(controller.signal, () => {
        // A person may need longer than one heartbeat to enter the captcha.
        clearTimeout(timeout)
        timeout = setTimeout(() => controller.abort(), 310000)
      })
    } catch {
      // Transient failure: retry on the next tick while still visible.
    } finally {
      clearTimeout(timeout)
      if (pending === controller) {
        pending = null
        if (!stopped && !dismissed && document.visibilityState === 'visible') timer = setTimeout(pulse, delay)
      }
    }
  }

  function resume() {
    dismissed = false
    pause()
    pulse()
  }
  document.addEventListener('visibilitychange', resume)
  window.addEventListener('pagehide', pause)
  window.addEventListener('pageshow', event => { if (event.persisted) resume() })
  window.addEventListener('online', () => { if (!pending) resume() })
  pulse()
})()
