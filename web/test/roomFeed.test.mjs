import { test } from 'node:test'
import assert from 'node:assert/strict'
import { watchRooms } from '../src/lib/roomFeed.ts'

const ready = { site_id: 'first', active_users: 8, queued_users: 3 }
const empty = { ...ready, active_users: 0, queued_users: 0 }
const tick = () => new Promise(resolve => setImmediate(resolve))

function setup(t, read) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] })
  const page = Object.assign(new EventTarget(), { visibilityState: 'visible' })
  const updates = []
  const watcher = watchRooms(read, value => updates.push(value), page)
  t.after(() => watcher.dispose())
  return {
    ...watcher,
    current: () => updates.at(-1),
    visibility(next) {
      page.visibilityState = next
      page.dispatchEvent(new Event('visibilitychange'))
    },
  }
}

test('One batch per second, pause in background, resume immediately and stop on exit', async t => {
  let calls = 0
  const watch = setup(t, async path => {
    assert.equal(path, '/waiting-room/stats')
    calls++
    return { items: [ready, { ...empty, site_id: 'second' }] }
  })
  await tick()
  assert.equal(watch.current().samples.size, 2)
  t.mock.timers.tick(1000)
  await tick()
  assert.equal(calls, 2)
  watch.visibility('hidden')
  assert.equal(watch.current().samples, undefined)
  t.mock.timers.tick(60_000)
  assert.equal(calls, 2)
  watch.visibility('visible')
  await tick()
  assert.equal(calls, 3)
  watch.dispose()
  t.mock.timers.tick(60_000)
  watch.visibility('visible')
  assert.equal(calls, 3)
})

test('Slow refresh is not interrupted by ticks, but a clear supersedes its counters', async t => {
  const calls = []
  const watch = setup(t, (path, signal) => new Promise(resolve => calls.push({ signal, resolve })))
  t.mock.timers.tick(3500)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].signal.aborted, false)
  const fresh = watch.refresh()
  assert.equal(calls[0].signal.aborted, true)
  calls[1].resolve({ items: [empty] })
  await fresh
  calls[0].resolve({ items: [ready] })
  await tick()
  assert.equal(watch.current().samples.get('first'), empty)
  t.mock.timers.tick(1000)
  assert.equal(calls.length, 3)
  watch.visibility('hidden')
  assert.equal(calls[2].signal.aborted, true)
  calls[2].resolve({ items: [ready] })
  await tick()
  assert.equal(watch.current().samples, undefined)
})

test('Only a missing endpoint falls back to site summaries at the older cadence', async t => {
  const calls = []
  const watch = setup(t, async path => {
    calls.push(path)
    if (calls.length === 1) throw Object.assign(new Error('offline'), { status: 503 })
    if (path !== '/sites') throw Object.assign(new Error(), { status: 404 })
    return { items: [{ id: 'first', waiting_room_stats: ready }] }
  })
  await tick()
  assert.equal(watch.current().error, 'offline')
  assert.equal(watch.current().samples, undefined)
  await watch.refresh()
  assert.equal(watch.current().legacy, true)
  assert.equal(watch.current().samples.get('first'), ready)
  t.mock.timers.tick(4999)
  assert.deepEqual(calls, ['/waiting-room/stats', '/waiting-room/stats', '/sites'])
  t.mock.timers.tick(1)
  assert.equal(calls[3], '/sites')
})
