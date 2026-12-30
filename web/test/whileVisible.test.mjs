import { test } from 'node:test'
import assert from 'node:assert/strict'
import { whileVisible } from '../src/lib/whileVisible.ts'

function setup(t, visibilityState) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const page = Object.assign(new EventTarget(), { visibilityState })
  const count = { open: 0, started: 0 }
  const dispose = whileVisible(() => {
    count.open++
    count.started++
    return () => { count.open-- }
  }, page)
  return { count, dispose, show(next) {
    page.visibilityState = next
    page.dispatchEvent(new Event('visibilitychange'))
  } }
}

test('A tab opened in the background holds no connection until it is shown', t => {
  const { count, show, dispose } = setup(t, 'hidden')
  assert.equal(count.started, 0)
  show('visible')
  assert.equal(count.open, 1)
  dispose()
  assert.equal(count.open, 0)
})

test('A hidden tab releases its connection, a quick switch keeps it, and returning reconnects once', t => {
  const { count, show, dispose } = setup(t, 'visible')
  show('hidden')
  t.mock.timers.tick(4999)
  show('visible')
  t.mock.timers.tick(10_000)
  assert.deepEqual(count, { open: 1, started: 1 })
  show('hidden')
  t.mock.timers.tick(5000)
  assert.equal(count.open, 0)
  show('visible')
  show('visible')
  assert.deepEqual(count, { open: 1, started: 2 })
  show('hidden')
  dispose()
  show('visible')
  t.mock.timers.tick(5000)
  assert.deepEqual(count, { open: 0, started: 2 })
})
