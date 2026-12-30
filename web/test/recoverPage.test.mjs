import assert from 'node:assert/strict'
import { test } from 'node:test'
import { recoverPage } from '../src/lib/recoverPage.ts'

const entry = () => new Response(null, { headers: { 'Content-Type': 'text/html; charset=utf-8' } })

function setup(t) {
  const controller = new AbortController()
  const browser = {
    navigator: { onLine: true },
    location: { pathname: '/events', href: 'https://example.test/events?page=2#list', reload: t.mock.fn() },
    history: {
      state: { idx: 2, key: 'abc', usr: { from: '/dashboard' } },
      replaceState(state) { this.state = state },
    },
    fetch: t.mock.fn(async () => entry()),
  }
  return { browser, controller, recover: () => recoverPage(controller.signal, browser) }
}

test('Retry once per history entry, including concurrent failures, without replacing router data', async t => {
  const { browser, recover } = setup(t)
  const state = browser.history.state
  await Promise.all([recover(), recover()])
  await recover()
  assert.equal(browser.location.reload.mock.callCount(), 1)
  assert.deepEqual(browser.history.state, { ...state, mogatePageRetried: true })
  const [path, options] = browser.fetch.mock.calls[0].arguments
  assert.equal(path, '/events')
  assert.equal(options.method, 'HEAD')
  assert.equal(options.cache, 'no-store')
  browser.history.state = { idx: 3, key: 'next' }
  await recover()
  assert.equal(browser.location.reload.mock.callCount(), 2)
})

test('Keep navigation available when offline or the console entry is unavailable', async t => {
  const { browser, recover } = setup(t)
  browser.navigator.onLine = false
  await recover()
  assert.equal(browser.fetch.mock.callCount(), 0)
  browser.navigator.onLine = true
  for (const response of [new Response(null, { status: 503 }), Response.json({}), { ok: true, redirected: true }]) {
    browser.fetch = async () => response
    await recover()
  }
  browser.fetch = async () => { throw new TypeError('offline') }
  await recover()
  assert.equal(browser.location.reload.mock.callCount(), 0)
  assert.equal(browser.history.state.mogatePageRetried, undefined)
})

test('Late probes cannot reload after navigation or unmount', async t => {
  const { browser, controller, recover } = setup(t)
  const pending = recover()
  browser.location.href = 'https://example.test/sites'
  await pending
  const second = recover()
  controller.abort()
  await second
  assert.equal(browser.location.reload.mock.callCount(), 0)
})
