import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readWithRetry } from '../src/lib/readWithRetry.ts'

function setup(t) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const controller = new AbortController()
  const calls = []
  const result = readWithRetry(signal => new Promise((resolve, reject) => {
    calls.push({ signal, resolve, reject })
  }), controller.signal, 5000)
  const tick = async () => {
    t.mock.timers.tick(5000)
    await new Promise(resolve => setImmediate(resolve))
  }
  return { calls, result, tick, controller }
}

test('An unresponsive read is aborted and its late result cannot replace the retry', async t => {
  const { calls, result, tick } = setup(t)
  await tick()
  assert.equal(calls.length, 2)
  assert.equal(calls[0].signal.aborted, true)
  calls[0].resolve('stale')
  calls[1].resolve('current')
  assert.equal(await result, 'current')
  await tick()
  assert.equal(calls[1].signal.aborted, false)
})

test('Two stalled attempts give a retryable error instead of waiting for the next poll', async t => {
  const { calls, result, tick } = setup(t)
  const check = assert.rejects(result, /读取超时/)
  await tick()
  await tick()
  await check
  assert.equal(calls.length, 2)
  assert.ok(calls.every(call => call.signal.aborted))
})

test('Leaving the page or changing scope cancels the active read without a retry', async t => {
  const { controller, calls, result, tick } = setup(t)
  controller.abort()
  await assert.rejects(result, { name: 'AbortError' })
  await tick()
  assert.equal(calls.length, 1)
  assert.equal(calls[0].signal.aborted, true)
})

test('Server errors and missing data are reported immediately', async t => {
  const { calls, result } = setup(t)
  calls[0].reject(new Error('unauthorized'))
  await assert.rejects(result, /unauthorized/)
  assert.equal(calls.length, 1)
  await assert.rejects(readWithRetry(async () => undefined, new AbortController().signal, 5000), /未返回数据/)
})
