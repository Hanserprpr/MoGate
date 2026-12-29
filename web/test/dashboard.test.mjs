import { test } from 'node:test'
import assert from 'node:assert/strict'
import { elapsed, statusLabel, timingSamples } from '../src/lib/timing.ts'
import { isLoopback } from '../src/lib/form.ts'

test('Timing coverage includes all connections once. Missing historical samples stay unmeasured', () => {
  const timing = { normal: 7, websocket: 1, sse: 2, long_poll: 3, client_closed: 1, gateway_timeout: 3 }
  const d = { timing, kpi: { total_requests: 13 } }
  assert.deepEqual(timingSamples(d), { t: timing, long: 6, covered: 13, incomplete: false })
  assert.equal(timingSamples({ ...d, traffic_state: 'partial' }).incomplete, true)
  assert.equal(timingSamples({ ...d, kpi: { total_requests: 45 } }).incomplete, true)
  assert.equal(timingSamples({ ...d, traffic_state: 'unavailable' }), null)
  assert.equal(timingSamples({ ...d, timing: undefined }), null)
  assert.equal(timingSamples({ ...d, timing: { normal: 0, websocket: 0, sse: 0, long_poll: 0 } }), null)
})

test('Unmeasured phases, genuine zero, tiny samples and long-lived streams remain distinct', () => {
  assert.equal(elapsed(0, 0), '—')
  assert.equal(elapsed(undefined, 1), '—')
  assert.equal(elapsed(0, 1), '0 ms')
  assert.equal(elapsed(0.0004, 3), '<0.01 ms')
  assert.equal(elapsed(17500, 1), '17.5 s')
  assert.equal(statusLabel(499), '客户端断开')
  assert.equal(statusLabel(504), '网关超时')
  assert.equal(statusLabel(502), '')
})

test('Loopback guard covers IPv4, IPv6, mapped addresses and only wholly local ranges', () => {
  for (const value of ['127.1.2.3', '127.0.0.0/8', '127.1.0.0/16', ' ::1/128 ', '0:0:0:0:0:0:0:1', '::FFFF:127.4.5.6', '::ffff:7f00:0/104', '::ffff:7fff:fffe/127']) {
    assert.equal(isLoopback(value), true, value)
  }
  for (const value of ['127.0.0.0/7', '0.0.0.0/0', '::1/127', '::ffff:7f00:0/103', '::ffff:128.1.1.1', '192.168.1.1', '10.0.0.1', '2001:db8::1']) {
    assert.equal(isLoopback(value), false, value)
  }
})
