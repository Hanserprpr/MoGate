import { test } from 'node:test'
import assert from 'node:assert/strict'
import { roomQueue, roomStats } from '../src/lib/roomStats.ts'

const sample = { site_id: 's', state: 'ready', active_users: 5, queued_users: 2, avg_wait_sec: 13, max_concurrent: 5 }
const site = { id: 's', mode: 'protect', enabled: true, node_id: 'edge', waiting_room: { enabled: true }, waiting_room_stats: sample }

test('Only a complete nonempty sample enables clearing', () => {
  assert.equal(roomStats(site).canClear, true)
  const zero = { ...sample, active_users: 0, queued_users: 0 }
  assert.deepEqual(roomStats(site, zero).data, zero)
  assert.equal(roomStats(site, zero).canClear, false)
  assert.equal(roomStats({ ...site, mode: 'bypass' }).data, null)
  assert.equal(roomStats({ ...site, enabled: false }).canClear, false)
  assert.equal(roomStats({ ...site, waiting_room: { enabled: false } }).canClear, false)
})

test('Reject stale, unreported, wrong-site and pre-upgrade remote counters', () => {
  for (const state of ['offline', 'pending', 'stale', 'unsupported', 'missing', 'unknown', undefined]) {
    const stats = roomStats(site, { ...sample, state })
    assert.equal(stats.data, null)
    assert.equal(stats.canClear, false)
    assert.ok(stats.label)
  }
  for (const bad of [null, { ...sample, site_id: 'other' }, { ...sample, queued_users: -1 }, { ...sample, active_users: null }]) {
    assert.equal(roomStats(site, bad).data, null)
  }
  assert.equal(roomStats({ ...site, node_id: 'local' }, { ...sample, state: undefined }).canClear, true)
})

test('Dashboard distinguishes unavailable, partial and complete queue counts', () => {
  const missing = { ...site, waiting_room_stats: null }
  const partial = { ...site, node_id: '*', waiting_room_stats: { ...sample, state: 'partial', reporting_nodes: 2, total_nodes: 3, max_concurrent: 10 } }
  const idle = { ...site, waiting_room_stats: { ...sample, queued_users: 0 } }
  assert.equal(roomStats(partial).canClear, false)
  assert.equal(roomStats(partial).data.max_concurrent, 10)
  assert.deepEqual(roomQueue([missing]), { queued: null, partial: true })
  assert.deepEqual(roomQueue([idle]), { queued: 0, partial: false })
  assert.deepEqual(roomQueue([missing, idle]), { queued: 0, partial: true })
  assert.deepEqual(roomQueue([site, partial]), { queued: 4, partial: true })
})
