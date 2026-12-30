import { test } from 'node:test'
import assert from 'node:assert/strict'
import { inventoryNotice } from '../src/lib/nodeReport.ts'
import { scopedEngines } from '../src/lib/engines.ts'

test('Only a complete report can use the ordinary empty state', () => {
  assert.equal(inventoryNotice({ state: 'ready' }), '')
  for (const state of ['pending', 'offline', 'unsupported', 'stale', 'missing', 'error']) {
    assert.ok(inventoryNotice({ state }))
  }
  const partial = { state: 'partial', reporting_nodes: 1, total_nodes: 3 }
  assert.match(inventoryNotice(partial), /1 \/ 3/)
  assert.match(inventoryNotice({ ...partial, limited: true }), /回传限制/)
})

test('Selected node status does not leak from the hub or mutate its engine snapshot', () => {
  const engines = {
    crowdsec: { enabled: true, status: 'running', nodes: [
      { id: 'east', state: 'ready', status: 'degraded' },
      { id: 'west', state: 'offline' },
    ] },
    openappsec: { enabled: true, status: 'standby', nodes: [{ id: 'east', state: 'ready', status: 'running' }] },
  }
  assert.equal(scopedEngines(engines, 'east').crowdsec.status, 'degraded')
  assert.equal(scopedEngines(engines, 'east').openappsec.status, 'running')
  assert.equal(scopedEngines(engines, 'west').crowdsec.status, 'unavailable')
  assert.equal(scopedEngines(engines, 'removed').openappsec.status, 'unavailable')
  assert.equal(scopedEngines(engines, '').openappsec.status, 'mixed')
  assert.equal(scopedEngines(engines, 'local').crowdsec.status, 'running')
  assert.equal(engines.openappsec.status, 'standby')
})
