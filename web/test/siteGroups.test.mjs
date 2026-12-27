import { test } from 'node:test'
import assert from 'node:assert/strict'
import { groupSites, groupTraffic, setSiteSelection } from '../src/lib/siteGroups.ts'

test('Group independent HTTP and TLS listeners without merging apex and www', () => {
  const sites = ['www.example.test', 'example.test'].flatMap((domain, i) =>
    [80, 443, 80, 443].flatMap((port, j) => i && j === 2 ? [] : [{
      id: `${i}-${j}`, domains: [domain], listen_port: port, tls_enabled: port === 443,
      listen_addresses: [j < 2 ? '127.0.0.1' : '127.0.0.2'],
    }]))
  const before = structuredClone(sites)
  const groups = groupSites(sites)
  assert.deepEqual(groups.map(g => [g.domain, g.members.length]), [['www.example.test', 4], ['example.test', 3]])
  assert.deepEqual(groups.flatMap(g => g.members), before)
  assert.deepEqual(sites, before)
})

test('Normalize the primary domain only, preserve aliases and exclude stream listeners', () => {
  const groups = groupSites([
    { id: 'a', domains: [' Example.TEST. ', 'www.example.test'] },
    { id: 'b', domains: ['*.example.test'] },
    { id: 'c', domains: ['example.test'] },
    { id: 'd', domains: ['www.example.test'] },
    { id: 'e', domains: ['*'] },
    { id: 'f', domains: [] },
    { id: 'g', stream: {} },
  ])
  assert.deepEqual(groups.map(g => g.members.map(s => s.id)), [['a', 'c'], ['b'], ['d'], ['e'], ['f']])
  assert.equal(groups[0].domain, 'example.test')
  assert.equal(groups[0].members[0].domains[1], 'www.example.test')
})

test('A partial group can be selected and cleared without changing another group', () => {
  const previous = new Set(['a', 'c'])
  const group = [{ id: 'a' }, { id: 'b' }]
  const selected = setSiteSelection(previous, group, true)
  assert.deepEqual(selected, new Set(['a', 'b', 'c']))
  assert.deepEqual(setSiteSelection(selected, group, false), new Set(['c']))
  assert.deepEqual(previous, new Set(['a', 'c']))
})

test('Sum reporting listeners only, weighted by requests, without inventing zero traffic', () => {
  const missing = { traffic_state: 'unavailable', requests_24h: 600, blocked_24h: 3 }
  const idle = { traffic_state: 'ready', requests_24h: 0, blocked_24h: 0 }
  const first = { requests_24h: 120, blocked_24h: 30 }
  const second = { traffic_state: 'partial', requests_24h: 30, blocked_24h: 0 }
  assert.equal(groupTraffic([missing]), null)
  assert.deepEqual(groupTraffic([idle]), { requests: 0, blocked: 0, rate: 0, partial: false })
  assert.deepEqual(groupTraffic([first]), { requests: 120, blocked: 30, rate: 25, partial: false })
  assert.deepEqual(groupTraffic([first, missing]), { requests: 120, blocked: 30, rate: 25, partial: true })
  assert.deepEqual(groupTraffic([first, second]), { requests: 150, blocked: 30, rate: 20, partial: true })
})
