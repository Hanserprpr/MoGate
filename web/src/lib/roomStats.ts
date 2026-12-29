import type { Site } from './types'

const labels = {
  ready: '',
  offline: '节点离线',
  unsupported: '节点需升级',
  stale: '数据过期',
  pending: '等待上报',
  partial: '部分统计',
  missing: '无数据',
  disabled: '已停用',
  bypass: '已旁路',
}

type RoomSite = Pick<Site, 'id' | 'node_id' | 'mode' | 'enabled' | 'waiting_room' | 'waiting_room_stats'>

// Older hubs return their own counters (often zero) for remote sites.
// Only local sites can safely display a sample without an explicit state.
export function roomStats(site: RoomSite, sample = site.waiting_room_stats) {
  const local = !site.node_id || site.node_id === 'local'
  const state = !site.enabled || !site.waiting_room?.enabled ? 'disabled'
    : site.mode === 'bypass' ? 'bypass'
    : !sample || sample.enabled === false || (sample.site_id && sample.site_id !== site.id) ? 'missing'
    : sample.state || (local ? 'ready' : 'unsupported')
  const data = (state === 'ready' || state === 'partial') && sample && validCount(sample.active_users) && validCount(sample.queued_users)
    ? sample : null
  const label = state === 'ready' && !data ? labels.missing : labels[state] ?? labels.missing
  // Foreground heartbeats measure a subset of the occupied slots. Older
  // agents still report capacity and queues without this optional measure.
  const online = data?.online_users != null && validCount(data.online_users) && data.online_users <= data.active_users ? data.online_users : null
  return { data, online, label, partial: state === 'partial', canClear: state === 'ready' && !!data && data.active_users + data.queued_users > 0 }
}

const validCount = (n: number) => Number.isSafeInteger(n) && n >= 0

export function roomQueue(sites: RoomSite[]) {
  let queued = 0
  let measured = 0
  let partial = false
  for (const site of sites) {
    const stats = roomStats(site)
    if (!stats.data) continue
    queued += stats.data.queued_users
    partial ||= stats.partial
    measured++
  }
  return { queued: measured ? queued : null, partial: partial || measured < sites.length }
}
