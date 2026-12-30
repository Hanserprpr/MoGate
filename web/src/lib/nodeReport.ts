const labels: Record<string, string> = {
  pending: '正在等待节点回传',
  unsupported: '节点版本不支持，请升级节点',
  offline: '节点离线',
  stale: '报告过期或策略尚未同步',
  missing: '节点已移除',
  error: '节点回传失败',
}

export function reportLabel(state: string) {
  return labels[state] ?? '暂无有效报告'
}

export interface InventoryState {
  state?: string
  reporting_nodes?: number
  total_nodes?: number
  limited?: boolean
}

export function inventoryNotice(data: InventoryState) {
  if (!data.state || data.state === 'ready') return ''
  if (data.state !== 'partial') return reportLabel(data.state)
  const coverage = `已收到 ${data.reporting_nodes} / ${data.total_nodes} 个站点实例的报告`
  return coverage + (data.limited ? '，部分记录超出回传限制。' : '，仅显示已上报的数据。')
}
