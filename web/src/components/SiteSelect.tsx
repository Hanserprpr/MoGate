import { Select } from './Select'
import { qs } from '../lib/api'
import { useQuery } from '../lib/hooks'
import type { Site } from '../lib/types'

/** 四层转发不接入 HTTP 防护、演练与策略选择器。 */
export function useSites(interval?: number, nodeId?: string) {
  const q = useQuery<{ items: Site[] | null }>('/sites' + qs({ traffic_node_id: nodeId }), { interval, resetOnChange: true })
  return { ...q, data: q.data && { items: q.data.items?.filter((s) => !s.stream) ?? null } }
}

export function siteName(sites: Site[] | null | undefined, id: string): string {
  if (!id || id === '*') return '全部站点'
  return sites?.find((s) => s.id === id)?.name ?? '已删除的站点'
}

/** 规则生效范围。空值表示全部站点；其余属性由 Field 注入。 */
export function SiteSelect({ value, onValue, allLabel = '全部站点', ...rest }: { value: string; onValue: (id: string) => void; allLabel?: string; id?: string }) {
  const { data } = useSites()
  const items = data?.items ?? []
  const current = value === '*' ? '' : value
  return (
    <Select value={current} onValue={onValue} {...rest}>
      <option value="">{allLabel}</option>
      {current && !items.some((s) => s.id === current) && <option value={current}>{data ? '已删除的站点' : '加载中'}</option>}
      {items.map((s) => (
        <option key={s.id} value={s.id}>
          {s.name}
        </option>
      ))}
    </Select>
  )
}
