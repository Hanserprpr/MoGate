import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { WriteOnly } from '../lib/access'
import type { Site } from '../lib/types'
import { Select } from './Select'
import { Field, Panel } from './ui'

/**
 * 按站点配置的策略页共用的当前站点。写入网址，刷新、分享和切换策略时保持不变。
 * 网址未指定时取第一个已启用的站点，之后开关变化不会改变所选站点。
 */
export function useSitePick(items: Site[], on: (s: Site) => boolean) {
  const [params, setParams] = useSearchParams()
  const [initial] = useState(() => items.find(on)?.id)
  const find = (id?: string | null) => items.find((s) => s.id === id)
  const site = find(params.get('site_id')) ?? find(initial) ?? items[0]
  const pick = (id: string) => setParams((prev) => {
    const next = new URLSearchParams(prev)
    next.set('site_id', id)
    return next
  }, { replace: true })
  return [site, pick] as const
}

/** 打开站点编辑并定位到对应设置 */
export const siteEditURL = (id: string, part?: SitePart) => `/sites?edit=${encodeURIComponent(id)}${part ? `&part=${part}` : ''}`
export type SitePart = 'traps' | 'dlp'

interface SitePickerProps {
  items: Site[]
  site: Site
  onPick: (id: string) => void
  on: (s: Site) => boolean
  /** 统计的功能，如「数据防泄漏」 */
  what: string
  /** 选项中的状态文字 */
  state?: (s: Site) => string
}

export function SitePicker({ items, site, onPick, on, what, state = (s) => (on(s) ? '已启用' : '未启用') }: SitePickerProps) {
  return (
    <Panel bodyClass="p-4">
      <Field label="防护站点">
        <Select value={site.id} onValue={onPick}>
          {items.map((s) => <option key={s.id} value={s.id}>{s.name} · {s.domains?.[0] ?? s.id} · {state(s)}</option>)}
        </Select>
      </Field>
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px] text-ink-2">
        <span>共 <span className="num text-ink">{items.length}</span> 个站点，<span className="num text-ink">{items.filter(on).length}</span> 个已启用{what}</span>
        <WriteOnly>
          <Link to={siteEditURL(site.id)} className="ml-auto inline-flex items-center text-accent-text hover:underline max-md:min-h-11">编辑该站点</Link>
        </WriteOnly>
      </div>
    </Panel>
  )
}
