import { ChevronDown, ChevronsDownUp, ChevronsUpDown, ListChecks } from 'lucide-react'
import { Fragment, useId, useState, type ReactNode } from 'react'
import { useAccess } from '../lib/access'
import { deploymentNode } from '../lib/site'
import { dec2, int } from '../lib/format'
import { useMediaQuery } from '../lib/hooks'
import { groupSites, groupTraffic, setSiteSelection } from '../lib/siteGroups'
import type { Site } from '../lib/types'
import { Button, cx } from './ui'
import { SiteBatchDialog } from './SiteBatchDialog'

interface GroupedProps {
  sites: Site[]
  nodeLabel: (node: string) => string
  reload: () => void
  grid: boolean
  stale: boolean
  children: (members: Site[], checkbox: (s: Site) => ReactNode) => ReactNode
}

function SelectBox({ label, selected, total, onChange }: {
  label: string
  selected: number
  total: number
  onChange: (value: boolean) => void
}) {
  return (
    <label className="inline-flex size-9 shrink-0 cursor-pointer items-center justify-center rounded-control hover:bg-hover pointer-coarse:size-11">
      <input type="checkbox" aria-label={label} title={label} checked={selected === total}
        ref={(input) => { if (input) input.indeterminate = selected > 0 && selected < total }}
        onChange={(e) => onChange(e.target.checked)} className="size-4 cursor-pointer accent-(--accent-solid)" />
    </label>
  )
}

export function GroupedSites({ sites, grid, reload, stale, nodeLabel, children }: GroupedProps) {
  const { readOnly } = useAccess()
  const prefix = useId()
  const groups = groupSites(sites)
  const [folded, setFolded] = useState(new Set<string>())
  const [picked, setPicked] = useState(new Set<string>())
  const [batch, setBatch] = useState<Site[] | null>(null)
  const selected = sites.filter((s) => picked.has(s.id))
  const desktop = useMediaQuery('(min-width: 64rem)')
  const showHeading = (group: typeof groups[number]) => !desktop || group.members.length > 1
  const collapsible = groups.filter(showHeading)
  const allFolded = collapsible.every((g) => folded.has(g.domain))
  const select = (items: Site[], checked: boolean) => setPicked((prev) => setSiteSelection(prev, items, checked))
  const checkbox = (site: Site) => !readOnly && (
    <SelectBox label={`选择站点 ${site.name} ${nodeLabel(deploymentNode(site))} ${site.listen_addresses?.join('、') || '全部地址'} :${site.listen_port}`}
      selected={Number(picked.has(site.id))} total={1} onChange={(checked) => select([site], checked)} />
  )
  const toggle = (domain: string) => setFolded((prev) => {
    const next = new Set(prev)
    if (next.has(domain)) next.delete(domain)
    else next.add(domain)
    return next
  })

  const content = groups.map((group, index) => {
    const { domain, label, members } = group
    // 单站点已经有自己的名称、选择框和统计，仅为多监听器保留桌面分组标题。
    const grouped = showHeading(group)
    const closed = grouped && folded.has(domain)
    const id = `${prefix}-group-${index}`
    const count = members.filter((s) => picked.has(s.id)).length
    const traffic = groupTraffic(members)
    const enabled = members.filter((s) => s.enabled).length
    const drafts = members.filter((s) => s.import_review?.length).length
    const heading = grouped && (
      <div className={cx('flex items-center px-2', grid && 'rounded-control border',
        count ? 'border-accent bg-accent-soft' : 'border-line bg-surface')}>
        {!readOnly && <SelectBox label={`选择 ${label} 组`} selected={count} total={members.length}
          onChange={(checked) => select(members, checked)} />}
        <h2 className="min-w-0 flex-1">
          <button type="button" aria-label={`${closed ? '展开' : '折叠'} ${label}`} aria-controls={id} aria-describedby={id + '-traffic'}
            aria-expanded={!closed} onClick={() => toggle(domain)}
            className="flex min-h-11 w-full items-center gap-2 rounded-control px-1 text-left hover:bg-hover sm:pr-3">
            <ChevronDown aria-hidden size={16} className={cx('shrink-0 text-ink-2', closed && '-rotate-90')} />
            <span className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-0.5 py-1.5">
              <span className="mr-auto text-[15px] font-semibold [overflow-wrap:anywhere]">{label}</span>
              <span id={id + '-traffic'} className="flex min-w-0 flex-wrap items-center gap-x-3 text-xs text-ink-2 [overflow-wrap:anywhere]">
                {traffic ? <>
                  {traffic.partial && <span className="text-warn-text">部分统计</span>}
                  <span>24h 请求 <span className="num text-ink">{int(traffic.requests)}</span></span>
                  <span>拦截 <span className="num text-ink">{int(traffic.blocked)}</span></span>
                  <span>拦截率 <span className="num">{dec2(traffic.rate)}%</span></span>
                </> : <span>24h 暂无数据</span>}
              </span>
              <span className="flex flex-wrap items-center gap-x-3 text-xs text-ink-2">
                {!!drafts && <span className="text-warn-text">待核对 {drafts}</span>}
                {!!count && <span className="font-medium text-accent-text">已选 {count}</span>}
                <span>{members.length} 个站点 · 已启用 {enabled}</span>
              </span>
            </span>
          </button>
        </h2>
      </div>
    )
    const body = !closed && children(members, checkbox)
    if (!grid) return (
      <Fragment key={domain}>
        {heading && <tbody className="site-group-heading"><tr><td colSpan={6}>{heading}</td></tr></tbody>}
        <tbody id={id} aria-label={label} hidden={closed}>{body}</tbody>
      </Fragment>
    )
    return (
      <section key={domain} aria-label={label} className={cx('min-w-0 scroll-mt-40', (members.length > 1 || groups.length === 1) && 'col-span-full')}>
        {heading}
        <div id={id} hidden={closed} className={grouped ? 'mt-2' : 'h-full'}>{body}</div>
      </section>
    )
  })

  return (
    <div className={grid ? 'space-y-3' : 'site-list'}>
      <div className={cx('site-selection card flex flex-wrap items-center gap-x-2 gap-y-1 px-2 py-1.5 text-[13px] sm:pr-3',
        selected.length > 0 && 'sticky top-14 z-10 shadow-sm')}>
        {!readOnly && <SelectBox label="全选当前站点" selected={selected.length} total={sites.length}
          onChange={(checked) => select(sites, checked)} />}
        <span className={cx('mr-auto flex flex-wrap items-center gap-x-2', readOnly && 'pl-2')} aria-live="polite">
          <span className="font-medium">{groups.length} 个域名组</span>
          <span className="text-ink-2">{sites.length} 个站点</span>
          {selected.length > 0 && <span className="font-medium text-accent-text">已选 {selected.length}</span>}
        </span>
        {collapsible.length > 0 && <Button small variant="ghost" icon={allFolded ? ChevronsUpDown : ChevronsDownUp}
          onClick={() => setFolded(allFolded ? new Set() : new Set(collapsible.map((g) => g.domain)))}>
          {allFolded ? '展开所有分组' : '折叠所有分组'}
        </Button>}
        {!readOnly && <>
          {!!selected.length && <Button small variant="ghost" onClick={() => setPicked(new Set())}>清空选择</Button>}
          <Button small icon={ListChecks} variant={selected.length ? 'primary' : 'default'}
            disabled={stale || !selected.length || selected.length > 100}
            onClick={() => setBatch(selected)}>批量管理</Button>
          {selected.length > 100 && <span role="alert" className="w-full px-2 text-warn-text">每次最多管理 100 个站点，请减少选择。</span>}
        </>}
      </div>
      {grid ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 2xl:grid-cols-3">{content}</div>
      ) : (
        <div className="card site-table">
          <table className="tbl">
            <caption className="sr-only">防护站点，按主域名分组</caption>
            <thead>
              <tr>
                <th scope="col">站点与路由</th>
                <th scope="col" className="w-28">24h 请求</th>
                <th scope="col" className="w-28">24h 拦截</th>
                <th scope="col" className="w-56">防护模式</th>
                <th scope="col" className="w-24 text-center!">防护能力</th>
                <th scope="col" className="w-56 text-right!">操作</th>
              </tr>
            </thead>
            {content}
          </table>
        </div>
      )}
      {batch && !readOnly && <SiteBatchDialog sites={batch} nodeLabel={nodeLabel} onClose={() => setBatch(null)}
        onSaved={() => { setPicked(new Set()); reload() }} />}
    </div>
  )
}
