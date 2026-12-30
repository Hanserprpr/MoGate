import { Bot, Globe, MousePointerClick, RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Select } from '../components/Select'
import { Async, Button, Empty, Field, Pagination, Panel, Segmented } from '../components/ui'
import { useQuery } from '../lib/hooks'
import { int, shortDateTime } from '../lib/format'
import { RANGES } from '../lib/timeline'

const kinds = { search: '搜索收录', training: '模型训练', user: '用户主动访问', other: '其他采集', referral: '引流' }
const names: Record<string, string> = {
  OpenAI: 'OpenAI · ChatGPT', Anthropic: 'Anthropic · Claude', ByteDance: '字节跳动 · 豆包',
  Meta: 'Meta AI', Google: 'Google · Gemini', Microsoft: 'Microsoft · Copilot', xAI: 'xAI · Grok',
}
const label = (name: string) => names[name] || name
interface Site {
  id: string; name: string; observed: number; requests: number; missing: boolean
  first: string | null; last: string | null
}
interface Item {
  site_id: string; platform: string; kind: keyof typeof kinds; bot?: string
  requests: number; verified?: number; success?: number; blocked?: number; tagged?: number
}
interface Report { start: string; end: string; sites: Site[]; platforms: string[]; items: Item[] }

function summarize(items: Item[]) {
  const v = { crawls: 0, verified: 0, success: 0, blocked: 0, referrals: 0, tags: 0 }
  for (const row of items) {
    if (row.kind === 'referral') {
      v.referrals += row.requests - (row.tagged ?? 0)
      v.tags += row.tagged ?? 0
    } else {
      v.crawls += row.requests
      v.verified += row.verified ?? 0
      v.success += row.success ?? 0
      v.blocked += row.blocked ?? 0
    }
  }
  return v
}

function Results({ report, site, platform, clear }: {
  report: Report; site: string; platform: string; clear: () => void
}) {
  const sites = report.sites.filter(s => !site || s.id === site)
  const byID = new Map(sites.map(s => [s.id, s]))
  const rows = report.items.filter(r => byID.has(r.site_id) && (!platform || platform === r.platform))
  const groups = new Map<string, Item[]>()
  for (const row of rows) {
    const key = JSON.stringify([row.site_id, row.platform])
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key)!.push(row)
  }
  const totals = summarize(rows)
  const summary = Array.from(groups, ([key, items]) => ({
    key, items, site: byID.get(items[0].site_id)!, platform: items[0].platform, ...summarize(items),
  })).sort((a, b) => b.referrals - a.referrals || b.crawls - a.crawls || b.tags - a.tags)
  const maxCrawls = summary.reduce((n, row) => Math.max(n, row.crawls), 1)
  const [page, setPage] = useState(1)
  const size = 20
  const current = Math.min(page, Math.max(1, Math.ceil(summary.length / size)))
  const observed = sites.reduce((n, s) => n + s.observed, 0)
  const requests = sites.reduce((n, s) => n + s.requests, 0)
  const first = sites.flatMap(s => s.first ? [s.first] : []).sort()[0]
  const incomplete = sites.filter(s => s.missing || !s.observed || s.observed < s.requests)
  const kpis = [
    ['爬虫请求', totals.crawls, '按 User-Agent 识别，含未核实请求'],
    ['网段匹配', totals.verified, '来源 IP 与已加载的网段一致'],
    ['成功响应', totals.success, '爬虫收到 2xx 或 304'],
    ['AI 引流落地', totals.referrals, '浏览器携带 AI 站点来源'],
  ] as const
  return <>
    <div className="flex flex-wrap items-center justify-between gap-2 text-xs leading-5 text-ink-2" role="status">
      <span>本地时间　{shortDateTime(report.start)} 至 {shortDateTime(report.end)}</span>
      <span>已分析 {int(observed)} / {int(requests)} 次请求{first && '　最早记录 ' + shortDateTime(first).slice(0, 11)}</span>
    </div>
    {incomplete.length > 0 && <details className="rounded-control bg-warn-soft px-4 py-2 text-[13px] text-warn-text">
      <summary className="min-h-8 cursor-pointer leading-8">{incomplete.length} 个站点缺少部分或全部数据，仅汇总已采集请求</summary>
      <ul className="pb-2">{incomplete.map(s => <li className="wrap-anywhere" key={s.id}>
        {s.name} · {s.missing ? '节点未及时上报' : !s.requests ? '暂无请求记录' : '存在未采集的历史请求'} · 已分析 {int(s.observed)} / {int(s.requests)}
      </li>)}</ul>
    </details>}
    <div className="card grid grid-cols-2 lg:grid-cols-4">
      {kpis.map(([title, value, hint], i) => <div key={title} className="border-line p-4 odd:border-r max-lg:nth-[-n+2]:border-b lg:not-last:border-r">
        <div className="flex items-center gap-2 text-[13px] text-ink-2">
          {i === 3 ? <MousePointerClick size={16} className="text-accent-text" aria-hidden /> : null}{title}
        </div>
        <div className={'num my-1 text-2xl font-semibold ' + (i === 3 ? 'text-accent-text' : '')}>{observed ? int(value) : '—'}</div>
        <p className="text-xs leading-5 text-ink-2">{hint}</p>
      </div>)}
    </div>
    <Panel title="站点与平台" icon={Globe} bodyClass="" actions={<span className="text-xs text-ink-2">{summary.length} 组 · 展开查看爬虫明细</span>}>
      {summary.length === 0 ? <Empty icon={Bot} title={!sites.length ? '没有可用的 HTTP 站点' : !observed ? '所选范围暂无采集数据' : '未发现匹配的爬虫或引流'}
        action={(site || platform) && <Button onClick={clear}>清除筛选</Button>} /> :
        <div className="divide-y divide-line">
          <div aria-hidden className="hidden grid-cols-[minmax(0,1.6fr)_minmax(0,1.3fr)_repeat(6,minmax(0,1fr))] gap-2 bg-subtle px-5 py-3 text-right text-xs text-ink-2 lg:grid">
            <span className="text-left">站点</span><span className="text-left">平台</span>
            <span>爬虫请求</span><span>网段匹配</span><span>成功响应</span><span>防护处置</span><span>引流落地</span><span>仅 UTM</span>
          </div>
          {summary.slice((current - 1) * size, current * size).map(g => <details key={g.key} className="group">
            <summary className="grid min-h-14 cursor-pointer list-none grid-cols-3 items-center gap-x-2 gap-y-3 px-5 py-3 hover:bg-hover lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1.3fr)_repeat(6,minmax(0,1fr))] [&::-webkit-details-marker]:hidden">
              <span className="col-span-2 flex items-center gap-2 font-medium wrap-anywhere lg:col-span-1">
                <span aria-hidden className="text-ink-2 transition-transform group-open:rotate-90 motion-reduce:transition-none">›</span>{g.site.name}
              </span>
              <span className="text-[13px] wrap-anywhere text-ink-2 max-lg:text-right">{label(g.platform)}</span>
              {([['爬虫请求',g.crawls],['网段匹配',g.verified],['成功响应',g.success],['防护处置',g.blocked],['引流落地',g.referrals],['仅 UTM',g.tags]] as const)
                .map(([name, value], i) => <span key={name} className="relative text-right">
                  <span className="block text-xs text-ink-2 lg:sr-only">{name}</span>
                  <span className={'num ' + (i === 4 && value ? 'font-semibold text-accent-text' : '')}>{int(value)}</span>
                  {i === 0 && value > 0 && <span aria-hidden className="absolute right-0 -bottom-1 h-0.5 rounded-full bg-cyber" style={{width: (value / maxCrawls * 100) + '%'}} />}
                </span>)}
            </summary>
            <div className="bg-subtle px-5 py-3 text-[13px] leading-6">
              {g.items.filter(r => r.bot).map(r => <div className="flex flex-wrap justify-between gap-x-4 py-1" key={r.bot}>
                <span className="wrap-anywhere"><span className="num">{r.bot}</span> · {kinds[r.kind]}</span>
                <span className="text-ink-2">请求 {int(r.requests)}　匹配 {int(r.verified)}　成功 {int(r.success)}　处置 {int(r.blocked)}</span>
              </div>)}
              <div>来源域名匹配 {int(g.referrals)} 次，另有 {int(g.tags)} 次仅带 UTM 标记。</div>
            </div>
          </details>)}
        </div>}
      {summary.length > size && <Pagination page={current} size={size} total={summary.length} onPage={setPage} />}
    </Panel>
    <div className="space-y-1 text-[13px] leading-6 text-ink-2">
      <p>引流落地按带 AI 来源的浏览器 HTML 导航计次，仅统计返回 200 的请求。重复打开可能重复计数，无法据此确定访客数或会话数。</p>
      <p>无来源但带 AI 平台 utm_source 的请求单列为「仅 UTM」。来源可伪造，CDN 直接命中和隐藏来源的访问可能漏计。</p>
      <p>防护处置包括拦截及人机验证。未开启来源核验的站点不计入网段匹配。Meta 仅匹配所属网络。历史日志不回填。</p>
    </div>
  </>
}

export default function AITraffic() {
  const [params, setParams] = useSearchParams()
  const range = RANGES.find(r => r.value === params.get('range'))?.value ?? '24h'
  const site = params.get('site_id') || ''
  const platform = params.get('platform') || ''
  const q = useQuery<Report>('/dashboard/ai-traffic?range=' + range, { resetOnChange: true })
  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next)
  }
  const clear = () => setParams({ range })
  return <div className="space-y-4">
    <div className="grid grid-cols-2 items-end gap-3 md:flex md:flex-wrap">
      <Field label="站点" className="min-w-0 flex-[2_1_200px]">
        <Select disabled={!q.data} value={site} onValue={v => update('site_id', v)}>
          <option value="">全部站点</option>
          {site && !q.data?.sites.some(s => s.id === site) && <option value={site}>{q.data ? '站点已移除' : '加载中'}</option>}
          {q.data?.sites.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
        </Select>
      </Field>
      <Field label="AI 平台" className="min-w-0 flex-[1_1_180px]">
        <Select disabled={!q.data} value={platform} onValue={v => update('platform', v)}>
          <option value="">全部平台</option>
          {platform && !q.data?.platforms.includes(platform) && <option value={platform}>{q.data ? '未知平台' : '加载中'}</option>}
          {q.data?.platforms.map(p => <option key={p} value={p}>{label(p)}</option>)}
        </Select>
      </Field>
      <Segmented label="时间范围" className="col-span-2 max-md:w-full max-md:[&_button]:min-h-11 max-md:[&_button]:flex-1 max-md:[&_button]:px-1" value={range} options={RANGES} onChange={r => update('range', r)} />
      {(site || platform) && <Button variant="ghost" onClick={clear}>重置筛选</Button>}
      <Button className={!site && !platform ? 'col-span-2' : undefined} loading={q.loading} icon={RefreshCw} onClick={q.reload}>刷新</Button>
    </div>
    <Async q={q}>{report => <Results key={JSON.stringify([range, site, platform])} report={report} site={site} platform={platform} clear={clear} />}</Async>
  </div>
}
