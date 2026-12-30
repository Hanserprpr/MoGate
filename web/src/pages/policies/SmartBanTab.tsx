import { Select } from '../../components/Select'
import { Ban, RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { confirmAction } from '../../components/Feedback'
import { siteEditURL } from '../../components/SitePicker'
import { useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, Empty, Segmented } from '../../components/ui'
import { useAccess, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { dateTime, dec1 } from '../../lib/format'
import { useAction, useNow, useQuery } from '../../lib/hooks'
import { attackLabel } from '../../lib/meta'
import { trapConfig } from '../../lib/site'

type RecordRow = { override?: 'whitelist' | 'blacklist' | 'permanent'; site_id: string; ip: string; history: number[]; changed: number; until: number; reason: string }
type Network = { site_id: string; prefix: string; addresses: number; malicious: number; requests: number; review: boolean; node_id?: string }
type Report = { recurring?: { site_id: string; prefix: string; days: number }[]; items: RecordRow[]; networks: Network[]; managed: boolean }
const endpoint = '/rules/smart-bans'
const TRAP_STATE = { off: '未启用', observe: '仅记录', block: '拦截' }

export function SmartBanTab() {
  const sites = useSites(30_000)
  const q = useQuery<Report>(endpoint, { interval: 30_000 })
  const { admin, readOnly } = useAccess()
  const { run, pending } = useAction()
  const [params, setParams] = useSearchParams()
  const id = params.get('site_id')
  const [search, setSearch] = useState('')
  const [tab, setTab] = useState<'ip' | 'net'>('ip')
  const [limit, setLimit] = useState(50)
  const now = useNow(5000)
  const reload = () => { void q.reload(); void sites.reload() }

  return (
    <Async q={sites}>{({ items }) => (
      <Async q={q}>{({ managed, items: records, networks, recurring = [] }) => {
        const site = items?.find((s) => s.id === id) ?? items?.[0]
        if (!site) return <Empty icon={Ban} title="还没有 HTTP 站点">添加站点后即可启用智能封禁。</Empty>
        const traps = trapConfig(site)
        const active = site.smart_ban && site.mode === 'protect' && site.enabled
        const writable = !managed && !readOnly && !q.error && !sites.error
        const needle = search.trim().toLowerCase()
        const rows = records.filter((r) => r.site_id === site.id && r.ip.includes(needle))
        const nets = networks.filter((n) => n.site_id === site.id && n.prefix.includes(needle))
        const repeats = recurring.filter((n) => n.site_id === site.id && n.prefix.includes(needle))
        const total = tab === 'ip' ? rows.length : nets.length
        const toggle = async () => {
          const enable = !site.smart_ban
          const ok = await confirmAction({
            title: `${enable ? '启用' : '停用'}「${site.name}」的智能封禁？`,
            body: enable ? '防护模式下将自动临时封禁重复攻击的 IP，接管 Vibe Guard 的自动封禁。已有未到期记录会继续生效。' : '停止执行智能封禁，保留历史和手动黑名单。Vibe Guard 将按原有设置运行。',
            action: enable ? '启用智能封禁' : '停用智能封禁', danger: !enable,
          })
          if (ok) {
            await run('toggle', () => api.put(`/sites/${encodeURIComponent(site.id)}`, { smart_ban: enable }), '站点策略已更新')
            reload()
          }
        }
        const act = async (r: RecordRow | Network, release = false) => {
          const net = 'prefix' in r
          const address = net ? r.prefix : r.ip
          const action = release ? '解除临时封禁' : net ? '封禁网段 30 分钟' : '永久封禁 IP'
          const ok = await confirmAction({
            title: `${action}？`,
            body: `站点「${site.name}」 · ${address}。` + (release ? '保留累进历史。手动黑名单和其他规则仍有效。' :
              `共用该${net ? '网段' : '出口'}的正常用户也会受影响。${net ? '30 分钟后自动到期。' : '永久规则不会自动到期。'}可在 IP 黑名单移除。`),
            action, danger: !release,
          })
          if (!ok) return
          await run(address, () => api.post(endpoint + (release ? '/release' : '/confirm'), {
            site_id: site.id, address, changed: net ? undefined : r.changed,
            confirm: release ? undefined : address, node_id: net ? r.node_id : undefined,
          }), release ? '临时封禁已解除' : '已添加到站点黑名单')
          reload()
        }

        return <section className="card min-w-0 divide-y divide-line" aria-label="智能封禁">
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="font-semibold">智能封禁</h2>
              <Select className="min-w-0 sm:w-56!" aria-label="选择防护站点" value={site.id} onValue={(choice) => { setParams({ tab: 'smart-ban', site_id: choice }, { replace: true }); setLimit(50); setSearch('') }}>
                {items?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </Select>
              <Badge tone={active ? 'accent' : 'neutral'}>{active ? '防护中' : site.smart_ban ? '等待站点进入防护模式' : '未启用'}</Badge>
              {admin && writable && <Button className="ml-auto" variant={site.smart_ban ? 'default' : 'primary'} disabled={!!pending} loading={pending === 'toggle'} onClick={toggle}>{site.smart_ban ? '停用智能封禁' : '启用智能封禁'}</Button>}
            </div>
            <p className="text-sm text-ink-2">5 分钟内累计 5 分，首次封禁 15 分钟。重复攻击逐级延长，最长 30 天。永久封禁和网段封禁须由管理员确认。</p>
            <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-ink-2">
              <span>陷阱路径：<span className="text-ink">{TRAP_STATE[traps.mode]}</span>{traps.mode !== 'off' && `，共 ${traps.paths.length} 条`}。{traps.mode !== 'block' && '改为拦截后，扫描器命中两次即可触发临时封禁。'}</span>
              <WriteOnly><Link className="inline-flex items-center text-accent-text hover:underline max-md:min-h-11" to={siteEditURL(site.id, 'traps')}>设置陷阱路径</Link></WriteOnly>
            </p>
            {managed && <p className="text-sm text-warn-text">当前为受管节点，请到主控操作。</p>}
            <details className="text-[13px] leading-6 text-ink-2">
              <summary className="cursor-pointer text-accent-text">计分与升级规则</summary>
              <p>明确攻击每次 1 分，扫描和敏感文件探测每次 0.5 分，主动访问陷阱路径每次 2.5 分。白名单、仅观察、普通限流和封禁期间的访问不计分。</p>
              <p>24 小时内第二次封 2 小时，第三次封 24 小时。7 天内满 5 次封 7 天，30 天内满 10 次封 30 天并提示复核。各档取最长时长。</p>
              <p>近 10 分钟同一网段满 5 个 IP 触发封禁时标记，满 10 个时对已有计分的来源限速至每分钟 10 次。满 20 个、节点有至少 20 次计分请求且占比超过 90% 时建议封禁网段 30 分钟。</p>
            </details>
          </div>
          <div className="flex flex-wrap items-center gap-2 px-4 py-3">
            <Segmented label="记录类型" value={tab} options={[{ value: 'ip', label: 'IP 记录' }, { value: 'net', label: '网段关联' }]} onChange={(v) => { setTab(v); setLimit(50); setSearch('') }} />
            <input className="input sm:ml-auto sm:w-52!" type="search" aria-label="搜索地址" placeholder="搜索地址" value={search} onChange={(e) => { setSearch(e.target.value); setLimit(50) }} />
            <Button icon={RefreshCw} onClick={reload} disabled={q.loading || sites.loading}>刷新</Button>
          </div>
          {tab === 'net' && repeats.length > 0 && (
            <details className="p-4 text-sm">
              <summary className="cursor-pointer text-warn-text">建议人工复核 · {repeats.length} 个网段多日出现集中攻击</summary>
              <p className="mt-2 text-ink-2">近 30 天内，至少 2 个 UTC 自然日各有 5 个不同 IP 触发封禁。此提示不会自动封禁网段。</p>
              <ul className="mt-2 max-h-52 overflow-auto">{repeats.map((n) => <li className="num break-all py-1" key={n.prefix}>{n.prefix} · {n.days} 天</li>)}</ul>
            </details>
          )}
          {!total ? <Empty icon={Ban} title={needle ? '没有匹配的地址' : tab === 'ip' ? '近 30 天没有封禁记录' : '近 10 分钟没有可疑网段'} /> :
            <ul className="divide-y divide-line">
              {tab === 'ip' ? rows.slice(0, limit).map((r) => {
                const live = r.until > now
                const review = active && live && !r.override && r.history.length >= 10
                const result = r.override === 'whitelist' ? '白名单豁免' : r.override === 'permanent' ? '永久黑名单' : r.override ? '临时黑名单' : null
                return <li key={r.ip} className="flex flex-wrap items-center gap-3 p-4">
                  <div className="min-w-0 flex-1 basis-60 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className="num break-all">{r.ip}</strong>
                      <Badge tone={review ? 'warn' : live && active && !result ? 'danger' : 'neutral'}>{result ?? (!r.until ? '已解除' : !live ? '已到期' : !active ? '已暂停' : review ? '建议永久封禁' : '临时封禁')}</Badge>
                    </div>
                    <p className="text-[13px] text-ink-2">{attackLabel(r.reason)} · 近 30 天 {r.history.length}{r.history.length === 10 ? '+' : ''} 次 · {r.until ? '自动封禁到期' : '临时封禁解除'} {dateTime(r.until || r.changed)}</p>
                    <details className="text-xs text-ink-2"><summary className="cursor-pointer py-1">查看触发时间</summary>{r.history.map((at) => <div className="num py-1" key={at}>{dateTime(at)}</div>)}</details>
                  </div>
                  {writable && live && <Button disabled={!!pending} onClick={() => act(r, true)}>解除临时封禁</Button>}
                  {admin && writable && review && <Button variant="danger" disabled={!!pending} onClick={() => act(r)}>永久封禁</Button>}
                </li>
              }) : nets.slice(0, limit).map((n) => <li className="flex flex-wrap items-center gap-3 p-4" key={n.prefix + n.node_id}>
                <div className="min-w-0 flex-1 basis-60 space-y-1">
                  <strong className="num break-all">{n.prefix}</strong> <Badge tone="warn">{!active ? '已暂停' : n.review ? '建议临时封禁' : n.addresses >= 10 ? '可疑来源限速' : '可疑网段'}</Badge>
                  <p className="break-all text-[13px] text-ink-2">{n.node_id || '本机'} · 近 10 分钟 {n.addresses} 个 IP 触发封禁 · 计分请求 {n.malicious} / {n.requests}（{n.requests ? dec1(100 * n.malicious / n.requests) + '%' : '暂无样本'}）</p>
                </div>
                {admin && writable && active && n.review && <Button variant="danger" disabled={!!pending} onClick={() => act(n)}>封禁网段 30 分钟</Button>}
              </li>)}
            </ul>}
          <div className="flex flex-wrap items-center justify-between gap-3 p-4 text-[13px] text-ink-2">
            <span>共 {total} 条</span>
            {limit < total && <Button onClick={() => setLimit(limit + 50)}>显示更多</Button>}
            <Link className="text-accent-text underline" to="/policies?tab=ip">管理已确认的黑名单</Link>
          </div>
        </section>
      }}</Async>
    )}</Async>
  )
}
