import { Select } from '../../components/Select'
import { Globe, ListFilter, Plus, Server, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { confirmAction } from '../../components/Feedback'
import { FormDialog } from '../../components/FormDialog'
import { siteName, SiteSelect, useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, Empty, Field, IconButton, NumberInput, Segmented, SkeletonRows, type Tone } from '../../components/ui'
import { FeedsTab } from './FeedsTab'
import { useAccess, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { collect, inRange, isLoopback, validIpCidr } from '../../lib/form'
import { dateTime, duration, toDate } from '../../lib/format'
import { useAction, useNow, useQuery } from '../../lib/hooks'
import type { IPRule } from '../../lib/types'

type ListType = IPRule['list_type']
const NAMES: Record<ListType, string> = { blacklist: '黑名单', whitelist: '白名单' }

const SOURCES: Record<string, { label: string; tone: Tone }> = {
  smartban: { label: '智能封禁复核', tone: 'warn' },
  manual: { label: '手动', tone: 'neutral' },
  event: { label: '日志', tone: 'cyber' },
  crowdsec: { label: 'CrowdSec', tone: 'accent' },
}

export function IPTab() {
  const [params, setParams] = useSearchParams()
  const feeds = params.get('list') === 'feeds'
  return (
    <div className="space-y-3">
      <Segmented<'manual' | 'feeds'>
        label="名单来源"
        value={feeds ? 'feeds' : 'manual'}
        options={[{ value: 'manual', label: '手动黑白名单' }, { value: 'feeds', label: '外部黑名单 URL 订阅' }]}
        onChange={(list) => setParams({ tab: 'ip', list: list === 'manual' ? 'blacklist' : list }, { replace: true })}
      />
      {feeds ? <FeedsTab /> : <ManualList />}
    </div>
  )
}

function ManualList() {
  const [params, setParams] = useSearchParams()
  const list: ListType = params.get('list') === 'whitelist' ? 'whitelist' : 'blacklist'
  const q = useQuery<{ items: IPRule[] | null }>('/rules/ip', { interval: 30_000 })
  const sites = useSites().data?.items
  const { run } = useAction()
  // 空值为不筛选，global 为仅看全局规则，其余为站点 ID
  const [scope, setScope] = useState('')
  const [adding, setAdding] = useState(false)
  const [search, setSearch] = useState('')
  const all = (q.data?.items ?? []).filter((r) => !scope || (scope === 'global' ? !r.site_id : r.site_id === scope))
  const count = (t: ListType) => all.filter((r) => r.list_type === t).length

  const remove = async (r: IPRule) => {
    const ok = await confirmAction({
      title: `从${NAMES[list]}移除 ${r.ip_cidr}？`,
      body: list === 'blacklist' ? '移除后，该地址的请求将恢复正常检测，不再因这条规则被拦截。' : '移除后，该地址的请求将重新接受检测，可能被拦截。',
      action: '移除地址',
      danger: true,
    })
    if (ok && (await run('del', () => api.del(`/rules/ip/${r.id}`), `已移除 ${r.ip_cidr}`))) void q.reload()
  }

  return (
    <section className="card overflow-hidden" aria-label="IP 黑白名单">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
        <Segmented<ListType>
          label="名单类型"
          value={list}
          onChange={(v) => setParams({ tab: 'ip', list: v }, { replace: true })}
          options={(['blacklist', 'whitelist'] as const).map((t) => ({
            value: t,
            label: (
              <>
                {NAMES[t]} <span className="num">{q.data ? count(t) : ''}</span>
              </>
            ),
          }))}
        />
        <p className="text-[13px] text-ink-2">{list === 'blacklist' ? '名单内的地址直接拦截' : '名单内的地址跳过全部检测'}</p>
        <div className="ml-auto flex flex-wrap gap-2 max-sm:w-full">
          <Select className="sm:w-44!" aria-label="按生效范围筛选" value={scope} onValue={setScope}>
            <option value="">全部范围</option>
            <option value="global">仅全局生效</option>
            {(sites ?? []).map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </Select>
          <input type="search" className="input sm:w-52!" aria-label="搜索 IP 或备注" placeholder="搜索 IP 或备注" value={search} onChange={(e) => setSearch(e.target.value)} />
          <WriteOnly>
            <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
              添加 IP
            </Button>
          </WriteOnly>
        </div>
      </div>
      <Async q={q} skeleton={<div className="p-5"><SkeletonRows rows={6} /></div>}>
        {() => {
          const needle = search.trim().toLowerCase()
          const rows = all
            .filter((r) => r.list_type === list && `${r.ip_cidr} ${r.reason}`.toLowerCase().includes(needle))
            .sort((a, b) => b.created_at.localeCompare(a.created_at))
          if (!rows.length)
            return needle || scope ? (
              <Empty icon={ListFilter} title="没有匹配的地址" action={
                  <Button
                    onClick={() => {
                      setSearch('')
                      setScope('')
                    }}
                  >
                    清除筛选
                  </Button>
                } />
            ) : (
              <Empty icon={ListFilter} title={`${NAMES[list]}为空`} action={<WriteOnly><Button icon={Plus} onClick={() => setAdding(true)}>添加 IP</Button></WriteOnly>}>
                {list === 'blacklist' ? '也可以在攻击日志的报文详情中直接封禁来源 IP。' : '适合填写监控、办公网络等可信来源。'}
              </Empty>
            )
          return (
            <div className="overflow-x-auto">
              <table className="tbl tbl-pinned min-w-[960px]">
                <caption className="sr-only">{NAMES[list]}</caption>
                <thead>
                  <tr>
                    <th scope="col">IP / CIDR</th>
                    <th scope="col">生效范围</th>
                    <th scope="col">来源</th>
                    <th scope="col" className="w-1/3">备注</th>
                    <th scope="col">添加时间</th>
                    <th scope="col">剩余时间</th>
                    <th scope="col">
                      <span className="sr-only">操作</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => {
                    const src = SOURCES[r.source] ?? { label: r.source || '未知', tone: 'neutral' as const }
                    return (
                      <tr key={r.id}>
                        <td className="num whitespace-nowrap">{r.ip_cidr}</td>
                        <td>
                          <Badge tone={r.site_id ? 'cyber' : 'accent'} icon={r.site_id ? Server : Globe}>
                            {r.site_id ? siteName(sites, r.site_id) : '全局生效'}
                          </Badge>
                        </td>
                        <td>
                          <Badge tone={src.tone}>{src.label}</Badge>
                        </td>
                        <td className="[overflow-wrap:anywhere]">{r.reason || <span className="text-ink-3">无</span>}</td>
                        <td className="num whitespace-nowrap">{dateTime(r.created_at)}</td>
                        <td className="num whitespace-nowrap">
                          <Countdown until={r.expires_at} />
                        </td>
                        <td className="text-right">
                          <WriteOnly><IconButton label={`移除 ${r.ip_cidr}`} icon={Trash2} danger onClick={() => remove(r)} /></WriteOnly>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )
        }}
      </Async>
      {adding && <AddIP list={list} site={scope === 'global' ? '' : scope} onClose={() => setAdding(false)} onSaved={q.reload} />}
    </section>
  )
}

export function Countdown({ until }: { until: string | number | null }) {
  const now = useNow(1000)
  const end = toDate(until)
  if (!end) return <>永久</>
  const left = (end.getTime() - now) / 1000
  return <span title={`到期时间 ${dateTime(end.getTime())}`}>{left > 0 ? duration(left) : <span className="text-ink-3">已过期</span>}</span>
}

const DURATIONS: [string, string][] = [
  ['3600', '1 小时'],
  ['86400', '24 小时'],
  ['604800', '7 天'],
  ['2592000', '30 天'],
  ['0', '永久'],
  ['custom', '自定义'],
]

function AddIP({ list, site, onClose, onSaved }: { list: ListType; site: string; onClose: () => void; onSaved: () => void }) {
  const { admin } = useAccess()
  const [initial] = useState({ confirmed: '', ip: '', list, site_id: site, duration: list === 'blacklist' ? '86400' : '0', hours: 48, reason: '' })
  return (
    <FormDialog
      title={`添加到${NAMES[list]}`}
      initial={initial}
      validate={(f) =>
        collect({
          confirmed: f.duration === '0' && f.list === 'blacklist' && (!admin || f.confirmed !== f.ip.trim()) && '请再次输入完整地址确认永久封禁',
          ip: !validIpCidr(f.ip.trim()) ? '请填写有效的 IP 或 CIDR，例如 203.0.113.7 或 203.0.113.0/24'
            : f.list === 'blacklist' && isLoopback(f.ip) && '不能封禁本机回环地址或回环网段，请先核对真实客户端 IP。',
          hours: f.duration === 'custom' && !inRange(f.hours, 1, 87600) && '请填写 1 到 87600 的整数',
        })
      }
      save={(f) =>
        api.post('/rules/ip', {
          ip_cidr: f.ip.trim(),
          list_type: f.list,
          site_id: f.site_id,
          confirm_permanent: f.list === 'blacklist' && f.duration === '0' && f.confirmed === f.ip.trim(),
          duration_seconds: f.duration === 'custom' ? f.hours * 3600 : Number(f.duration),
          reason: f.reason.trim(),
        })
      }
      submitLabel="添加 IP"
      success={`已添加到${NAMES[list]}并生效`}
      onClose={onClose}
      onSaved={onSaved}
    >
      {(f, set, err) => (
        <>
          <Field label="IP 或 CIDR" required error={err.ip} hint="支持 IPv4 与 IPv6。">
            <input className="input num" spellCheck={false} autoCapitalize="off" value={f.ip} onChange={(e) => set({ ip: e.target.value })} />
          </Field>
          <Field label="生效范围" hint={f.site_id ? '只对所选站点的请求生效。' : '对所有站点的请求生效。'}>
            <SiteSelect allLabel="全局生效" value={f.site_id} onValue={(site_id) => set({ site_id })} />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="有效期">
              <Select value={f.duration} onValue={(choice) => set({ duration: choice })}>
                {DURATIONS.filter(([v]) => v !== '0' || admin || list === 'whitelist').map(([v, l]) => (
                  <option key={v} value={v}>
                    {l}
                  </option>
                ))}
              </Select>
            </Field>
            {f.duration === 'custom' && (
              <Field label="小时数" required error={err.hours}>
                <NumberInput min={1} max={87600} value={f.hours} onValue={(hours) => set({ hours })} />
              </Field>
            )}
          </div>
          {f.duration === '0' && f.list === 'blacklist' && (
            <Field label="确认永久封禁" required error={err.confirmed} hint="请再次输入完整 IP 或网段。封禁将持续到手动移除。">
              <input className="input num" value={f.confirmed} onChange={(e) => set({ confirmed: e.target.value })} />
            </Field>
          )}
          <Field label="备注">
            <input className="input" maxLength={200} value={f.reason} onChange={(e) => set({ reason: e.target.value })} />
          </Field>
        </>
      )}
    </FormDialog>
  )
}
