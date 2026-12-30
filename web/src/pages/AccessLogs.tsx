import { Download, Search } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useFleet } from '../components/Layout'
import { remoteNotice } from '../components/RuntimeStatus'
import { Select } from '../components/Select'
import { LogRow } from '../components/AccessLogRow'
import { useSites } from '../components/SiteSelect'
import { Async, Badge, Button, Empty, Field, SkeletonRows } from '../components/ui'
import { api, errorText, qs } from '../lib/api'
import { COUNTRIES } from '../lib/countries'
import { dateTime } from '../lib/format'
import { saveLines } from '../lib/logs'
import type { AccessPage } from '../lib/web'

interface Target {
  site: string
  name: string
  node: string
  label: string
  enabled: boolean
}
interface Query {
  targets: Target[]
  filters: Record<string, string>
}
type Result = { loading?: boolean; error?: string; page?: AccessPage; history: string[] }
const key = (t: Target) => JSON.stringify([t.site, t.node])

async function readPage(t: Target, filters: Query['filters'], cursor: string, signal: AbortSignal) {
  const path = '/sites/' + encodeURIComponent(t.site) + '/access-logs'
  const remote = t.node !== 'local'
  let refresh = remote ? 1 : undefined
  for (;;) {
    const page: AccessPage = await api.get(path + qs({ ...filters, node_id: t.node, cursor, refresh }), signal)
    if ((page.remote?.node_id || 'local') !== t.node) throw new Error('部署节点已改变，请重新选择站点')
    if (!page.remote || page.remote.state === 'ready') return page
    if (page.remote.state !== 'pending') throw new Error(remoteNotice(page.remote))
    refresh = undefined
    await new Promise<void>((resolve) => setTimeout(resolve, 1800))
    signal.throwIfAborted()
  }
}

function Results({ query, onBusy }: { query: Query; onBusy: (busy: boolean) => void }) {
  const [data, setData] = useState<Record<string, Result>>({})
  const controller = useRef<AbortController | null>(null)
  const read = async (target: Target, history: string[], signal: AbortSignal) => {
    const id = key(target)
    const update = (v: Result) => {
      if (!signal.aborted) setData((old) => ({ ...old, [id]: v }))
    }
    update({ loading: true, history })
    try {
      const timeout = AbortSignal.timeout(40000)
      const page = await readPage(target, query.filters, history.at(-1) || '', AbortSignal.any([signal, timeout]))
      update({ page, history })
    } catch (err) {
      update({
        error: err instanceof DOMException && err.name === 'TimeoutError' ? '读取超时，请检查节点状态后重试' : errorText(err),
        history,
      })
    }
  }
  useEffect(() => {
    const ctl = new AbortController()
    controller.current = ctl
    const jobs = [...query.targets]
    const worker = async () => {
      while (jobs.length && !ctl.signal.aborted) await read(jobs.shift()!, [''], ctl.signal)
    }
    const workers = Math.min(4, jobs.length)
    for (let i = 0; i < workers; i++) void worker()
    return () => ctl.abort()
  }, [query])
  const rows = query.targets.flatMap((t) =>
    (data[key(t)]?.page?.items ?? []).map((e) => ({ ...e, site_id: t.site, node_id: t.node })),
  )
  const pending = query.targets.filter((t) => !data[key(t)] || data[key(t)].loading).length
  useEffect(() => onBusy(pending > 0), [pending, onBusy])
  const failed = query.targets.filter((t) => data[key(t)]?.error).length
  if (!query.targets.length) return <Empty icon={Search} title="当前节点没有匹配的站点" />
  return (
    <>
      <div className="flex flex-wrap items-center gap-3 text-[13px] text-ink-2">
        <span className="mr-auto" role="status">
          已显示 {rows.length} 条 · 查询了 {query.targets.length} 个站点实例{pending > 0 && ` · ${pending} 个读取中`}
          {failed > 0 && ` · ${failed} 个读取失败`}
        </span>
        <Button small icon={Download} disabled={!rows.length || pending > 0} onClick={() => saveLines('access', rows)}>
          导出已显示记录
        </Button>
      </div>
      {query.targets.map((t) => {
        const result = data[key(t)]
        const { page, error, history = [''] } = result ?? {}
        const load = (h: string[]) => controller.current && void read(t, h, controller.current.signal)
        return (
          <section key={key(t)} className="card min-w-0 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="break-all text-sm font-semibold">{t.name}</h2>
              <Badge>{t.label}</Badge>
              {!t.enabled && <Badge tone="warn">未开启记录，仅查历史</Badge>}
              {page && (
                <span className="ml-auto text-xs text-ink-2">
                  {page.remote && `采样于 ${dateTime(page.remote.sampled_at)} · `}第 {history.length} 页 ·{' '}
                  {page.items?.length ?? 0} 条
                </span>
              )}
            </div>
            {(!result || result.loading) && (
              <p role="status" className="py-3 text-sm text-ink-2">
                {result ? '正在读取…' : '等待查询…'}
              </p>
            )}
            {error && (
              <div role="alert" className="mt-2 flex flex-wrap items-center gap-2 text-sm text-danger-text">
                {error}
                <Button small onClick={() => load(history)}>
                  重试
                </Button>
              </div>
            )}
            {page && (
              <>
                {(page.dropped > 0 || page.write_errors > 0) && (
                  <p className="py-2 text-xs text-warn-text">
                    节点累计丢弃 {page.dropped} 条，写入失败 {page.write_errors} 次
                  </p>
                )}
                {!page.items?.length && (
                  <p className="py-4 text-sm text-ink-2">
                    {page.next_cursor ? '本次扫描范围内没有匹配记录，可继续查询更早的记录。' : '未找到匹配的访问记录'}
                  </p>
                )}
                <ul className="max-h-[55vh] overflow-auto">
                  {page.items?.map((e) => (
                    <LogRow siteId={t.site} siteName={t.name} remote={page.remote} entry={e} key={e.id} />
                  ))}
                </ul>
                {page.limited && !page.next_cursor && (
                  <p className="text-xs text-warn-text">结果可能不完整，节点未返回分页位置。请重试或检查节点版本。</p>
                )}
              </>
            )}
            {(history.length > 1 || page?.next_cursor) && (
              <div className="mt-3 flex justify-end gap-2">
                <Button small disabled={history.length < 2 || result.loading} onClick={() => load(history.slice(0, -1))}>
                  上一页
                </Button>
                <Button small disabled={!page?.next_cursor} onClick={() => load([...history, page!.next_cursor!])}>
                  更早记录
                </Button>
              </div>
            )}
          </section>
        )
      })}
    </>
  )
}

export default function AccessLogs() {
  const [params] = useSearchParams()
  const sites = useSites()
  const fleet = useFleet()
  const [site, setSite] = useState(params.get('site_id') || '')
  const [node, setNode] = useState(params.get('node_id') || '')
  const [country, setCountry] = useState('')
  const [method, setMethod] = useState('')
  const [event, setEvent] = useState(params.get('event_id') || '')
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const [query, setQuery] = useState<Query>()
  const [busy, setBusy] = useState(false)
  const [revision, setRevision] = useState(0)
  const reset = () => { setQuery(undefined); setBusy(false) }
  const invalid = !!(start && end && Date.parse(start) > Date.parse(end))
  const nodes = [{ id: 'local', name: '主控本机' }, ...(fleet.data?.items ?? [])]
  const targets = (sites.data?.items ?? []).flatMap((s) => {
    if (site && site !== s.id) return []
    const ids = s.node_id === '*' ? nodes.map((n) => n.id) : [s.node_id || 'local']
    return ids
      .filter((id) => !node || id === node)
      .map((id) => ({
        site: s.id,
        name: s.name,
        node: id,
        label: nodes.find((n) => n.id === id)?.name || id,
        enabled: !!s.web?.access_log,
      }))
  })
  return (
    <div className="module-stack">
      <Async q={sites} skeleton={<SkeletonRows rows={3} />}>
        {(d) => (
          <form
            aria-label="访问日志筛选"
            className="card space-y-3 p-4"
            onChange={reset}
            onSubmit={(e) => {
              e.preventDefault()
              if (invalid || busy) return
              setBusy(true)
              const form = new FormData(e.currentTarget)
              setQuery({
                targets,
                filters: {
                  q: String(form.get('q') || '').trim(),
                  status: String(form.get('status') || ''),
                  country,
                  method,
                  event_id: event.trim(),
                  start: start ? new Date(start).toISOString() : '',
                  end: end ? new Date(end).toISOString() : '',
                },
              })
              setRevision((v) => v + 1)
            }}
          >
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Field label="站点">
                <Select
                  value={site}
                  onValue={(v) => {
                    setSite(v)
                    reset()
                  }}
                >
                  <option value="">全部 HTTP 站点</option>
                  {site && !d.items?.some((s) => s.id === site) && <option value={site}>站点已移除</option>}
                  {d.items?.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                      {s.web?.access_log ? '' : '（未开启）'}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="节点">
                <Select
                  value={node}
                  onValue={(v) => {
                    setNode(v)
                    reset()
                  }}
                >
                  <option value="">全部节点</option>
                  {node && !nodes.some((n) => n.id === node) && <option value={node}>{node}</option>}
                  {nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name || n.id}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="来源国家 / 地区">
                <Select
                  value={country}
                  onValue={(v) => {
                    setCountry(v)
                    reset()
                  }}
                >
                  <option value="">全部地区</option>
                  {COUNTRIES.map((c) => (
                    <option key={c.code} value={c.code}>
                      {c.name} · {c.code}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="关键词">
                <input className="input" name="q" maxLength={128} placeholder="IP、域名、路径或请求 ID" />
              </Field>
              <Field label="开始时间">
                <input type="datetime-local" className="input" value={start} onChange={(e) => setStart(e.target.value)} />
              </Field>
              <Field label="结束时间" error={invalid ? '结束时间不能早于开始时间' : undefined}>
                <input type="datetime-local" className="input" value={end} onChange={(e) => setEnd(e.target.value)} />
              </Field>
              <Field label="请求方法">
                <Select
                  value={method}
                  onValue={(v) => {
                    setMethod(v)
                    reset()
                  }}
                >
                  <option value="">全部方法</option>
                  {['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT'].map((v) => (
                    <option key={v} value={v}>
                      {v}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="状态码">
                <input className="input" name="status" inputMode="numeric" pattern="[1-5][0-9]{2}" placeholder="如 200、403" />
              </Field>
              {event && (
                <Field label="关联事件 ID">
                  <input className="input" value={event} onChange={(e) => setEvent(e.target.value)} />
                </Field>
              )}
            </div>
            {fleet.error && (
              <p role="alert" className="text-sm text-warn-text">
                节点列表读取失败，全网部署的站点可能缺少部分节点。
                <Button small onClick={() => void fleet.reload()}>
                  重试
                </Button>
              </p>
            )}
            <div className="flex flex-wrap items-center gap-3 border-t border-line pt-3">
              <p className="basis-full text-xs leading-5 text-ink-2 lg:min-w-48 lg:flex-1">
                每个站点实例每页扫描最多 8 MiB，返回最多 100 条。远程记录隐藏查询串、用户代理和自定义日志行。
                {event && '只有升级后记录的请求支持事件关联。'}
              </p>
              <Link className="inline-flex min-h-11 items-center text-[13px] text-accent-text hover:underline" to="/events">
                攻击日志
              </Link>
              <Link className="inline-flex min-h-11 items-center text-[13px] text-accent-text hover:underline" to="/settings?section=security#audit">
                操作审计
              </Link>
              <Button type="submit" className="ml-auto" variant="primary" icon={Search} loading={busy} disabled={invalid || (!fleet.data && fleet.loading)}>
                查询日志
              </Button>
            </div>
          </form>
        )}
      </Async>
      {query ? (
        <Results key={revision} query={query} onBusy={setBusy} />
      ) : (
        sites.data && (
          <Empty icon={Search} title="选择查询范围后读取访问日志">
            可在站点的「网关策略 → 访问日志」中开启记录。
          </Empty>
        )
      )}
    </div>
  )
}
