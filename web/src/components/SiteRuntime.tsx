import { Link } from 'react-router-dom'
import { countryName } from '../lib/meta'
import { saveLines } from '../lib/logs'
import { Select } from './Select'
import { Download, RefreshCw, Search, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { WriteOnly } from '../lib/access'
import { api, errorText, qs } from '../lib/api'
import { dateTime, dec1, int } from '../lib/format'
import { elapsed, statusLabel } from '../lib/timing'
import { useAction, useQuery } from '../lib/hooks'
import type { Site } from '../lib/types'
import type { AccessEntry, AccessPage, RemoteRuntime, SiteRuntime } from '../lib/web'
import { NodeStatus, remoteNotice, RuntimeStatus } from './RuntimeStatus'
import { useFleet } from './Layout'
import { Dialog } from './Dialog'
import { confirmAction } from './Feedback'
import { Async, Badge, Button, Field, IconButton } from './ui'

const bytes = (size: number) => size < 1024 ? size + ' B' : size < 1048576 ? dec1(size / 1024) + ' KiB' : dec1(size / 1048576) + ' MiB'

export function LogRow({ entry: e }: { entry: AccessEntry }) {
  return (
    <li className="border-b border-line py-3 text-[13px] last:border-b-0">
      <details>
        <summary className="cursor-pointer">
          <span className="mr-2 text-xs text-ink-2">{dateTime(e.time)}</span>
          <Badge tone={e.status >= 500 || e.blocked ? 'danger' : e.status >= 400 ? 'warn' : 'accent'} mono>{e.status} {statusLabel(e.status)}</Badge>
          <span className="ml-2 num">{e.method}</span>
          <span className="ml-2 text-xs text-ink-2">{elapsed(e.duration_ms, 1)} · {bytes(e.sent)}</span>
          {e.ip && <span className="ml-2 break-all text-xs text-ink-2">{e.ip} {e.country && countryName(e.country)}</span>}
          {e.cache && <span className="ml-2"><Badge>{e.cache}</Badge></span>}
          <code className="mt-1 block [overflow-wrap:anywhere]">{e.host}{e.uri}</code>
        </summary>
        <div className="mt-2 space-y-1 rounded-control bg-subtle p-3 text-ink-2 [overflow-wrap:anywhere]">
          <div>{!e.ip && '来源未记录 · '}{e.protocol} · 接收 {bytes(e.received)}</div>
          {e.origin && <div>上游 {e.origin} · {elapsed(e.origin_ms, 1)} · 尝试 {e.attempts ?? 1} 次</div>}
          {e.blocked && <Badge tone="danger">已拦截</Badge>}
          <div>请求 ID <code>{e.id}</code></div>
          {e.event_id && <Link className="text-accent-text underline" to={'/events' + qs({event:e.event_id})}>查看关联攻击事件</Link>}
          {e.user_agent && <div>{e.user_agent}</div>}
          {e.line && <code className="block whitespace-pre-wrap">{e.line}</code>}
        </div>
      </details>
    </li>
  )
}

type Filters = { q: string; status: string }

function LogList({ site, remote, nodeId }: { site: Site; remote?: RemoteRuntime; nodeId: string }) {
  const [keyword, setKeyword] = useState('')
  const [status, setStatus] = useState('')
  const [filters, setFilters] = useState<Filters | null>(remote ? null : { q: '', status: '' })
  const [logs, setLogs] = useState<AccessPage>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(!remote)
  const unavailable = remote && ['offline', 'missing', 'unsupported'].includes(remote.state)
  const isRemote = !!remote

  useEffect(() => {
    if (!filters) return
    const controller = new AbortController()
    const { signal } = controller
    let timer: number
    const timeout = window.setTimeout(() => {
      controller.abort()
      clearTimeout(timer)
      setError('读取日志超时，请检查节点连接后重新查询。')
      setLoading(false)
    }, 40_000)
    const read = async (refresh?: number) => {
      try {
        const page = await api.get<AccessPage>('/sites/' + site.id + '/access-logs' + qs({ ...filters, refresh, node_id: nodeId }), signal)
        if (signal.aborted) return
        if (page.remote?.node_id !== remote?.node_id) throw new Error('站点部署节点已变更，请重新打开运行详情。')
        if (page.remote?.state === 'pending') {
          // A forced refresh would restart the node query on every poll.
          timer = window.setTimeout(() => void read(), 2500)
          return
        }
        if (page.remote && page.remote.state !== 'ready') setError(remoteNotice(page.remote))
        else setLogs(page)
      } catch (err) {
        if (signal.aborted) return
        setError(errorText(err))
      }
      clearTimeout(timeout)
      setLoading(false)
    }
    void read(isRemote ? 1 : undefined)
    return () => {
      controller.abort()
      clearTimeout(timer)
      clearTimeout(timeout)
    }
  }, [filters, isRemote, site.id, nodeId, remote?.node_id])

  const rows = logs?.items ?? []
  return (
    <section className="mt-6 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="mr-auto text-sm font-semibold">访问日志</h3>
        <Link className="text-[13px] text-accent-text hover:underline" to={'/access-logs' + qs({site_id:site.id,node_id:remote?.node_id || 'local'})}>查询历史</Link>
        <Button small icon={Download} disabled={loading || !rows.length} onClick={() => saveLines('access',rows)}>导出当前结果</Button>
      </div>
      {!site.web?.access_log && <p className="text-xs text-ink-2">当前未开启记录。可在「网关策略 → 访问日志」中开启，已保留的历史记录仍可查阅。</p>}
      {remote && <p className="text-xs text-ink-2">按需从节点读取，隐藏查询参数、客户端标识和自定义日志行。</p>}
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => {
        event.preventDefault()
        if (loading || unavailable) return
        setError('')
        setLogs(undefined)
        setLoading(true)
        setFilters({ q: keyword.trim(), status })
      }}>
        <Field label="关键词" className="min-w-36 flex-1"><input className="input" value={keyword} maxLength={128} onChange={(e) => setKeyword(e.target.value)} placeholder="IP、域名、路径或请求 ID" /></Field>
        <Field label="状态码" className="w-24"><input className="input num" value={status} pattern="[1-5][0-9]{2}" maxLength={3} inputMode="numeric" onChange={(e) => setStatus(e.target.value)} placeholder="全部" /></Field>
        <Button type="submit" icon={Search} disabled={unavailable} loading={loading}>查询日志</Button>
      </form>
      {loading && <p className="text-xs text-ink-2" role="status">{remote ? '等待节点返回日志，通常需要一次心跳。' : '正在读取日志…'}</p>}
      {error && <p className="text-[13px] text-danger-text [overflow-wrap:anywhere]" role="alert">{error}</p>}
      {logs && (
        <>
          <p className="text-xs text-ink-2" role="status">
            {logs.remote && <span>采样于 {dateTime(logs.remote.sampled_at)} · </span>}
            {filters?.q && <span className="[overflow-wrap:anywhere]">关键词「{filters.q}」 · </span>}
            {filters?.status && <span>状态码 {filters.status} · </span>}
            显示最近 8 MiB 内的 {rows.length} 条结果，最多 100 条。{logs.limited && '已达到读取上限，可在「查询历史」中继续翻页。'}
          </p>
          {(logs.dropped > 0 || logs.write_errors > 0) && <p className="text-xs text-warn-text" role="alert">服务节点日志队列已丢弃 {int(logs.dropped)} 条，写入失败 {int(logs.write_errors)} 次。</p>}
          {!rows.length && <p className="py-4 text-center text-sm text-ink-2">暂无匹配的访问记录</p>}
          <ul>{rows.map((entry, i) => <LogRow entry={entry} key={entry.id + i} />)}</ul>
        </>
      )}
    </section>
  )
}

export function RuntimeDialog({ site, onClose, initialNode }: { site: Site; onClose: () => void; initialNode?: string }) {
  const [nodeId, setNodeId] = useState(site.node_id === '*' && initialNode && initialNode !== 'local' ? initialNode : '')
  const fleet = useFleet()
  const nodes = fleet.data?.items ?? []
  const protocol = site.stream?.protocol.toUpperCase() ?? (site.tls_enabled ? 'HTTPS' : 'HTTP')
  return (
    <Dialog title={'运行详情 · ' + site.name} onClose={onClose} width="44rem" placement="right" subtitle={<span className="block truncate">
      {protocol} :{site.listen_port} · {site.listen_addresses?.join('、') || '全部地址'}
    </span>}>
      {site.node_id === '*' && (
        <div className="mb-3 flex flex-wrap items-center gap-2 border-b border-line pb-3 text-[13px]">
          <label className="flex min-w-0 flex-1 items-center gap-3">
            <span className="shrink-0 font-medium">查看节点</span>
            <Select className="min-w-0 max-w-80 max-md:min-h-11!" value={nodeId} onValue={setNodeId}>
              <option value="">本机</option>
              {nodeId && !nodes.some((n) => n.id === nodeId) && <option value={nodeId}>{nodeId}</option>}
              {nodes.map((n) => <option key={n.id} value={n.id}>{n.name || n.id}{n.status === 'offline' ? '（离线）' : ''}</option>)}
            </Select>
          </label>
          {fleet.error && <Button small onClick={() => fleet.reload()} disabled={fleet.loading}>重试加载节点</Button>}
        </div>
      )}
      <RuntimeContent key={nodeId} site={site} nodeId={nodeId} />
    </Dialog>
  )
}

function RuntimeContent({ site, nodeId }: { site: Site; nodeId: string }) {
  const q = useQuery<SiteRuntime>('/sites/' + site.id + '/runtime' + qs({ node_id: nodeId }))
  const { pending, run } = useAction()
  const { loading, reload } = q
  const interval = q.data?.remote?.state === 'pending' ? 2500 : 10000
  useEffect(() => {
    if (loading) return
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') void reload()
    }, interval)
    return () => clearInterval(timer)
  }, [loading, reload, interval])

  const clear = async () => {
    if (!await confirmAction({
      title: '清空本机代理缓存？', body: '将清空本机该站点的缓存条目和命中统计，不影响其他节点。', action: '清空缓存', danger: true,
    })) return
    if (await run('clear', () => api.post('/sites/' + site.id + '/cache/clear'), '本机缓存已清空')) void reload()
  }
  return (
    <Async q={q}>{(data) => {
      const { local, remote, stream: s, cache: c } = data
      if (nodeId && (local || remote?.node_id !== nodeId)) {
        return <p role="alert" className="text-warn-text">返回的数据与所选节点不符，请切换节点后重试。</p>
      }
      const metrics = site.stream
        ? s && [['当前会话', int(s.active)], ['已接入', int(s.accepted)], ['拒绝', int(s.denied)], ['上行', bytes(s.upload)], ['下行', bytes(s.download)]]
        : c && [['缓存条目', int(c.entries)], ['使用容量', bytes(c.bytes)], ['命中', int(c.hits)], ['未命中', int(c.misses)], ['故障延用', int(c.stale)]]
      return (
        <>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">{local ? '本机运行状态' : '远程运行状态'}</h3>
            <IconButton label="刷新统计" icon={RefreshCw} onClick={() => reload()} disabled={loading} />
          </div>
          {remote && <NodeStatus remote={remote} />}
          {!local && !remote && <p role="status" className="text-[13px] text-warn-text">主控未返回节点信息，请核对主控和节点版本。</p>}
          {data.enabled != null && <RuntimeStatus data={data} />}
          {metrics && <>
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <h3 className="mr-auto text-sm font-semibold">{site.stream ? '四层转发' : '代理缓存'}</h3>
              {local && !site.stream && <WriteOnly><Button small icon={Trash2} loading={!!pending} onClick={clear}>清空缓存</Button></WriteOnly>}
            </div>
            <dl className="grid grid-cols-2 gap-3 rounded-card bg-subtle p-4 sm:grid-cols-5">
              {metrics.map(([label, n]) => <div key={label}><dt className="text-xs text-ink-2">{label}</dt><dd className="num mt-1 text-sm font-semibold">{n}</dd></div>)}
            </dl>
            <p className="mt-1.5 text-xs text-ink-2">配置重载或进程重启后，统计数据可能重置。</p>
          </>}
          {!site.stream && (local || remote) && <LogList key={remote?.node_id ?? 'local'} site={site} nodeId={nodeId} remote={remote} />}
        </>
      )
    }}</Async>
  )
}
