import { Download, RefreshCw, Search, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { WriteOnly } from '../lib/access'
import { api, qs } from '../lib/api'
import { dateTime, dec1, int } from '../lib/format'
import { useAction, useQuery } from '../lib/hooks'
import type { Site } from '../lib/types'
import type { AccessEntry, AccessPage, SiteRuntime } from '../lib/web'
import { Dialog } from './Dialog'
import { confirmAction } from './Feedback'
import { Async, Badge, Button, Field, IconButton } from './ui'

const bytes = (size: number) => size < 1024 ? size + ' B' : size < 1048576 ? dec1(size / 1024) + ' KiB' : dec1(size / 1048576) + ' MiB'

function download(logs: AccessEntry[]) {
  const link = document.createElement('a')
  const url = URL.createObjectURL(new Blob(logs.map((e) => JSON.stringify(e) + '\n'), { type: 'application/x-ndjson' }))
  link.href = url
  link.download = 'mogate-access-' + Date.now() + '.jsonl'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function LogRow({ entry: e }: { entry: AccessEntry }) {
  return (
    <li className="border-b border-line py-3 text-[13px] last:border-b-0">
      <details>
        <summary className="cursor-pointer">
          <span className="mr-2 text-xs text-ink-2">{dateTime(e.time)}</span>
          <Badge tone={e.status >= 500 || e.blocked ? 'danger' : e.status >= 400 ? 'warn' : 'accent'} mono>{e.status}</Badge>
          <span className="ml-2 num">{e.method}</span>
          <span className="ml-2 text-xs text-ink-2">{dec1(e.duration_ms)} ms · {bytes(e.sent)}</span>
          {e.cache && <span className="ml-2"><Badge>{e.cache}</Badge></span>}
          <code className="mt-1 block [overflow-wrap:anywhere]">{e.host}{e.uri}</code>
        </summary>
        <div className="mt-2 space-y-1 rounded-control bg-subtle p-3 text-ink-2 [overflow-wrap:anywhere]">
          <div>来源 {e.ip} · {e.protocol} · 接收 {bytes(e.received)}</div>
          {e.origin && <div>上游 {e.origin} · {dec1(e.origin_ms)} ms · 尝试 {e.attempts ?? 1} 次</div>}
          {e.blocked && <Badge tone="danger">已拦截</Badge>}
          <div>请求 ID <code>{e.id}</code></div>
          {e.user_agent && <div>{e.user_agent}</div>}
          {e.line && <code className="block whitespace-pre-wrap">{e.line}</code>}
        </div>
      </details>
    </li>
  )
}

function LogList({ site }: { site: Site }) {
  const [keyword, setKeyword] = useState('')
  const [status, setStatus] = useState('')
  const [search, setSearch] = useState('')
  const logs = useQuery<AccessPage>('/sites/' + site.id + '/access-logs' + search)
  const rows = logs.data?.items ?? []
  return (
    <section className="mt-6 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="mr-auto text-sm font-semibold">访问日志</h3>
        <Button small icon={Download} disabled={logs.loading || !rows.length} onClick={() => download(rows)}>导出当前结果</Button>
      </div>
      {!site.web?.access_log && <p className="text-xs text-ink-2">当前未开启记录。可在「网关策略 → 访问日志」中开启，已保留的历史记录仍可查阅。</p>}
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => {
        event.preventDefault()
        const next = qs({ q: keyword.trim(), status })
        if (next === search) void logs.reload()
        else setSearch(next)
      }}>
        <Field label="关键词" className="min-w-36 flex-1"><input className="input" value={keyword} maxLength={128} onChange={(e) => setKeyword(e.target.value)} placeholder="IP、域名、路径或请求 ID" /></Field>
        <Field label="状态码" className="w-24"><input className="input num" value={status} pattern="[1-5][0-9]{2}" maxLength={3} inputMode="numeric" onChange={(e) => setStatus(e.target.value)} placeholder="全部" /></Field>
        <Button type="submit" icon={Search} loading={logs.loading}>查询</Button>
      </form>
      <Async q={logs}>{(data) => (
        <>
          <p className="text-xs text-ink-3" aria-live="polite">显示最近 8 MiB 内的 {rows.length} 条结果，最多 100 条。{data.limited && '已达到读取上限，请到节点查看完整日志。'}</p>
          {(data.dropped > 0 || data.write_errors > 0) && <p className="text-xs text-warn-text" role="alert">本机日志队列已丢弃 {int(data.dropped)} 条，写入失败 {int(data.write_errors)} 次。</p>}
          {!rows.length && <p className="py-4 text-center text-sm text-ink-2">暂无匹配的访问记录</p>}
          <ul>{rows.map((entry, i) => <LogRow entry={entry} key={entry.id + i} />)}</ul>
        </>
      )}</Async>
    </section>
  )
}

export function RuntimeDialog({ site, onClose }: { site: Site; onClose: () => void }) {
  const q = useQuery<SiteRuntime>('/sites/' + site.id + '/runtime', { interval: 10000 })
  const { pending, run } = useAction()
  const clear = async () => {
    if (!await confirmAction({
      title: '清空本机代理缓存？', body: '「' + site.name + '」缓存和命中统计将清空。后续请求会重新回源，其他节点不受影响。', action: '确认清空', danger: true,
    })) return
    if (await run('clear', () => api.post('/sites/' + site.id + '/cache/clear'), '本机缓存已清空')) void q.reload()
  }
  return (
    <Dialog title={'运行详情 · ' + site.name} onClose={onClose} width="44rem" placement="right" subtitle="统计仅来自当前节点，配置重载或进程重启后可能重置。">
      <Async q={q}>{({ local, stream: s, cache: c }) => {
        if (!local) return <p className="text-sm text-ink-2">该服务部署在远程节点。请在实际提供服务的节点上查看本地运行数据。</p>
        const metrics = site.stream
          ? [['当前会话', int(s.active)], ['已接入', int(s.accepted)], ['拒绝', int(s.denied)], ['上行', bytes(s.upload)], ['下行', bytes(s.download)]]
          : [['缓存条目', int(c.entries)], ['使用容量', bytes(c.bytes)], ['命中', int(c.hits)], ['未命中', int(c.misses)], ['故障延用', int(c.stale)]]
        return (
          <>
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <h3 className="mr-auto text-sm font-semibold">{site.stream ? '四层转发' : '代理缓存'}</h3>
              <IconButton label="刷新统计" icon={RefreshCw} onClick={() => q.reload()} disabled={q.loading} />
              {!site.stream && <WriteOnly><Button small icon={Trash2} loading={!!pending} onClick={clear}>清空缓存</Button></WriteOnly>}
            </div>
            <dl className="grid grid-cols-2 gap-3 rounded-card bg-subtle p-4 sm:grid-cols-5">
              {metrics.map(([label, n]) => <div key={label}><dt className="text-xs text-ink-2">{label}</dt><dd className="num mt-1 text-sm font-semibold">{n}</dd></div>)}
            </dl>
            {!site.stream && <LogList site={site} />}
          </>
        )
      }}</Async>
    </Dialog>
  )
}
