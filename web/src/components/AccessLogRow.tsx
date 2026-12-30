import { ChevronRight } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { api, errorText, qs } from '../lib/api'
import { dateTime, int } from '../lib/format'
import { ipRegion } from '../lib/meta'
import { elapsed, statusLabel } from '../lib/timing'
import type { AccessEntry, AccessPage, RemoteRuntime } from '../lib/web'
import { Dialog } from './Dialog'
import { remoteNotice } from './RuntimeStatus'
import { Badge, Button, CopyButton } from './ui'

interface Props {
  entry: AccessEntry
  siteId: string
  siteName: string
  remote?: RemoteRuntime
}

function Agent({ entry, siteId, remote }: Props) {
  const [agent, setAgent] = useState(entry.user_agent)
  const [attempt, setAttempt] = useState(0)
  const [error, setError] = useState('')
  const node = remote?.node_id
  const cursor = entry.detail_cursor
  useEffect(() => {
    if (!node || !cursor) return
    const ctl = new AbortController()
    const signal = AbortSignal.any([ctl.signal, AbortSignal.timeout(40000)])
    let timer: number
    async function read() {
      try {
        const args = qs({ node_id: node, cursor, detail_id: entry.id, limit: 1 })
        const page = await api.get<AccessPage>('/sites/' + encodeURIComponent(siteId) + '/access-logs' + args, signal)
        signal.throwIfAborted()
        if (!page.remote || page.remote.node_id !== node) throw new Error('节点已变更，请重新查询日志')
        if (page.remote.state === 'pending') {
          timer = window.setTimeout(read, 1500)
          return
        }
        if (page.remote.state !== 'ready') throw new Error(remoteNotice(page.remote))
        const item = page.items?.[0]
        if (!item || item.id !== entry.id || item.time !== entry.time)
          throw new Error('未找到这条记录，日志可能已轮转，请重新查询')
        setAgent(item.user_agent || '')
      } catch (e) {
        if (!ctl.signal.aborted) setError(signal.aborted ? '节点读取超时' : errorText(e))
      }
    }
    void read()
    return () => {
      ctl.abort()
      clearTimeout(timer)
    }
  }, [siteId, node, cursor, entry.id, entry.time, attempt])

  if (error)
    return (
      <div className="flex flex-wrap items-center gap-2">
        <span role="alert" className="text-danger-text">
          {error}
        </span>
        <Button
          small
          onClick={() => {
            setError('')
            setAttempt((v) => v + 1)
          }}
        >
          重试读取 UA
        </Button>
      </div>
    )
  if (node && !cursor) return <span className="text-ink-2">节点未提供详情，请检查节点版本后重新查询。</span>
  if (node && agent === undefined)
    return (
      <span role="status" className="text-ink-2">
        正在从节点读取 UA…
      </span>
    )
  if (!agent) return <span className="text-ink-2">未记录。可能是请求未携带 UA，或记录时日志模板省略了该字段。</span>
  return (
    <div className="flex flex-wrap items-start gap-2">
      <code className="min-w-0 flex-1 basis-60 whitespace-pre-wrap">{agent}</code>
      <CopyButton text={agent} what="User-Agent" label="复制 UA" />
    </div>
  )
}

function Item({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid min-w-0 gap-1 border-b border-line py-3 last:border-b-0 sm:grid-cols-[7rem_minmax(0,1fr)] sm:gap-3">
      <dt className="text-ink-2">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}

export function LogRow(props: Props) {
  const { entry: e, remote, siteName } = props
  const [open, setOpen] = useState(false)
  const region = e.ip && ipRegion(e.ip, e.country || '')
  const status = (
    <Badge tone={e.status >= 500 || e.blocked ? 'danger' : e.status >= 400 ? 'warn' : 'accent'} mono>
      {e.status} {statusLabel(e.status)}
    </Badge>
  )
  return (
    <li className="border-b border-line text-[13px] last:border-b-0">
      <button
        type="button"
        aria-haspopup="dialog"
        onClick={() => setOpen(true)}
        className="flex w-full cursor-pointer items-center gap-3 rounded-control px-1 py-3 text-left hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent"
      >
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-2">
            <span>{dateTime(e.time)}</span>
            {status}
            <span className="num text-ink">{e.method}</span>
            <span className="break-all">
              来源 IP <span className="num text-ink">{e.ip || '未记录'}</span> {region}
            </span>
            <span>
              {elapsed(e.duration_ms, 1)} · {int(e.sent)} B
            </span>
            {e.cache && <Badge>{e.cache}</Badge>}
            {e.blocked && <Badge tone="danger">已拦截</Badge>}
          </span>
          <code className="mt-1 block [overflow-wrap:anywhere]">
            {e.host}
            {e.uri}
          </code>
        </span>
        <span className="inline-flex shrink-0 items-center text-accent-text">
          详情
          <ChevronRight size={15} aria-hidden />
        </span>
      </button>
      {open && (
        <Dialog
          placement="right"
          width="42rem"
          title="访问日志详情"
          onClose={() => setOpen(false)}
          subtitle={
            <span className="[overflow-wrap:anywhere]">
              {siteName} · {remote ? remote.node_name || remote.node_id : '主控本机'}
            </span>
          }
          toolbar={
            <div className="flex flex-wrap items-center gap-3 text-[13px]">
              {status}
              <code>{e.method}</code>
              {e.protocol}
              {e.blocked && <Badge tone="danger">已拦截</Badge>}
              <span className="ml-auto text-ink-2">{dateTime(e.time)}</span>
            </div>
          }
        >
          <dl className="text-[13px]">
            <Item label="来源 IP">
              {e.ip ? (
                <div className="flex flex-wrap items-center gap-2">
                  <code className="text-sm font-semibold">{e.ip}</code>
                  <span className="text-ink-2">{region}</span>
                  <CopyButton text={e.ip} what="来源 IP" label="复制 IP" />
                </div>
              ) : (
                <span className="text-ink-2">
                  未记录。历史记录无法补采，请检查日志模板是否包含 <code>$remote_addr</code>。
                </span>
              )}
            </Item>
            <Item label="User-Agent">
              <Agent {...props} />
            </Item>
            <Item label="请求地址">
              <code>
                {e.host}
                {e.uri}
              </code>
              {remote && <p className="mt-1 text-xs text-ink-2">远程日志已省略查询参数。</p>}
            </Item>
            <Item label="请求 ID">
              <div className="flex flex-wrap items-center gap-2">
                <code>{e.id}</code>
                <CopyButton text={e.id} what="请求 ID" label="复制 ID" />
              </div>
            </Item>
            <Item label="处理耗时">{elapsed(e.duration_ms, 1)}</Item>
            <Item label="正文流量">
              接收 {int(e.received)} B · 发送 {int(e.sent)} B
            </Item>
            <Item label="缓存">{e.cache || '未记录'}</Item>
            <Item label="回源">
              {e.origin ? (
                <>
                  <code>{e.origin}</code> · {elapsed(e.origin_ms, 1)}
                  {e.attempts != null && ' · 尝试 ' + e.attempts + ' 次'}
                </>
              ) : (
                '无回源记录'
              )}
            </Item>
            {e.event_id && (
              <Item label="关联事件">
                <Link className="text-accent-text underline" to={'/events' + qs({ event: e.event_id })}>
                  查看关联攻击事件
                </Link>
              </Item>
            )}
            {e.line && !remote && (
              <Item label="自定义日志">
                <code className="whitespace-pre-wrap">{e.line}</code>
              </Item>
            )}
          </dl>
        </Dialog>
      )}
    </li>
  )
}
