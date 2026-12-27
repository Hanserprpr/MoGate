import { dateTime, dec1 } from '../lib/format'
import type { RemoteRuntime, SiteRuntime } from '../lib/web'
import { Badge } from './ui'

const stateText = {
  pending: '等待节点上报，通常需要一次心跳。',
  ready: '',
  stale: '以下为上次采样，不能代表当前状态。',
  unsupported: '请将服务节点升级到 v1.5.2 或更高版本。',
  offline: '节点离线，请检查节点服务与主控连接。',
  missing: '找不到部署节点，请核对站点的部署范围。',
  error: '节点未能返回数据，请检查节点状态后重试。',
}

export function remoteNotice(remote: RemoteRuntime) {
  return remote.message || stateText[remote.state]
}

export function NodeStatus({ remote: n }: { remote: RemoteRuntime }) {
  const failed = !!n.last_error || n.status === 'error'
  const syncing = n.sync_requested || n.applied_revision !== n.desired_revision
  const offline = n.status === 'offline'
  const missing = n.status === 'missing'
  const occupied = /address already in use|EADDRINUSE|端口.*占用/i.test(n.last_error ?? '')
  return (
    <div className="mb-4 space-y-2 text-[13px] [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="font-semibold">{n.node_name || n.node_id}</h3>
        <Badge tone={offline || missing ? 'warn' : failed ? 'danger' : 'accent'}>
          {missing ? '节点不存在' : offline ? '离线' : failed ? '节点异常' : '在线'}
        </Badge>
        {!missing && <>
          <span className="text-ink-2">策略 v{n.applied_revision} / 目标 v{n.desired_revision}</span>
          <Badge tone={failed ? 'danger' : syncing || offline ? 'warn' : 'accent'}>
            {failed ? '同步失败' : offline ? '同步待确认' : syncing ? '同步中' : '已同步'}
          </Badge>
        </>}
      </div>
      {!missing && <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2">
        <span>最近心跳 {dateTime(n.last_seen_at)}</span>
        <span>最近采样 {dateTime(n.sampled_at)}</span>
      </div>}
      {n.last_error && <div className="space-y-1 rounded-control bg-danger-soft p-3 text-danger-text">
        <p className="font-medium">节点同步失败{occupied && ' · 监听地址或端口已占用'}</p>
        <code className="block text-xs">{n.last_error}</code>
        {occupied && <p>请在节点上核对报错地址和端口的占用进程，再到「节点管理」重新同步。</p>}
      </div>}
      {n.state !== 'ready' && <p role="status" className={n.state === 'pending' ? 'text-ink-2' : 'text-warn-text'}>
        {remoteNotice(n)}
      </p>}
    </div>
  )
}

export function RuntimeStatus({ data }: { data: SiteRuntime }) {
  const listeners = data.listeners ?? []
  const origins = data.origins ?? []
  const failures = origins.filter((o) => o.healthy === false).length
  return (
    <div className="mb-5 space-y-4 text-[13px] [overflow-wrap:anywhere]">
      <section>
        <div className="mb-1 flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold">端口监听</h3>
          {data.enabled != null && <Badge tone={data.enabled ? 'accent' : 'neutral'}>{data.enabled ? '站点已启用' : '站点已停用'}</Badge>}
        </div>
        {!listeners.length && <p className="text-ink-2">{data.enabled === false ? '站点已停用，未接收流量。' : '暂无监听记录。'}</p>}
        <ul className="divide-y divide-line">
          {listeners.map((l, i) => (
            <li key={i} className="flex flex-wrap items-center gap-2 py-1.5">
              <Badge mono>{l.protocol.toUpperCase()}</Badge>
              <code className="mr-auto">{l.address}</code>
              <Badge tone={l.listening ? 'accent' : data.enabled ? 'danger' : 'neutral'}>{l.listening ? '监听中' : '未监听'}</Badge>
            </li>
          ))}
        </ul>
      </section>
      {!!origins.length && <details open={origins.length <= 4}>
        <summary className="py-1 text-sm font-semibold max-md:min-h-11">
          回源健康 <span className="text-xs font-normal text-ink-2">{origins.length} 条</span>
          {!!failures && <span className="ml-2 text-xs text-danger-text">{failures} 条异常</span>}
        </summary>
        <ul className="divide-y divide-line">
          {origins.map((o, i) => (
            <li key={i} className="flex flex-wrap items-center gap-x-2 gap-y-1 py-2">
              <div className="mr-auto min-w-0">
                <p className="text-xs text-ink-2">{o.path || '默认回源'}</p>
                <code>{o.url}</code>
              </div>
              {o.healthy != null && o.latency_ms != null && <span className="num text-xs text-ink-2">{dec1(o.latency_ms)} ms</span>}
              <Badge tone={o.healthy == null ? 'neutral' : o.healthy ? 'accent' : 'danger'}>
                {o.healthy == null ? '未探测' : o.healthy ? '健康' : '异常'}
              </Badge>
              {o.last_error && <p className="w-full text-xs text-danger-text">{o.last_error}</p>}
            </li>
          ))}
        </ul>
      </details>}
      {data.limited && <p className="text-xs text-warn-text">仅显示部分监听和回源记录，请到节点查看完整信息。</p>}
    </div>
  )
}
