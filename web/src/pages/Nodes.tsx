import { Activity, Ban, KeyRound, Layers, Pencil, Plus, RefreshCw, Server, Trash2, type LucideIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Dialog } from '../components/Dialog'
import { confirmAction } from '../components/Feedback'
import { FormDialog } from '../components/FormDialog'
import { useFleet } from '../components/Layout'
import { Async, Badge, Button, CopyButton, Empty, Field, Panel, SkeletonRows } from '../components/ui'
import { useAccess } from '../lib/access'
import { api } from '../lib/api'
import { collect } from '../lib/form'
import { dateTime, dec1, int, mb } from '../lib/format'
import { useAction, useNow, useQuery } from '../lib/hooks'
import type { Fleet, FleetJoinCommand, FleetJoinToken, FleetNode, FleetSummary } from '../lib/types'

const nodePath = (id: string) => `/fleet/nodes/${encodeURIComponent(id)}`

export default function Nodes() {
  const fleet = useFleet()
  return (
    <Async q={fleet} skeleton={<SkeletonRows rows={4} className="h-28" />}>
      {(data) => data.summary.mode === 'agent'
        ? <ManagedNode summary={data.summary} />
        : <Hub fleet={data} reload={fleet.reload} />}
    </Async>
  )
}

function ManagedNode({ summary: s }: { summary: FleetSummary }) {
  const leave = 'sudo mogate-ctl fleet leave'
  return (
    <Panel title="纳管状态" icon={Server} actions={<Badge tone="accent">已纳管</Badge>}>
      <dl className="grid gap-5 text-sm sm:grid-cols-2 xl:grid-cols-4">
        <div className="col-span-full"><dt className="text-xs text-ink-2">主控地址</dt><dd className="num mt-1 break-all">{s.hub_url}</dd></div>
        <div><dt className="text-xs text-ink-2">节点名称</dt><dd className="mt-1 break-all">{s.node_name}</dd></div>
        <div><dt className="text-xs text-ink-2">节点 ID</dt><dd className="num mt-1 break-all">{s.node_id}</dd></div>
        <div><dt className="text-xs text-ink-2">策略版本</dt><dd className="num mt-1">v{s.policy_revision}</dd></div>
        <div><dt className="text-xs text-ink-2">全局共享动态封禁</dt><dd className="num mt-1">{int(s.shared_dynamic_bans)} 条</dd></div>
      </dl>
      <div className="mt-6 flex flex-wrap items-center gap-3 border-t border-line pt-4 text-[13px]">
        <span className="text-ink-2">如需退出纳管，请在本机执行</span>
        <code className="num rounded-control bg-code px-2 py-1 break-all">{leave}</code>
        <CopyButton text={leave} what="退出命令" />
      </div>
    </Panel>
  )
}

function Kpi({ icon: Icon, label, value, children }: { icon: LucideIcon; label: string; value: ReactNode; children: ReactNode }) {
  return (
    <div className="card min-w-0 p-4 sm:p-5">
      <dt className="flex items-center justify-between gap-2 text-[13px] text-ink-2">
        {label}<Icon size={17} className="shrink-0 text-ink-3 max-sm:hidden" aria-hidden />
      </dt>
      <dd className="num mt-2 text-xl font-semibold tracking-tight break-all sm:text-2xl">{value}</dd>
      <dd className="mt-1.5 text-xs leading-5 text-ink-2">{children}</dd>
    </div>
  )
}

function Hub({ fleet, reload }: { fleet: Fleet; reload: () => void }) {
  const { admin } = useAccess()
  const [joining, setJoining] = useState(false)
  const [editing, setEditing] = useState<FleetNode | null>(null)
  const tokens = useQuery<{ items: FleetJoinToken[] }>(admin ? '/fleet/tokens' : null, { interval: 30_000 })
  const { summary: s, items } = fleet
  return (
    <div className="module-stack">
      <dl className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <Kpi icon={Server} label="纳管节点" value={<><span className="text-accent-text">{int(s.online_nodes)}</span> / {int(s.total_nodes)}</>}>
          在线 / 总数 · 离线 {int(s.offline_nodes)} · 异常 {int(s.error_nodes)}
        </Kpi>
        <Kpi icon={Activity} label="全网吞吐" value={<>{dec1(s.total_qps)} <span className="text-sm">QPS</span></>}>
          拦截 {dec1(s.total_blocked_ps)} QPS
        </Kpi>
        <Kpi icon={Layers} label="策略版本" value={`v${s.policy_revision}`}>主控统一下发策略</Kpi>
        <Kpi icon={Ban} label="全局共享动态封禁" value={<>{int(s.shared_dynamic_bans)} <span className="text-sm">条</span></>}>
          黑名单全网双向同步，白名单优先
        </Kpi>
      </dl>
      <Panel title="节点列表" icon={Server} bodyClass="divide-y divide-line"
        actions={admin && <Button variant="primary" icon={Plus} onClick={() => setJoining(true)}>接入新节点</Button>}>
        {items?.length ? items.map((node) => (
          <NodeRow key={node.id} node={node} onEdit={() => setEditing(node)} reload={reload} />
        )) : (
          <Empty icon={Server} title="暂无纳管节点">
            单机运行无额外开销。{admin ? '点击「接入新节点」，在远程业务主机执行一条命令即可接入。' : '请联系管理员生成接入命令，在远程业务主机执行一次即可接入。'}
          </Empty>
        )}
      </Panel>
      {admin && (
        <Panel title="接入令牌" icon={KeyRound} bodyClass="p-0">
          <Async q={tokens} skeleton={<div className="p-5"><SkeletonRows rows={2} /></div>}>
            {({ items }) => <Tokens items={items ?? []} reload={tokens.reload} />}
          </Async>
        </Panel>
      )}
      {admin && joining && <JoinDialog onClose={() => setJoining(false)} onCreated={tokens.reload} />}
      {admin && editing && <EditDialog node={editing} onClose={() => setEditing(null)} onSaved={reload} />}
    </div>
  )
}

const STATUS = {
  online: { label: '在线', tone: 'accent' },
  offline: { label: '离线', tone: 'neutral' },
  error: { label: '同步异常', tone: 'danger' },
} as const

function NodeRow({ node: n, onEdit, reload }: { node: FleetNode; onEdit: () => void; reload: () => void }) {
  const { admin, readOnly } = useAccess()
  const { pending, run } = useAction()
  const path = nodePath(n.id)
  const status = STATUS[n.status]
  const failed = !!n.last_error || n.status === 'error'
  const syncing = n.sync_requested || n.applied_revision !== n.desired_revision
  const sync = async () => {
    if (await run('sync', () => api.post(`${path}/sync`), '已请求同步策略')) reload()
  }
  const remove = async () => {
    const ok = await confirmAction({
      title: `移除节点「${n.name || n.id}」？`,
      body: '节点凭据将立即吊销，主控将停止向该节点下发策略。再次接入需要新令牌。',
      action: '移除节点',
      danger: true,
    })
    if (ok && await run('remove', () => api.del(path), '已移除节点并吊销凭据')) reload()
  }
  return (
    <article aria-label={n.name || n.id} className="grid items-center gap-4 p-4 sm:px-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)] 2xl:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)_auto]">
      <div className="min-w-0 space-y-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={status.tone}><span className="size-1.5 rounded-full bg-current" aria-hidden />{status.label}</Badge>
          <h3 className="text-sm font-semibold break-all" title={n.id}>{n.name || n.id}</h3>
          {n.group && <Badge><span className="break-all whitespace-normal">{n.group}</span></Badge>}
        </div>
        <p className="num text-xs break-all text-ink-2">{[n.ip, n.os_arch, n.version, n.engine_version && `引擎 ${n.engine_version}`].filter(Boolean).join(' · ') || '—'}</p>
        <p className="text-xs text-ink-3">最近心跳 {dateTime(n.last_seen_at)}</p>
      </div>
      <div className="space-y-2">
        <dl className="grid grid-cols-2 gap-2 text-xs text-ink-2 sm:grid-cols-4">
          {[['CPU', `${dec1(n.cpu_percent)}%`], ['RSS 内存', mb(n.memory_rss_mb)], ['QPS', dec1(n.qps)], ['活动站点', int(n.active_sites)]].map(([label, value]) => (
            <div key={label}><dt>{label}</dt><dd className="num mt-0.5 text-sm text-ink">{value}</dd></div>
          ))}
        </dl>
        <div className="flex flex-wrap items-center gap-2 text-xs text-ink-2">
          策略 <span className="num" title="已应用版本 / 目标版本">v{n.applied_revision} / v{n.desired_revision}</span>
          <Badge tone={failed ? 'danger' : syncing ? 'warn' : 'accent'}>{failed ? '同步失败' : syncing ? '同步中' : '已同步'}</Badge>
        </div>
        {n.last_error && <p className="text-xs text-danger-text [overflow-wrap:anywhere]">{n.last_error}</p>}
      </div>
      {!readOnly && (
        <div role="group" aria-label="节点操作" className="flex flex-wrap items-center gap-2 border-line max-2xl:border-t max-2xl:pt-3 lg:col-span-2 lg:justify-end 2xl:col-span-1 2xl:border-l 2xl:pl-4">
          <Button small icon={RefreshCw} disabled={!!pending} loading={pending === 'sync'} onClick={sync}>立即同步</Button>
          {admin && <>
            <Button small variant="ghost" icon={Pencil} disabled={!!pending} onClick={onEdit}>编辑</Button>
            <Button small variant="ghost" className="text-danger-text!" icon={Trash2} disabled={!!pending} loading={pending === 'remove'} onClick={remove}>移除</Button>
          </>}
        </div>
      )}
    </article>
  )
}

function EditDialog({ node, onClose, onSaved }: { node: FleetNode; onClose: () => void; onSaved: () => void }) {
  return (
    <FormDialog title="编辑节点" initial={{ name: node.name, group: node.group }}
      validate={(f) => collect({ name: !f.name.trim() && '请填写节点名称' })}
      save={(f) => api.put(nodePath(node.id), { name: f.name.trim(), group: f.group.trim() })}
      submitLabel="保存" success="节点信息已更新" onClose={onClose} onSaved={onSaved}>
      {(f, set, err) => <>
        <Field label="节点名称" required error={err.name}>
          <input className="input" value={f.name} onChange={(e) => set({ name: e.target.value })} />
        </Field>
        <Field label="分组">
          <input className="input" value={f.group} placeholder="例如 hk、us、prod" onChange={(e) => set({ group: e.target.value })} />
        </Field>
      </>}
    </FormDialog>
  )
}

function JoinDialog({ onClose, onCreated }: { onClose: () => void; onCreated: () => void }) {
  const { pending, run } = useAction()
  const [result, setResult] = useState<Pick<FleetJoinCommand, 'command' | 'expires_at' | 'hub_cert_pin'>>()
  const close = () => { if (!pending) onClose() }
  return (
    <Dialog title="接入新节点" width={result ? '44rem' : '36rem'} onClose={close}
      footer={result ? <Button variant="primary" onClick={close}>完成</Button> : <>
        <Button onClick={close} disabled={!!pending}>取消</Button>
        <Button variant="primary" type="submit" form="fleet-join" loading={!!pending}>生成接入命令</Button>
      </>}>
      {result ? (
        <div className="space-y-4 text-[13px]">
          <p role="status" className="rounded-control bg-warn-soft px-3 py-2 text-warn-text">令牌仅显示一次，关闭后无法再次查看。请妥善保管接入命令。</p>
          <p className="leading-5 text-ink-2">首次接入会从 GitHub 下载并安装与主控同版本的墨关。已安装的主机跳过下载。接入成功后会重启墨关服务。</p>
          <div className="flex flex-wrap items-center justify-between gap-2">
            在目标 Linux 主机上以 root 或有 sudo 权限的用户执行
            <CopyButton text={result.command} what="接入命令" label="复制接入命令" />
          </div>
          <pre tabIndex={0} className="num rounded-control bg-code p-3 text-xs leading-5 break-all whitespace-pre-wrap">{result.command}</pre>
          <p>过期时间 <span className="num">{dateTime(result.expires_at)}</span></p>
          <p className="text-ink-2">主控证书 SHA-256 指纹<code className="num mt-1 block text-xs break-all">{result.hub_cert_pin || '未提供'}</code></p>
        </div>
      ) : (
        <form id="fleet-join" onSubmit={async (e) => {
          e.preventDefault()
          const f = new FormData(e.currentTarget)
          const body = {
            name_hint: String(f.get('name_hint')).trim() || undefined,
            group: String(f.get('group')).trim() || undefined,
            ttl_minutes: Number(f.get('ttl_minutes')) || 15,
          }
          const created = await run('create', async () => {
            const { command, expires_at, hub_cert_pin } = await api.post<FleetJoinCommand>('/fleet/tokens', body)
            setResult({ command, expires_at, hub_cert_pin })
          })
          if (created) onCreated()
        }}>
          <fieldset className="space-y-4" disabled={!!pending}>
            <p className="text-[13px] leading-5 text-ink-2">目标主机需能通过 HTTPS 访问主控。自动安装需能访问 GitHub，已安装 Bash、curl、tar，并留出管理端口 9443。新节点跳过演示站点，请确认主控分配的业务端口可用。</p>
            <Field label="节点名称提示"><input className="input" name="name_hint" placeholder="选填" /></Field>
            <Field label="分组"><input className="input" name="group" placeholder="选填，例如 hk、us、prod" /></Field>
            <Field label="有效期（分钟）" hint="每条命令仅可接入一台主机，默认 15 分钟内有效。">
              <input className="input num" type="number" min={1} step={1} name="ttl_minutes" defaultValue={15} />
            </Field>
          </fieldset>
        </form>
      )}
    </Dialog>
  )
}

function Tokens({ items, reload }: { items: FleetJoinToken[]; reload: () => void }) {
  const now = useNow(10_000)
  const { pending, run } = useAction()
  const revoke = async (token: FleetJoinToken) => {
    const ok = await confirmAction({
      title: '吊销接入令牌？',
      body: `「${token.name_hint || token.id}」对应的接入命令将立即失效。`,
      action: '吊销令牌',
      danger: true,
    })
    if (ok && await run(token.id, () => api.del(`/fleet/tokens/${encodeURIComponent(token.id)}`), '已吊销接入令牌')) reload()
  }
  if (!items.length) return <p className="px-5 py-4 text-[13px] text-ink-2">暂无接入令牌</p>
  return (
    <ul className="max-h-80 divide-y divide-line overflow-y-auto text-[13px]">
      {items.map((t) => {
        const expired = Date.parse(t.expires_at) <= now
        return (
          <li key={t.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3">
            <div className="mr-auto min-w-0 break-all">
              <p className="font-medium">{t.name_hint || t.id}{t.group && ` · ${t.group}`}</p>
              <p className="mt-0.5 text-xs text-ink-2">{t.created_by} · {dateTime(t.expires_at)} 到期</p>
            </div>
            <Badge tone={t.used_at || expired ? 'neutral' : 'accent'}>
              <span className="break-all whitespace-normal">{t.used_at ? `已使用 · ${t.used_by_node}` : expired ? '已过期' : '未使用'}</span>
            </Badge>
            {!t.used_at && !expired && (
              <Button small variant="ghost" className="text-danger-text!" disabled={!!pending} loading={pending === t.id} onClick={() => revoke(t)}>吊销</Button>
            )}
          </li>
        )
      })}
    </ul>
  )
}
