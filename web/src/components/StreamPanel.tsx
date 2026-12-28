import { Select } from './Select'
import { Activity, Network, Pencil, Trash2 } from 'lucide-react'
import { useAccess } from '../lib/access'
import { api } from '../lib/api'
import { collect, inRange, validIpCidr } from '../lib/form'
import { deploymentNode } from '../lib/site'
import type { Site } from '../lib/types'
import type { StreamConfig } from '../lib/web'
import { DeploymentField } from './DeploymentField'
import { ImportReview } from './ImportReview'
import { FormDialog } from './FormDialog'
import { Amount, Rules, Tokens } from './WebControls'
import { Badge, Empty, Field, FieldGroup, IconButton, NumberInput, Switch } from './ui'

interface StreamDraft {
  import_review?: string[]
  listen_addresses?: string[]
  name: string
  enabled: boolean
  node_id: string
  listen_port: number
  stream: StreamConfig
}

const validTarget = (v: string) => {
  const match = /^(?:\[[\da-fA-F:.]+\]|[^:\s/@?#]+):(\d+)$/.exec(v)
  return match && inRange(+match[1], 1, 65535)
}

function validate(f: StreamDraft) {
  const s = f.stream
  return collect({
    name: !f.name.trim() && '请填写转发名称',
    addresses: ((f.listen_addresses?.length ?? 0) > 1 || f.listen_addresses?.some((a) => a.includes('/') || !validIpCidr(a))) && '请填写一个不带端口和网段前缀的 IP 地址',
    port: !inRange(f.listen_port, 1, 65535) && '请填写 1 到 65535 的端口号',
    target: (!!s.target || !s.sni?.length) && !validTarget(s.target ?? '') && '请填写目标主机和端口',
    sources: s.allowed_cidrs?.some((v) => !validIpCidr(v)) && '含有无效的 IP 或 CIDR 网络地址',
    sni: s.sni?.some((v) => !v.name.trim() || !validTarget(v.target)) && '请补全所有 SNI 规则的域名、目标主机和端口',
  })
}

export function StreamForm({ site, onClose, onSaved }: { site: Site | 'new'; onClose: () => void; onSaved: () => void }) {
  const old = site === 'new' ? undefined : site
  const initial: StreamDraft = {
    name: old?.name ?? '', enabled: old?.enabled ?? false, node_id: old ? deploymentNode(old) : '',
    import_review: old?.import_review, listen_addresses: old?.listen_addresses,
    listen_port: old?.listen_port ?? NaN, stream: old?.stream ?? { protocol: 'tcp' },
  }
  return (
    <FormDialog<StreamDraft> title={old ? '编辑四层转发' : '添加四层转发'} placement="right" width="39rem" initial={initial}
      validate={validate} onClose={onClose} onSaved={onSaved} submitLabel={old ? '保存转发' : '创建转发'} success="四层转发已保存"
      save={(f) => {
        const body = { ...f, name: f.name.trim(), stream: { ...f.stream, sni: f.stream.protocol === 'tcp' ? f.stream.sni : undefined } }
        return old ? api.put('/sites/' + old.id, body) : api.post('/sites', body)
      }}>
      {(f, set, err) => {
        const s = f.stream
        const patch = (delta: Partial<StreamConfig>) => set({ stream: { ...s, ...delta } })
        return (
          <div className="space-y-5">
            <p className="rounded-control bg-warn-soft p-3 text-[13px] leading-5 text-warn-text">原样转发网络流量，不解密 TLS，也不执行 HTTP 防护。启用前请确认目标服务和允许接入的来源范围。</p>
            <ImportReview notes={old?.import_review} reviewed={!f.import_review?.length}
              onChange={(ok) => set({ import_review: ok ? [] : old?.import_review, enabled: ok && f.enabled })} />
            <FieldGroup title="监听与目标">
              <Tokens label="监听 IP 地址" error={err.addresses} hint="限一个 IPv4 或 IPv6 地址，留空监听所有网卡。" value={f.listen_addresses} onChange={(listen_addresses) => set({ listen_addresses })} />
              <Field label="转发名称" required error={err.name}><input className="input" maxLength={80} value={f.name} onChange={(e) => set({ name: e.target.value })} /></Field>
              <DeploymentField value={f.node_id} onChange={(node_id) => set({ node_id })} />
              <div className="grid grid-cols-2 gap-3">
                <Field label="协议">
                  <Select value={s.protocol} onValue={(choice) => patch({ protocol: choice as StreamConfig['protocol'] })}>
                    <option value="tcp">TCP</option><option value="udp" disabled={!!s.sni?.length}>UDP</option>
                  </Select>
                </Field>
                <Field label="监听端口" required error={err.port}>
                  <NumberInput min={1} max={65535} value={f.listen_port} onValue={(listen_port) => set({ listen_port })} />
                </Field>
              </div>
              <Field label="默认目标" required={!s.sni?.length} error={err.target} hint={s.sni?.length ? '留空会拒绝未匹配 SNI 的连接。' : '填写主机名或 IP 和端口。IPv6 地址需包在方括号内。'}>
                <input className="input num" value={s.target ?? ''} placeholder="127.0.0.1:9443" onChange={(e) => patch({ target: e.target.value })} />
              </Field>
            </FieldGroup>
            {s.protocol === 'tcp' && (
              <FieldGroup title="TLS 透传分流">
                <p className="text-xs leading-5 text-ink-2">添加 SNI 规则后，按客户端握手中的域名转发加密流量，证书由目标服务提供。切换到 UDP 前需要移除这些规则。</p>
                <Rules value={s.sni} label="SNI 规则" max={256} onChange={(sni) => patch({ sni })} initial={{ name: '', target: '' }}>
                  {(r, update) => (
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field label="SNI 域名" required><input className="input num" placeholder="*.example.com" value={r.name} onChange={(e) => update({ name: e.target.value })} /></Field>
                      <Field label="转发目标" required><input className="input num" placeholder="127.0.0.1:8443" value={r.target} onChange={(e) => update({ target: e.target.value })} /></Field>
                    </div>
                  )}
                </Rules>
                {err.sni && <p role="alert" className="text-sm text-danger-text">{err.sni}</p>}
              </FieldGroup>
            )}
            <FieldGroup title="访问与连接限制">
              <Tokens multiline label="允许来源 IP / CIDR" error={err.sources} value={s.allowed_cidrs} placeholder="192.0.2.0/24" hint="每行一个，留空允许所有来源。" onChange={(allowed_cidrs) => patch({ allowed_cidrs })} />
              <div className="grid gap-3 sm:grid-cols-2">
                <Amount label="连接超时（秒）" max={300} value={s.connect_timeout_sec} onChange={(connect_timeout_sec) => patch({ connect_timeout_sec })} placeholder="默认 5" />
                <Amount label="空闲超时（秒）" max={86400} value={s.idle_timeout_sec} onChange={(idle_timeout_sec) => patch({ idle_timeout_sec })} placeholder={s.protocol === 'udp' ? '默认 30' : '默认 300'} />
                <Amount label="最大并发会话数" max={65536} value={s.max_sessions} onChange={(max_sessions) => patch({ max_sessions })} placeholder="默认 1024" />
                <Amount label="单会话各方向限速（KiB/s）" max={2 ** 24} value={s.limit_rate_kb} onChange={(limit_rate_kb) => patch({ limit_rate_kb })} placeholder="不限速" />
              </div>
            </FieldGroup>
            <Switch showLabel label="启用四层转发" disabled={!!f.import_review?.length} checked={f.enabled} onChange={(enabled) => set({ enabled })} />
            {old?.enabled && <p className="text-xs text-warn-text">修改转发规则或停用时，已有连接会断开。</p>}
          </div>
        )
      }}
    </FormDialog>
  )
}

export function StreamPanel({ sites, nodeLabel, edit, remove, runtime }: {
  sites: Site[]
  nodeLabel: (id: string) => string
  edit: (s: Site) => void
  remove: (s: Site) => void
  runtime: (s: Site) => void
}) {
  const { admin } = useAccess()
  if (!sites.length) return (
    <div className="card"><Empty icon={Network} title="暂无四层转发">可以转发 TCP、UDP，或按 SNI 分流加密连接。四层流量不经过 HTTP 防护。</Empty></div>
  )
  return (
    <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
      {sites.map((site) => {
        const s = site.stream!
        return (
          <article key={site.id} className="card min-w-0 space-y-3 p-4" aria-label={site.name}>
            <header className="flex flex-wrap items-center gap-2">
              <Network size={17} aria-hidden className="text-ink-2" />
              <h2 className="min-w-16 flex-1 truncate text-[15px] font-semibold">{site.name}</h2>
              {!!site.import_review?.length && <Badge tone="warn">待核对草稿</Badge>}
              <Badge tone={site.enabled ? 'accent' : 'neutral'}>{site.enabled ? '已启用' : '未启用'}</Badge>
              <IconButton label={'运行详情 ' + site.name} icon={Activity} onClick={() => runtime(site)} />
              {admin && <>
                <IconButton label={'编辑 ' + site.name} icon={Pencil} onClick={() => edit(site)} />
                <IconButton label={'删除 ' + site.name} icon={Trash2} danger onClick={() => remove(site)} />
              </>}
            </header>
            <div className="space-y-2 border-y border-line py-3 text-[13px] [overflow-wrap:anywhere]">
              {!!site.listen_addresses?.length && <p>监听地址 {site.listen_addresses.join('、')}</p>}
              <div><Badge mono>{s.protocol.toUpperCase()} :{site.listen_port}</Badge> → <code>{s.target || '仅允许匹配的 SNI'}</code></div>
              {!!s.sni?.length && <details><summary className="cursor-pointer">{s.sni.length} 条 SNI 规则</summary>
                {s.sni.map((rule) => <div key={rule.name} className="mt-2 num">{rule.name} → {rule.target}</div>)}
              </details>}
            </div>
            <div className="flex flex-wrap gap-2 text-xs text-ink-2">
              <span>{nodeLabel(deploymentNode(site))}</span>
              <span>{s.allowed_cidrs?.length ? '允许 ' + s.allowed_cidrs.length + ' 个来源' : '允许所有来源'}</span>
              <span>最多 {s.max_sessions || 1024} 个会话</span>
              <span>无 HTTP 防护</span>
            </div>
          </article>
        )
      })}
    </div>
  )
}
