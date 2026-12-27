import { ChevronDown, Server } from 'lucide-react'
import { useState } from 'react'
import { SaveBar } from '../../components/SaveBar'
import { Badge, Button, Field, NumberInput, Panel, Switch } from '../../components/ui'
import { api } from '../../lib/api'
import { collect, inRange } from '../../lib/form'
import { useForm, useQuery } from '../../lib/hooks'
import type { ClusterConfig, ClusterStatus } from '../../lib/types'

const secureAddress = (address: string) => /^rediss:\/\//i.test(address.trim())
const localAddress = (address: string) => /^(?:\/|(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$)/i.test(address.trim().replace(/^redis:\/\//i, ''))

export function Cluster({ config, onSaved }: { config: ClusterConfig; onSaved: () => void }) {
  const status = useQuery<ClusterStatus>('/system/cluster/status', { interval: 15_000 })
  const live = status.data
  const failed = !!status.error || (live?.enabled && !live.connected)
  const [open, setOpen] = useState(false)
  const { redis_password_set, tls_client_key_set, ...initial } = config
  const emptySecrets = { redis_password: '', tls_client_key: '', clear_redis_tls_key: false }
  const form = useForm({ ...initial, ...emptySecrets }, (v) => {
    const addr = /^(?:rediss?:\/\/)?(?:\[[\da-f:.]+\]|[^\s:/@?#\[\]]+):(\d+)$/i.exec(v.redis_addr.trim())
    const tls = v.tls_enabled || secureAddress(v.redis_addr)
    const cert = !!v.tls_client_cert.trim()
    const key = !!v.tls_client_key.trim() || tls_client_key_set
    return collect({
      addr: (!addr || !inRange(Number(addr[1]), 1, 65535)) && '请填写主机和端口，例如 rediss://redis.example.com:6379',
      db: !inRange(v.redis_db, 0, Number.MAX_SAFE_INTEGER) && '数据库编号应为非负整数',
      node: v.enabled && !v.node_id.trim() && '请填写节点 ID',
      interval: !inRange(v.sync_interval_sec, 1, 3600) && '同步间隔应为 1 到 3600 的整数',
      cert: tls && !v.clear_redis_tls_key && key && !cert && '请填写与客户端私钥配套的证书',
      key: tls && !v.clear_redis_tls_key && cert && !key && '请填写与客户端证书配套的私钥',
    })
  })
  const { f, set, errors } = form
  const forcedTLS = secureAddress(f.redis_addr)
  const tls = forcedTLS || f.tls_enabled
  const remotePlaintext = f.enabled && !tls && !!f.redis_addr.trim() && !localAddress(f.redis_addr)

  return (
    <Panel
      title={
        <span className="flex flex-wrap items-center gap-2">
          Redis 集群 <Badge>可选 · 默认单机零占用</Badge>
        </span>
      }
      icon={Server}
      bodyClass={open ? 'p-5' : ''}
      actions={
        <div className="flex flex-wrap items-center gap-3">
          {live?.plaintext_remote && <Badge tone="warn">远端明文 Redis</Badge>}
          <span role="status">
            {failed ? (
              <Badge tone="danger">连接异常</Badge>
            ) : !live ? (
              <Badge>读取状态中</Badge>
            ) : !live.enabled ? (
              <Badge>单机模式</Badge>
            ) : (
              <Badge tone="accent">集群已连接 · {live.active_nodes ?? 1} 节点</Badge>
            )}
          </span>
          <Button small variant="ghost" icon={ChevronDown} aria-expanded={open} className={open ? '[&>svg]:rotate-180' : ''} onClick={() => setOpen(!open)}>
            {open ? '收起配置' : '配置集群'}
            {!open && form.dirty && ' · 未保存'}
          </Button>
        </div>
      }
    >
      {open && (
        <form
          ref={form.ref}
          noValidate
          className="space-y-4"
          onSubmit={async (e) => {
            e.preventDefault()
            const { redis_password, tls_client_key, clear_redis_tls_key, ...values } = f
            const cluster = {
              ...values,
              redis_addr: values.redis_addr.trim(),
              node_id: values.node_id.trim(),
              tls_server_name: values.tls_server_name.trim(),
              tls_client_cert: clear_redis_tls_key ? '' : values.tls_client_cert,
            }
            const payload = {
              cluster: {
                ...cluster,
                ...(redis_password && { redis_password }),
                ...(!clear_redis_tls_key && tls_client_key.trim() && { tls_client_key }),
              },
              ...(clear_redis_tls_key && { clear_redis_tls_key: true }),
            }
            if (await form.submit(() => api.put('/system/settings', payload), '集群配置已保存')) {
              form.reset({ ...cluster, ...emptySecrets })
              void status.reload()
              onSaved()
            }
          }}
        >
          {failed && (
            <p role="alert" className="text-[13px] text-danger-text [overflow-wrap:anywhere]">
              {status.error || live?.last_error || '尚未连接到 Redis，请检查连接配置。'}
            </p>
          )}
          <fieldset disabled={form.pending} className="min-w-0 space-y-4">
            <Switch showLabel label="启用 Redis 集群" checked={f.enabled} onChange={(enabled) => set({ enabled })} />
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-[2fr_2fr_1fr_1.5fr_1fr]">
              <Field label="Redis 地址" required error={errors.addr} hint="可加 redis:// 或 rediss:// 前缀。">
                <input className="input num" spellCheck={false} placeholder="127.0.0.1:6379" value={f.redis_addr} onChange={(e) => set({ redis_addr: e.target.value })} />
              </Field>
              <Field label="Redis 密码" hint={redis_password_set && <Badge>已设置</Badge>}>
                <input
                  type="password"
                  autoComplete="new-password"
                  className="input"
                  placeholder={redis_password_set ? '留空保留原密码' : '选填'}
                  value={f.redis_password}
                  onChange={(e) => set({ redis_password: e.target.value })}
                />
              </Field>
              <Field label="数据库编号" error={errors.db}>
                <NumberInput min={0} value={f.redis_db} onValue={(redis_db) => set({ redis_db })} />
              </Field>
              <Field label="节点 ID" required={f.enabled} error={errors.node} hint="各节点应使用不同的 ID。">
                <input className="input num" value={f.node_id} onChange={(e) => set({ node_id: e.target.value })} />
              </Field>
              <Field label="同步间隔（秒）" error={errors.interval}>
                <NumberInput min={1} max={3600} value={f.sync_interval_sec} onValue={(sync_interval_sec) => set({ sync_interval_sec })} />
              </Field>
            </div>
            <section className="space-y-3 rounded-control border border-line p-4">
              <h3 className="font-semibold">TLS 加密传输</h3>
              <Switch showLabel label="启用原生 TLS 1.2+ 加密连接" checked={tls} disabled={forcedTLS} onChange={(tls_enabled) => set({ tls_enabled })} />
              {remotePlaintext && (
                <p role="status" className="rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
                  当前配置了远端明文 Redis 连接，建议开启原生 TLS 加密传输并配置 CA 证书。
                </p>
              )}
              {forcedTLS && <p className="text-xs text-ink-2">rediss:// 地址强制启用 TLS。要关闭加密，请先更改地址前缀。</p>}
              {tls && (
                <>
                  <Field label="SNI 主机名" hint="留空默认使用 Redis 地址主机名。">
                    <input className="input num" spellCheck={false} placeholder="redis.example.com" value={f.tls_server_name} onChange={(e) => set({ tls_server_name: e.target.value })} />
                  </Field>
                  <div className="grid gap-4 lg:grid-cols-3">
                    <Field label="自定义 CA 证书（PEM）" hint="留空使用系统根证书。">
                      <textarea className="input num" rows={4} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" value={f.tls_ca_cert} onChange={(e) => set({ tls_ca_cert: e.target.value })} />
                    </Field>
                    <Field label="客户端证书（PEM）" hint="双向认证（mTLS）选填，需与私钥配套。" error={errors.cert}>
                      <textarea className="input num" rows={4} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" disabled={f.clear_redis_tls_key}
                        value={f.clear_redis_tls_key ? '' : f.tls_client_cert} onChange={(e) => set({ tls_client_cert: e.target.value })} />
                    </Field>
                    <div className="space-y-2">
                      <Field label="客户端私钥（PEM）" hint={tls_client_key_set && <Badge>{f.clear_redis_tls_key ? '待清除' : '已设置'}</Badge>} error={errors.key}>
                        <textarea className="input num" rows={4} spellCheck={false} autoComplete="off" disabled={f.clear_redis_tls_key}
                          placeholder={tls_client_key_set ? '留空保留原私钥' : '-----BEGIN PRIVATE KEY-----'}
                          value={f.tls_client_key} onChange={(e) => set({ tls_client_key: e.target.value })} />
                      </Field>
                      {tls_client_key_set && (
                        <Switch showLabel label="清除私钥" checked={f.clear_redis_tls_key} onChange={(clear_redis_tls_key) => set({ clear_redis_tls_key, tls_client_key: '' })} />
                      )}
                    </div>
                  </div>
                  <Switch showLabel label="跳过证书校验（不推荐，仅限内网自签测试）" checked={f.tls_insecure_skip_verify}
                    onChange={(tls_insecure_skip_verify) => set({ tls_insecure_skip_verify })} />
                  {f.tls_insecure_skip_verify && <p className="text-xs text-warn-text">无法验证 Redis 服务器身份，连接可能遭到冒充。建议配置受信任的 CA 证书。</p>}
                </>
              )}
              {f.clear_redis_tls_key && <p role="status" className="text-xs text-warn-text">保存后将一并清除客户端私钥和证书，停止使用双向认证。</p>}
            </section>
          </fieldset>
          <SaveBar form={form} label="保存集群配置" />
        </form>
      )}
    </Panel>
  )
}
