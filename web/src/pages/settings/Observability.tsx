import { Select } from '../../components/Select'
import { Activity, ChevronDown, Send } from 'lucide-react'
import { SaveBar } from '../../components/SaveBar'
import { Badge, Button, CopyButton, Field, NumberInput, Panel, Switch } from '../../components/ui'
import { api } from '../../lib/api'
import { collect, inRange } from '../../lib/form'
import { useAction, useForm } from '../../lib/hooks'
import type { FullSettings } from '../../lib/site'

export function Observability({ settings, onSaved }: { settings: FullSettings; onSaved: () => void }) {
  const { prometheus_enabled, prometheus_token_set, digest_enabled, digest_schedule, digest_hour } = settings
  const form = useForm({ prometheus_enabled, prometheus_token: '', digest_enabled, digest_schedule, digest_hour }, (v) =>
    collect({ hour: !inRange(v.digest_hour, 0, 23) && '请填写 0 到 23 的整数' }),
  )
  const { f, set } = form
  const { pending, run } = useAction()
  const target = window.location.host
  const endpoint = `${window.location.origin}/metrics`
  const secured = prometheus_token_set || !!f.prometheus_token.trim()
  const snippet = `scrape_configs:
  - job_name: mogate
    scheme: ${window.location.protocol.slice(0, -1)}
    metrics_path: /metrics${secured ? '\n    authorization:\n      type: Bearer\n      credentials_file: /etc/prometheus/mogate.token' : ''}
    static_configs:
      - targets: ['${target}']`

  return (
    <Panel title="监控与安全简报" icon={Activity}>
      <form
        ref={form.ref}
        noValidate
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault()
          const { prometheus_token, ...values } = f
          const token = prometheus_token.trim()
          if (await form.submit(() => api.put('/system/settings', { ...values, ...(token && { prometheus_token: token }) }), '监控与简报设置已保存')) {
            form.reset({ ...values, prometheus_token: '' })
            onSaved()
          }
        }}
      >
        <fieldset disabled={form.pending} className="grid min-w-0 gap-5 lg:grid-cols-2">
          <section className="min-w-0 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h3 className="font-semibold">Prometheus /metrics 指标暴露</h3>
              <Switch label="启用 Prometheus 指标暴露" checked={f.prometheus_enabled} onChange={(prometheus_enabled) => set({ prometheus_enabled })} />
            </div>
            <div className="flex items-center gap-2 rounded-control border border-line bg-code py-1.5 pr-1.5 pl-3 max-sm:flex-col max-sm:items-start">
              <code className="num min-w-0 flex-1 text-[13px] [overflow-wrap:anywhere]">{endpoint}</code>
              <CopyButton label="复制地址" text={endpoint} what="指标地址" />
            </div>
            <Field label="Prometheus Token（选填）" hint={prometheus_token_set ? <Badge>已设置 Token</Badge> : '未设置 Token 时，能访问管理端口的客户端均可读取已开放的指标。'}>
              <input
                type="password"
                autoComplete="new-password"
                className="input"
                value={f.prometheus_token}
                placeholder={prometheus_token_set ? '留空保留现有 Token' : 'Bearer Token'}
                onChange={(e) => set({ prometheus_token: e.target.value })}
              />
            </Field>
            <details className="group rounded-control border border-line">
              <summary className="flex cursor-pointer items-center gap-2 px-3 py-2 text-[13px] font-medium">
                <ChevronDown size={14} aria-hidden className="-rotate-90 group-open:rotate-0" /> Grafana / Prometheus 采集配置
              </summary>
              <div className="space-y-3 border-t border-line p-3">
                <pre className="num overflow-auto rounded-control bg-code p-3 text-xs">{snippet}</pre>
                <p className="text-xs text-ink-2">将配置加入 Prometheus，在 Grafana 中选择对应数据源。{secured && '请将 Token 单独保存到采集端的凭据文件中。'}</p>
                <CopyButton label="复制采集配置" text={snippet} what="采集配置" />
              </div>
            </details>
          </section>
          <section className="min-w-0 space-y-4 border-line max-lg:border-t max-lg:pt-5 lg:border-l lg:pl-5">
            <div className="flex items-center justify-between gap-3">
              <h3 className="font-semibold">定时安全态势简报</h3>
              <Switch label="启用定时安全态势简报" checked={f.digest_enabled} onChange={(digest_enabled) => set({ digest_enabled })} />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="发送周期">
                <Select value={f.digest_schedule} onValue={(choice) => set({ digest_schedule: choice === 'weekly' ? 'weekly' : 'daily' })}>
                  <option value="daily">每日日报</option>
                  <option value="weekly">每周周报</option>
                </Select>
              </Field>
              <Field label="发送时间（0–23 点）" error={form.errors.hour}>
                <NumberInput min={0} max={23} value={f.digest_hour} onValue={(digest_hour) => set({ digest_hour })} />
              </Field>
            </div>
            <p className="text-[13px] text-ink-2">简报将发送到「告警通知」中已保存的 Webhook。测试会立即推送一次。</p>
            <Button icon={Send} loading={!!pending} onClick={() => run('test', () => api.post('/system/settings/test-digest'), '测试简报已发送，请在接收端确认')}>
              立即发送测试简报
            </Button>
          </section>
        </fieldset>
        <SaveBar form={form} label="保存监控与简报" />
      </form>
    </Panel>
  )
}
