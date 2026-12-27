import { ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { confirmAction } from '../../components/Feedback'
import { FormDialog } from '../../components/FormDialog'
import { SaveBar } from '../../components/SaveBar'
import { TotpField } from '../../components/TotpField'
import { Async, Badge, Button, CopyButton, Field, NumberInput, Panel, Skeleton, Switch } from '../../components/ui'
import { api, ApiError, auth } from '../../lib/api'
import { collect, validIpCidr } from '../../lib/form'
import { useAction, useForm, useQuery } from '../../lib/hooks'
import type { FullSettings } from '../../lib/site'
import type { LoginResult, Settings } from '../../lib/types'

interface Setup {
  secret?: string
  qr_svg?: string
}

export function TwoFactor() {
  const status = useQuery<{ enabled?: boolean }>('/auth/2fa/status')
  const [setup, setSetup] = useState<Setup | null>(null)
  const [disable, setDisable] = useState(false)
  const { pending, run } = useAction()
  const begin = () =>
    run('setup', async () => {
      const result = await api.post<Setup>('/auth/2fa/setup')
      if (!result?.secret) throw new Error('未收到验证密钥，请重新开启')
      setSetup(result)
    })
  const close = () => {
    setSetup(null)
    setDisable(false)
  }
  return (
    <div className="space-y-3">
      <h3 className="font-semibold">TOTP 双因素认证（2FA）</h3>
      <Async q={status} skeleton={<Skeleton className="h-12" />}>
        {(data) => (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-control border border-line p-4">
            <Badge tone={data?.enabled ? 'accent' : 'neutral'}>{data?.enabled ? '已启用' : '未启用'}</Badge>
            {data?.enabled ? (
              <Button onClick={() => setDisable(true)}>关闭 2FA</Button>
            ) : (
              <Button loading={!!pending} onClick={begin}>
                开启 2FA
              </Button>
            )}
          </div>
        )}
      </Async>
      <p className="text-[13px] text-ink-2">开启后，每次登录还需输入身份验证器生成的 6 位动态验证码。</p>
      {(setup || disable) && (
        <FormDialog
          title={disable ? '关闭 2FA' : '开启 2FA'}
          width="27rem"
          initial={{ password: '', code: '' }}
          validate={(f) =>
            collect({
              password: disable && !f.password && '请输入当前密码',
              code: f.code.length !== 6 && '请输入 6 位动态验证码',
            })
          }
          save={async ({ password, code }) => {
            try {
              await auth.rotate(disable
                ? api.post<LoginResult>('/auth/2fa/disable', { password, code })
                : api.post<LoginResult>('/auth/2fa/enable', { secret: setup?.secret, code }))
            } catch (err) {
              if (!(err instanceof ApiError) || err.status !== 401) throw err
              await api.get('/auth/me')
              throw new Error(disable ? '密码或验证码不正确' : '验证码不正确或已过期')
            }
          }}
          submitLabel={disable ? '确认关闭' : '确认开启'}
          success={disable ? '双因素认证已关闭' : '双因素认证已开启'}
          onClose={close}
          onSaved={() => {
            status.setData(() => ({ enabled: !disable }))
            void status.reload()
          }}
        >
          {(f, set, errors) => (
            <>
              {disable ? (
                <Field label="当前密码" required error={errors.password}>
                  <input className="input" type="password" autoComplete="current-password" value={f.password} onChange={(e) => set({ password: e.target.value })} />
                </Field>
              ) : (
                <>
                  <p className="text-[13px] text-ink-2">在身份验证器中扫描二维码或手动输入密钥。请勿与他人分享二维码或密钥。</p>
                  {setup?.qr_svg && (
                    <img
                      className="mx-auto size-48 rounded-control bg-white p-2"
                      alt="身份验证器绑定二维码"
                      src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(setup.qr_svg)}`}
                    />
                  )}
                  <div className="space-y-2 rounded-control border border-line p-3">
                    <div className="flex items-center justify-between gap-2 text-[13px] text-ink-2">
                      Base32 密钥
                      <CopyButton what="密钥" text={setup?.secret ?? ''} />
                    </div>
                    <code className="num block select-all break-all">{setup?.secret}</code>
                  </div>
                </>
              )}
              <TotpField value={f.code} onValue={(code) => set({ code })} error={errors.code} />
            </>
          )}
        </FormDialog>
      )}
    </div>
  )
}

const limits = {
  max_conns_per_ip: '单 IP 最大并发连接',
  slow_header_timeout_sec: '防慢速请求头超时（秒）',
  event_aggregate_window_sec: '泛洪日志聚合窗口（秒）',
  cert_expiry_alert_days: '证书临期提前告警天数',
}
const keys = Object.keys(limits) as (keyof typeof limits)[]
const addresses = (text: string) => [
  ...new Set(
    text
      .split(/[\n,，]/)
      .map((s) => s.trim())
      .filter(Boolean),
  ),
]

interface SettingsProps {
  settings: FullSettings
  onSaved: (next: Settings) => void
}

export function HeaderPrivacy({ settings, onSaved }: SettingsProps) {
  const form = useForm({ hide_engine_headers: settings.hide_engine_headers }, () => ({}))
  const label = '生产隐匿规则响应头（防 AI Agent 试探）'
  return (
    <Panel title="拦截响应隐私" icon={ShieldCheck}>
      <form ref={form.ref} className="space-y-4" onSubmit={(e) => {
        e.preventDefault()
        void form.submit(async (values) => onSaved(await api.put<Settings>('/system/settings', values)), '拦截响应隐私设置已保存')
      }}>
        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <p className="text-sm">{label}</p>
            <p className="mt-1 text-xs wrap-anywhere text-ink-2">403 拦截响应隐藏 X-MoGate-Engine 和 X-MoGate-Rule-ID，减少按规则号定向试探。保留 X-MoGate-Event-ID，方便排查事件。</p>
          </div>
          <Switch label={label} checked={form.f.hide_engine_headers} disabled={!!form.pending} onChange={(hide_engine_headers) => form.set({ hide_engine_headers })} />
        </div>
        <SaveBar form={form} label="保存响应隐私设置" />
      </form>
    </Panel>
  )
}

export function TransportHardening({ settings, onSaved }: SettingsProps) {
  const { max_conns_per_ip, slow_header_timeout_sec, event_aggregate_window_sec, cert_expiry_alert_days } = settings
  const form = useForm(
    { max_conns_per_ip, slow_header_timeout_sec, event_aggregate_window_sec, cert_expiry_alert_days },
    (f) => collect(Object.fromEntries(keys.map((k) => [k, (!Number.isSafeInteger(f[k]) || f[k] < 1) && '请填写正整数']))),
  )
  return (
    <Panel title="传输层抗压与聚合参数" icon={ShieldCheck}>
      <form
        ref={form.ref}
        noValidate
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void form.submit(async (values) => onSaved(await api.put<Settings>('/system/settings', values)), '抗压与聚合参数已保存')
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {keys.map((key) => (
            <Field key={key} label={limits[key]} error={form.errors[key]}>
              <NumberInput min={1} value={form.f[key]} onValue={(v) => form.set({ [key]: v })} />
            </Field>
          ))}
        </div>
        <SaveBar form={form} label="保存抗压与聚合参数" />
      </form>
    </Panel>
  )
}

export function AdminAllowIPs({ settings, onSaved }: SettingsProps) {
  const form = useForm({ allow: settings.admin_allow_ips.join('\n') }, (f) => {
    const invalid = addresses(f.allow).find((ip) => !validIpCidr(ip))
    return collect({ allow: invalid && `「${invalid}」不是有效的 IP 或 CIDR` })
  })
  return (
    <Panel title="控制台访问限制" icon={ShieldCheck}>
      <form
        ref={form.ref}
        noValidate
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault()
          const ips = addresses(form.f.allow)
          if (
            ips.every((ip) => validIpCidr(ip)) &&
            !(await confirmAction({
              title: '更新控制台 IP 白名单？',
              body: ips.length ? `仅允许以下地址访问控制台，请确认包含当前管理 IP，避免失去访问权限。\n${ips.join('、')}` : '清空后将解除控制台的 IP 访问限制。',
              action: '确认更新',
              danger: true,
            }))
          ) return
          void form.submit(async () => onSaved(await api.put<Settings>('/system/settings', { admin_allow_ips: ips })), '控制台 IP 白名单已保存')
        }}
      >
        <Field label="控制台 IP 白名单" error={form.errors.allow} hint={<span className="text-warn-text">留空表示不限制，配置时须包含您当前管理 IP 防止锁死自己</span>}>
          <textarea
            className="input num"
            rows={4}
            spellCheck={false}
            placeholder="每行一个 IP 或 CIDR"
            value={form.f.allow}
            onChange={(e) => form.set({ allow: e.target.value })}
          />
        </Field>
        <SaveBar form={form} label="保存访问限制" />
      </form>
    </Panel>
  )
}
