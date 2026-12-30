import { Select } from '../components/Select'
import { BellRing, Cpu, DatabaseBackup, FileCode2, Globe, KeyRound, ScrollText, Send, ShieldCheck, SlidersHorizontal } from 'lucide-react'
import { Activity, useEffect, useRef, useState, type ReactNode } from 'react'
import { useLocation, useSearchParams } from 'react-router-dom'
import { PasswordForm } from '../components/PasswordForm'
import { SaveBar } from '../components/SaveBar'
import { Async, Badge, Button, cx, Field, NumberInput, Panel, Segmented, Skeleton, Switch, tone } from '../components/ui'
import { useAccess } from '../lib/access'
import { api } from '../lib/api'
import { defaultBlockPage, renderBlockPage } from '../lib/blockpage'
import { collect, focusInvalid, inRange, validHttpUrl } from '../lib/form'
import { dec1, duration, int, mb } from '../lib/format'
import { useAction, useDebounced, useForm, useQuery } from '../lib/hooks'
import { useLive } from '../lib/live'
import { fullSettings, type FullSettings } from '../lib/site'
import type { Health, Settings, WebhookType } from '../lib/types'
import { Audit } from './settings/Audit'
import { Backup } from './settings/Backup'
import { Cluster } from './settings/Cluster'
import { Observability } from './settings/Observability'
import { Users } from './settings/Users'
import { RealIP } from './settings/RealIP'
import { AdminAllowIPs, HeaderPrivacy, TransportHardening, TwoFactor } from './settings/Security'

const SECTIONS = [
  { value: 'general', label: '常规设置', icon: SlidersHorizontal },
  { value: 'network', label: '网络与证书', icon: Globe, adminOnly: true },
  { value: 'security', label: '账号与安全', icon: ShieldCheck },
  { value: 'integrations', label: '告警与监控', icon: BellRing, adminOnly: true },
  { value: 'maintenance', label: '集群与备份', icon: DatabaseBackup, adminOnly: true },
]

export default function SettingsPage() {
  const { admin, readOnly, user } = useAccess()
  const q = useQuery<Settings>(admin ? '/system/settings' : null)
  const settings = q.data && fullSettings(q.data)
  // 导入备份后重建各表单，避免继续显示导入前的内容
  const [revision, setRevision] = useState(0)
  const imported = async () => {
    await q.reload()
    setRevision((n) => n + 1)
  }
  const { hash } = useLocation()
  const [params, setParams] = useSearchParams()
  const options = SECTIONS.filter((item) => admin || !item.adminOnly)
  const requested = hash === '#acme' ? 'network' : hash === '#password' ? 'security' : params.get('section')
  const { value: section, icon: SectionIcon } = options.find((item) => item.value === requested) ?? SECTIONS[0]
  const switchSection = (next: string) => { if (next !== section) setParams({ section: next }) }
  const onSaved = (next: Settings) => q.setData(() => next)
  const password = useRef<HTMLDivElement>(null)

  const acme = useRef<HTMLDivElement>(null)

  // 等设置加载完再滚动，否则上方内容撑开后位置会偏
  const ready = !admin || !!q.data || !!q.error
  useEffect(() => {
    if (!ready) return
    if (hash === '#audit') document.getElementById('audit')?.scrollIntoView({ block: 'start' })
    if (hash === '#acme') acme.current?.scrollIntoView({ block: 'start' })
    if (hash !== '#password') return
    password.current?.scrollIntoView({ block: 'start' })
    password.current?.querySelector<HTMLInputElement>('input[type=password]')?.focus({ preventScroll: true })
  }, [hash, ready])

  return (
    <div className="module-stack">
      <div>
        <label className="flex items-center gap-3 sm:hidden">
          <span className="shrink-0 font-medium text-ink-2">设置分区</span>
          <span className="relative min-w-0 flex-1">
            <SectionIcon size={17} aria-hidden className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-accent-text" />
            <Select className="min-h-11! pl-10! font-medium" value={section} onValue={switchSection}>
              {options.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </span>
        </label>
        <Segmented
          className="max-sm:hidden sm:max-w-full sm:flex-wrap sm:gap-1 sm:p-1 sm:[&>button]:min-h-9 sm:max-lg:[&>button]:min-h-11"
          label="设置分区"
          value={section}
          options={options.map(({ value, label, icon: Icon }) => ({
            value,
            label: <span className="flex items-center gap-2"><Icon className="max-lg:hidden" size={15} aria-hidden />{label}</span>,
          }))}
          tone={() => 'bg-(--bg-selected) text-accent-text shadow-xs'}
          onChange={switchSection}
        />
      </div>
      {section === 'general' && <Resources />}
      {section === 'security' && !readOnly && (
        <div className="grid items-start gap-4 lg:grid-cols-2">
          <Panel title="登录保护" icon={ShieldCheck}>
            <TwoFactor />
          </Panel>
          <div id="password" ref={password} className="min-w-0 scroll-mt-18">
            <Panel title="修改当前账号密码" icon={KeyRound}>
              <PasswordForm username={user?.username ?? ''} />
            </Panel>
          </div>
        </div>
      )}
      {admin && (
        <Async q={{ ...q, data: settings }} skeleton={<Skeleton className="h-72" />}>
          {(d) => (
            <div key={revision}>
              {/* 切换分区保留表单草稿，隐藏分区暂停轮询。 */}
              <Activity mode={section === 'general' ? 'visible' : 'hidden'}>
                <div className="module-stack">
                  <BlockPageEditor settings={d} />
                  <Retention settings={d} />
                </div>
              </Activity>
              <Activity mode={section === 'network' ? 'visible' : 'hidden'}>
                <div className="module-stack">
                  <div className="grid items-start gap-4 xl:grid-cols-2">
                    <div id="acme" ref={acme} className="min-w-0 scroll-mt-18">
                      <Acme settings={d} onSaved={onSaved} />
                    </div>
                    <RealIP settings={d} onSaved={onSaved} />
                  </div>
                  <TransportHardening settings={d} onSaved={onSaved} />
                </div>
              </Activity>
              <Activity mode={section === 'security' ? 'visible' : 'hidden'}>
                <div className="module-stack">
                  <HeaderPrivacy settings={d} onSaved={onSaved} />
                  <AdminAllowIPs settings={d} onSaved={onSaved} />
                </div>
              </Activity>
              <Activity mode={section === 'integrations' ? 'visible' : 'hidden'}>
                <div className="module-stack">
                  <Alerts settings={d} />
                  <Observability settings={d} onSaved={q.reload} />
                </div>
              </Activity>
              <Activity mode={section === 'maintenance' ? 'visible' : 'hidden'}>
                <div className="module-stack">
                  <Backup onImported={imported} />
                  <Cluster config={d.cluster} onSaved={q.reload} />
                </div>
              </Activity>
            </div>
          )}
        </Async>
      )}
      {section === 'security' && admin && <Users key={revision} />}
      {section === 'security' && <div id="audit" className="scroll-mt-20"><Audit key={`audit-${revision}`} /></div>}
    </div>
  )
}

type Level = { label: string; color: string; text: string }
const level = (percent: number): Level =>
  percent >= 90
    ? { label: '过高', color: '--status-danger', text: 'text-danger-text' }
    : percent >= 70
      ? { label: '偏高', color: '--status-warning', text: 'text-warn-text' }
      : { label: '正常', color: '--accent-primary', text: 'text-accent-text' }

/** 桌面保留弧形表盘，窄屏用同一份读数显示横向用量条。 */
function Gauge({ label, percent, value, detail }: { label: string; percent: number; value: string; detail: ReactNode }) {
  const p = Math.min(100, Math.max(0, percent))
  const l = level(p)
  const meter = {
    role: 'meter',
    'aria-label': label,
    'aria-valuemin': 0,
    'aria-valuemax': 100,
    'aria-valuenow': Math.round(p),
    'aria-valuetext': `${value}，${l.label}`,
  }
  const arc = 'M 13.6 72 A 42 42 0 1 1 86.4 72'
  return (
    <div className="min-w-0 sm:flex sm:items-center sm:gap-4">
      <svg viewBox="4 6 92 72" className="hidden w-28 shrink-0 sm:block" {...meter}>
        <path d={arc} fill="none" stroke="var(--bg-subtle)" strokeWidth="5" strokeLinecap="round" />
        {p > 0 && (
          <path
            d={arc}
            fill="none"
            stroke={`var(${l.color})`}
            strokeWidth="5"
            strokeLinecap="round"
            pathLength={100}
            strokeDasharray={`${p} 200`}
            className="transition-[stroke-dasharray] duration-200"
          />
        )}
        <text x="50" y="57" textAnchor="middle" className="num fill-ink font-semibold" fontSize={Math.min(17, 116 / value.length)}>
          {value}
        </text>
      </svg>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-2 text-[13px]">
          <h3 className="font-medium">{label}</h3>
          <span className={l.text}>{l.label}</span>
          <span className="num ml-auto font-semibold sm:hidden">{value}</span>
        </div>
        <div className="my-2 h-1.5 overflow-hidden rounded-full bg-subtle sm:hidden" {...meter}>
          <div className="h-full rounded-full" style={{ width: `${p}%`, background: `var(${l.color})` }} />
        </div>
        <p className="num mt-1 text-xs text-ink-2 [overflow-wrap:anywhere]">{detail}</p>
      </div>
    </div>
  )
}

function Resources() {
  const q = useQuery<Health>('/system/health', { interval: 5000 })
  const metrics = useLive((s) => s.status === 'online' ? s.metrics : null)
  return (
    <Panel title="系统资源" icon={Cpu}>
      <Async q={q} skeleton={<Skeleton className="h-40" />}>
        {(h) => {
          const cpu = metrics?.cpu_percent ?? h.cpu_percent
          const rss = metrics?.memory_rss_mb ?? h.process_rss_mb
          const share = (n: number) => (h.mem_total_mb ? (n / h.mem_total_mb) * 100 : 0)
          const facts: [string, string][] = [
            ['运行时长', duration(h.uptime_seconds)],
            ['Goroutine', int(h.goroutines)],
            ['SQLite 数据库', mb(h.sqlite_size_mb)],
            ['版本', h.version],
          ]
          return (
            <>
              <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-3">
                <Gauge label="CPU 使用率" percent={cpu} value={`${dec1(cpu)}%`} detail={metrics ? '实时监控' : '每 5 秒刷新'} />
                <Gauge label="主机内存" percent={share(h.mem_used_mb)} value={`${dec1(share(h.mem_used_mb))}%`} detail={`${mb(h.mem_used_mb)} / ${mb(h.mem_total_mb)}`} />
                <Gauge label="WAF 进程内存" percent={share(rss)} value={mb(rss)} detail={`占主机 ${dec1(share(rss))}%`} />
              </div>
              <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-3 border-t border-line pt-4 lg:grid-cols-4">
                {facts.map(([k, v]) => (
                  <div key={k} className="min-w-0">
                    <dt className="text-xs text-ink-2">{k}</dt>
                    <dd className="num mt-1 text-[15px] font-semibold [overflow-wrap:anywhere]">{v}</dd>
                  </div>
                ))}
              </dl>
            </>
          )
        }}
      </Async>
    </Panel>
  )
}

const save = (patch: Partial<Settings>) => api.put<Settings>('/system/settings', patch)

type AcmeForm = Pick<FullSettings, 'auto_tls_open' | 'acme_email' | 'acme_staging' | 'acme_http_port'>

function Acme({ settings, onSaved }: { settings: FullSettings; onSaved: (next: Settings) => void }) {
  const { auto_tls_open, acme_email, acme_staging, acme_http_port } = settings
  const form = useForm<AcmeForm>({ auto_tls_open, acme_email, acme_staging, acme_http_port }, (f) =>
    collect({
      email: !!f.acme_email.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(f.acme_email.trim()) && '请填写有效的邮箱地址',
      port: !inRange(f.acme_http_port, 1, 65535) && '端口应为 1 到 65535 的整数',
    }),
  )
  const { f, set, errors } = form
  return (
    <Panel
      title="自动证书管理（ACME / Let's Encrypt）"
      icon={ShieldCheck}
      color="--accent-primary"
      actions={<Badge tone={auto_tls_open ? 'accent' : 'neutral'}>{auto_tls_open ? '已开放' : '未开放'}</Badge>}
    >
      <form
        ref={form.ref}
        noValidate
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void form.submit(async (v) => {
            const next = await save({ ...v, acme_email: v.acme_email.trim() })
            onSaved(next)
          }, '自动证书设置已保存')
        }}
      >
        <div
          className={cx('flex items-center gap-4 rounded-control border p-5 transition-colors', f.auto_tls_open ? 'border-(--tone)/25 bg-(--tone)/6' : 'border-line bg-(--bg-input)')}
          style={tone('--accent-primary')}
        >
          <div className="flex-1">
            <p className="font-semibold">全局开放总开关</p>
            <p className="text-[13px] text-ink-2">开放后各站点可一键自动申请与续期 HTTPS 证书；关闭时禁止自动申请。</p>
          </div>
          <Switch label="开放自动申请证书" checked={f.auto_tls_open} onChange={(v) => set({ auto_tls_open: v })} />
        </div>
        <div>
          <p className="mb-1 text-[13px] font-medium text-ink-2">签发环境</p>
          <Segmented<'staging' | 'production'>
            label="签发环境"
            value={f.acme_staging ? 'staging' : 'production'}
            options={[
              { value: 'staging', label: '测试环境' },
              { value: 'production', label: '正式环境' },
            ]}
            onChange={(v) => set({ acme_staging: v === 'staging' })}
          />
          <p className={cx('mt-1.5 text-xs', f.acme_staging ? 'text-warn-text' : 'text-ink-2')}>
            {f.acme_staging ? '测试环境签发的证书不受浏览器信任，仅用于确认域名解析和端口可用。' : '签发受浏览器信任的证书。申请次数有限制，建议先在测试环境验证。'}
          </p>
        </div>
        <div className="grid gap-4 sm:grid-cols-[1fr_10rem]">
          <Field label="联系邮箱" error={errors.email} hint="用于在证书机构注册账号，可以留空。">
            <input className="input" type="email" autoComplete="off" placeholder="admin@example.com" value={f.acme_email} onChange={(e) => set({ acme_email: e.target.value })} />
          </Field>
          <Field label="HTTP 验证端口" required error={errors.port}>
            <NumberInput min={1} max={65535} value={f.acme_http_port} onValue={(v) => set({ acme_http_port: v })} />
          </Field>
        </div>
        <p className="text-xs text-ink-2">证书机构固定访问域名的 80 端口来确认所有权。使用其他端口时，请把公网 80 端口转发到这里。</p>
        <SaveBar form={form} label="保存证书设置" />
      </form>
    </Panel>
  )
}

const PLACEHOLDERS: [string, string][] = [
  ['{{title}}', '标题'],
  ['{{subtitle}}', '说明文字'],
  ['{{request_id}}', '请求编号'],
]

function BlockPageEditor({ settings }: { settings: Settings }) {
  const { block_page_title, block_page_subtitle, block_page_html, page_theme } = fullSettings(settings)
  const form = useForm({ block_page_title, block_page_subtitle, block_page_html, page_theme }, () => ({}))
  const { f, set } = form
  const html = renderBlockPage(useDebounced(f, 200), f.page_theme)
  const area = useRef<HTMLTextAreaElement>(null)

  const insert = (token: string) => {
    const el = area.current
    if (!el) return
    const at = el.selectionStart
    set({ block_page_html: f.block_page_html.slice(0, at) + token + f.block_page_html.slice(el.selectionEnd) })
    requestAnimationFrame(() => {
      el.focus()
      el.setSelectionRange(at + token.length, at + token.length)
    })
  }

  return (
    <Panel title="访客页面与 403 拦截页" icon={FileCode2} color="--status-danger" bodyClass="">
      <div className="grid grid-cols-1 lg:grid-cols-2">
        <form
          ref={form.ref}
          className="flex min-w-0 flex-col gap-4 border-line p-4 max-lg:border-b sm:p-5 lg:border-r"
          onSubmit={(e) => {
            e.preventDefault()
            void form.submit(save, '访客页面设置已保存并生效')
          }}
        >
          <div>
            <p className="mb-1 text-[13px] font-medium text-ink-2">内置访客页面风格</p>
            <Segmented<'safeline' | 'linear'>
              label="内置访客页面风格"
              value={f.page_theme}
              options={[
                { value: 'safeline', label: '极简卡片' },
                { value: 'linear', label: '暗夜护盾' },
              ]}
              onChange={(page_theme) => set({ page_theme })}
            />
            <p className="mt-1.5 text-xs text-ink-2">同时作用于 403 封禁页、503 维护页、等候室排队页与 PoW 人机验证页（使用默认模板时生效）。</p>
          </div>
          <Field label="标题" hint="留空时使用默认标题">
            <input className="input" maxLength={120} value={f.block_page_title} onChange={(e) => set({ block_page_title: e.target.value })} />
          </Field>
          <Field label="说明文字">
            <textarea className="input" rows={2} maxLength={500} value={f.block_page_subtitle} onChange={(e) => set({ block_page_subtitle: e.target.value })} />
          </Field>
          <div className="flex flex-1 flex-col">
            <div className="mb-1 flex flex-wrap items-center gap-x-3 gap-y-1">
              <label htmlFor="block-html" className="mr-auto text-[13px] font-medium text-ink-2">
                自定义 HTML（选填）
              </label>
              {f.block_page_html ? (
                <Button small variant="ghost" onClick={() => set({ block_page_html: '' })}>
                  改用内置页面
                </Button>
              ) : (
                <Button small variant="ghost" onClick={() => set({ block_page_html: defaultBlockPage(f.page_theme) })}>
                  从内置页面开始编辑
                </Button>
              )}
            </div>
            <textarea
              id="block-html"
              ref={area}
              aria-describedby="block-html-help"
              className="input num min-h-56 flex-1 resize-y text-[13px]! max-md:text-base!"
              spellCheck={false}
              placeholder="留空时使用内置页面"
              value={f.block_page_html}
              onChange={(e) => set({ block_page_html: e.target.value })}
            />
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-ink-2">
              插入变量
              {PLACEHOLDERS.map(([token, label]) => (
                <Button key={token} small title={token} onClick={() => insert(token)}>
                  {label}
                </Button>
              ))}
            </div>
            <p id="block-html-help" className="mt-2 text-xs text-ink-3">
              出于安全考虑，脚本、外部样式和外部图片都会被浏览器阻止，请使用内联样式和 data: 图片。未包含请求编号时会自动附在页面末尾。
            </p>
          </div>
          <SaveBar form={form} label="保存访客页面设置" />
        </form>
        <div className="flex min-h-96 min-w-0 flex-col p-4 sm:p-5">
          <h3 className="mb-2 text-[13px] font-medium text-ink-2">预览</h3>
          <div className="flex flex-1 overflow-hidden rounded-control border border-line-strong">
            <iframe title="拦截页预览" sandbox="" srcDoc={html} className="min-w-0 flex-1 bg-white" />
          </div>
        </div>
      </div>
    </Panel>
  )
}

const CHANNELS: Record<WebhookType, { label: string; example: string; hint: string }> = {
  feishu: { label: '飞书', example: 'https://open.feishu.cn/open-apis/bot/v2/hook/…', hint: '在飞书群添加自定义机器人后获得。如果设置了关键词，请包含 墨关 MoGate。' },
  wecom: { label: '企业微信', example: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…', hint: '在企业微信群添加群机器人后获得。' },
  dingtalk: { label: '钉钉', example: 'https://oapi.dingtalk.com/robot/send?access_token=…', hint: '在钉钉群添加自定义机器人后获得。安全设置请选择关键词 墨关 MoGate，暂不支持加签。' },
  telegram: { label: 'Telegram', example: 'https://api.telegram.org/bot<令牌>/sendMessage?chat_id=<会话 ID>', hint: '地址中必须带 chat_id 参数。' },
  generic: { label: '通用', example: 'https://example.com/webhook', hint: '以 POST 发送 JSON，格式为 {"message": "…"}。' },
}
const CHANNEL_KEYS: WebhookType[] = ['feishu', 'wecom', 'dingtalk', 'telegram', 'generic']

type AlertForm = Pick<FullSettings,
  | 'alert_enabled' | 'alert_webhook_type' | 'alert_webhook_url' | 'alert_on_attack' | 'alert_min_interval_sec'
  | 'alert_on_vibe_ban' | 'alert_on_cert_expiry' | 'alert_burst_threshold' | 'alert_burst_window_sec'
> & { alert_attack_types: string }

const attackTypes = (text: string) => [...new Set(text.split(/[,，]/).map((s) => s.trim()).filter(Boolean))]

function urlError(f: AlertForm, required: boolean): string {
  const url = f.alert_webhook_url.trim()
  if (!url) return required ? '请填写 Webhook 地址' : ''
  if (!validHttpUrl(url)) return '请填写以 http:// 或 https:// 开头的完整地址'
  if (f.alert_webhook_type === 'telegram' && !new URL(url).searchParams.get('chat_id')) return '地址中缺少 chat_id 参数'
  return ''
}

function Alerts({ settings }: { settings: FullSettings }) {
  const form = useForm<AlertForm>({
    alert_enabled: settings.alert_enabled,
    alert_webhook_type: settings.alert_webhook_type,
    alert_webhook_url: settings.alert_webhook_url,
    alert_on_attack: settings.alert_on_attack,
    alert_min_interval_sec: settings.alert_min_interval_sec,
    alert_on_vibe_ban: settings.alert_on_vibe_ban,
    alert_on_cert_expiry: settings.alert_on_cert_expiry,
    alert_burst_threshold: settings.alert_burst_threshold,
    alert_burst_window_sec: settings.alert_burst_window_sec,
    alert_attack_types: settings.alert_attack_types.join(', '),
  }, (f) => {
    const types = attackTypes(f.alert_attack_types)
    return collect({
      url: urlError(f, f.alert_enabled),
      interval: !inRange(f.alert_min_interval_sec, 1, 86400) && '请填写 1 到 86400 的整数',
      threshold: !inRange(f.alert_burst_threshold, 1, 10000) && '请填写 1 到 10000 的整数',
      window: !inRange(f.alert_burst_window_sec, 1, 86400) && '请填写 1 到 86400 的整数',
      types: (types.length > 32 || types.some((s) => Array.from(s).length > 64)) && '最多填写 32 种攻击类型，每种不超过 64 个字符',
    })
  })
  const { f, errors } = form
  const { pending, run } = useAction()
  const [testError, setTestError] = useState('')
  const channel = CHANNELS[f.alert_webhook_type] ?? CHANNELS.generic
  const set = (patch: Partial<AlertForm>) => {
    setTestError('')
    form.set(patch)
  }
  const body = () => ({ ...f, alert_webhook_url: f.alert_webhook_url.trim(), alert_attack_types: attackTypes(f.alert_attack_types) })

  const test = () => {
    const bad = urlError(f, true)
    setTestError(bad)
    if (bad) return focusInvalid(form.ref.current)
    void run('test', () => api.post('/system/settings/test-alert', body()), `测试告警已发送，请在${f.alert_webhook_type === 'generic' ? '接收端' : channel.label}确认是否收到`)
  }

  return (
    <Panel title="告警通知" icon={BellRing} color="--status-warning">
      <form
        ref={form.ref}
        noValidate
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void form.submit(() => save(body()), '告警配置已保存')
        }}
      >
        <Switch showLabel label="启用告警通知" checked={f.alert_enabled} onChange={(v) => set({ alert_enabled: v })} />
        <div className="max-sm:[&>div]:flex max-sm:[&>div]:flex-wrap">
          <p className="mb-1 text-[13px] font-medium text-ink-2">通知渠道</p>
          <Segmented<WebhookType>
            label="通知渠道"
            value={f.alert_webhook_type}
            options={CHANNEL_KEYS.map((k) => ({ value: k, label: CHANNELS[k].label }))}
            onChange={(v) => set({ alert_webhook_type: v })}
          />
        </div>
        <Field label="Webhook 地址" required={f.alert_enabled} error={errors.url || testError} hint={channel.hint}>
          <input
            className="input num"
            type="url"
            autoComplete="off"
            spellCheck={false}
            placeholder={channel.example}
            value={f.alert_webhook_url}
            onChange={(e) => set({ alert_webhook_url: e.target.value })}
          />
        </Field>
        <div className="space-y-4 rounded-control border border-line bg-(--bg-input) p-4">
          <div>
            <Switch showLabel label="真实攻击触发自动推送" checked={f.alert_on_attack} disabled={!f.alert_enabled} onChange={(v) => set({ alert_on_attack: v })} />
            <p className="mt-1 text-xs text-ink-2">统计窗口内同一站点的同类攻击达到阈值后推送，最小间隔内不重复推送。安全演练不会触发告警。</p>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="攻击触发阈值（次）" required error={errors.threshold}>
              <NumberInput min={1} max={10000} value={f.alert_burst_threshold} onValue={(alert_burst_threshold) => set({ alert_burst_threshold })} />
            </Field>
            <Field label="统计窗口（秒）" required error={errors.window}>
              <NumberInput min={1} max={86400} value={f.alert_burst_window_sec} onValue={(alert_burst_window_sec) => set({ alert_burst_window_sec })} />
            </Field>
            <Field label="最小推送间隔（秒）" required error={errors.interval}>
              <NumberInput min={1} max={86400} value={f.alert_min_interval_sec} onValue={(v) => set({ alert_min_interval_sec: v })} />
            </Field>
          </div>
          <Field label="仅推送指定攻击类型（选填）" error={errors.types} hint="用逗号分隔，留空表示所有攻击类型均推送。">
            <input className="input num" placeholder="SQLi, XSS, RCE, SSRF" spellCheck={false} value={f.alert_attack_types} onChange={(e) => set({ alert_attack_types: e.target.value })} />
          </Field>
          <div className="grid gap-3 border-t border-line pt-4 sm:grid-cols-2">
            <div>
              <Switch showLabel label="Vibe 自动封禁即时告警" checked={f.alert_on_vibe_ban} disabled={!f.alert_enabled} onChange={(alert_on_vibe_ban) => set({ alert_on_vibe_ban })} />
              <p className="mt-1 text-xs text-ink-2">触发 Vibe Guard 自动封禁 IP 时立即推送。</p>
            </div>
            <div>
              <Switch showLabel label="HTTPS 证书临期告警" checked={f.alert_on_cert_expiry} disabled={!f.alert_enabled} onChange={(alert_on_cert_expiry) => set({ alert_on_cert_expiry })} />
              <p className="mt-1 text-xs text-ink-2">站点证书临近到期时推送提醒。</p>
            </div>
          </div>
        </div>
        <SaveBar form={form} label="保存告警配置">
          <Button icon={Send} loading={!!pending} onClick={test}>
            发送测试告警
          </Button>
        </SaveBar>
      </form>
    </Panel>
  )
}

function Retention({ settings }: { settings: Settings }) {
  const form = useForm({ log_retention_days: settings.log_retention_days }, (f) => collect({ days: !inRange(f.log_retention_days, 1, 3650) && '请填写 1 到 3650 的整数' }))
  return (
    <Panel title="日志保留" icon={ScrollText}>
      <form
        ref={form.ref}
        noValidate
        className="max-w-sm space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void form.submit(save, '日志保留时间已保存')
        }}
      >
        <Field label="攻击日志保留天数" required error={form.errors.days} hint="超过期限的攻击日志会被自动删除，无法恢复。">
          <NumberInput min={1} max={3650} value={form.f.log_retention_days} onValue={(log_retention_days) => form.set({ log_retention_days })} />
        </Field>
        <SaveBar form={form} label="保存保留时间" />
      </form>
    </Panel>
  )
}
