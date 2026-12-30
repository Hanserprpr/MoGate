import type { DynamicEncryptConfig, MaintenanceConfig, PageTheme, WaitingRoomConfig } from '../lib/types'
import type { Errors } from '../lib/form'
import { useDebounced } from '../lib/hooks'
import { renderMaintenancePage } from '../lib/maintenancepage'
import { DEFAULT_MAINTENANCE } from '../lib/site'
import { Field, NumberInput, Switch } from './ui'

/** 等候室参数，供站点抽屉与策略页共用；启用开关由调用方放置 */
export function WaitingRoomFields({ value: w, onChange, errors, shield }: { value: WaitingRoomConfig; shield: boolean; onChange: (patch: Partial<WaitingRoomConfig>) => void; errors: Errors }) {
  return (
    <>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="有效通行会话上限" required error={errors.max_concurrent} hint="每个节点独立计数。名额用完后，新访客开始排队。">
          <NumberInput min={1} value={w.max_concurrent} onValue={(max_concurrent) => onChange({ max_concurrent })} />
        </Field>
        <Field label="占位时长上限（秒）" required error={errors.session_ttl_sec} hint="首次放行最多 15 秒，前台每次心跳最多续期 45 秒。设置更短时按此上限执行。">
          <NumberInput min={1} value={w.session_ttl_sec} onValue={(session_ttl_sec) => onChange({ session_ttl_sec })} />
        </Field>
        <Field label="排队超时（秒）" required error={errors.queue_timeout_sec} hint="排队页面关闭后，保留位置的时长">
          <NumberInput min={1} value={w.queue_timeout_sec} onValue={(queue_timeout_sec) => onChange({ queue_timeout_sec })} />
        </Field>
        <Field label="生效路径" required error={errors.path_pattern} hint="填 / 覆盖全站。">
          <input className="input num" spellCheck={false} value={w.path_pattern} onChange={(e) => onChange({ path_pattern: e.target.value })} />
        </Field>
      </div>
      <div className="flex items-center justify-between gap-4">
        <div>
          <span className="block text-sm">入场人机验证</span>
          <p className="mt-1 text-xs leading-5 text-ink-2">
            开启后，防护模式下的访客须先验证才能排队或占位。纯 API 客户端可能无法通过。
            {shield ? '全站五秒盾已开启，关闭入场验证后仍需全站验证。' : '关闭后，命中验证规则仍需验证。'}
          </p>
        </div>
        <Switch label="入场人机验证" checked={w.require_challenge} onChange={(require_challenge) => onChange({ require_challenge })} />
      </div>
      <Field label="等候室排除项" error={errors.exclude_routes} hint="每行填写大写请求方法和精确路径，忽略查询参数，不支持通配符。匹配后跳过排队和入场验证，其他防护仍生效。">
        <textarea className="input num" rows={2} spellCheck={false} autoCapitalize="off" placeholder="POST /api/mcp" value={w.exclude_routes ?? ''} onChange={(e) => onChange({ exclude_routes: e.target.value })} />
      </Field>
      <Field label="排队页标题">
        <input className="input" maxLength={120} value={w.custom_title} onChange={(e) => onChange({ custom_title: e.target.value })} />
      </Field>
      <Field label="排队页说明">
        <input className="input" maxLength={300} value={w.custom_subtitle} onChange={(e) => onChange({ custom_subtitle: e.target.value })} />
      </Field>
    </>
  )
}

interface MaintenanceFieldsProps {
  pageTheme?: PageTheme
  siteName: string
  value: MaintenanceConfig
  /** 白名单的原始文本，提交时再拆分 */
  allowIps: string
  onChange: (patch: Partial<MaintenanceConfig>) => void
  onAllowIps: (text: string) => void
  errors: Errors
}

/** 维护页内容与放行名单，附实时预览 */
export function MaintenanceFields({ pageTheme, siteName, value: m, allowIps, onChange, onAllowIps, errors }: MaintenanceFieldsProps) {
  const html = renderMaintenancePage(useDebounced(m, 250), siteName, pageTheme)
  return (
    <>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="维护标题" hint="留空时使用默认标题">
          <input className="input" maxLength={120} placeholder={DEFAULT_MAINTENANCE.title} value={m.title} onChange={(e) => onChange({ title: e.target.value })} />
        </Field>
        <Field label="预计恢复时间" hint="留空时使用默认文字">
          <input className="input" maxLength={120} placeholder={DEFAULT_MAINTENANCE.estimated_time} value={m.estimated_time} onChange={(e) => onChange({ estimated_time: e.target.value })} />
        </Field>
      </div>
      <Field label="维护说明" hint="留空时使用默认说明">
        <textarea className="input" rows={2} maxLength={500} placeholder={DEFAULT_MAINTENANCE.subtitle} value={m.subtitle} onChange={(e) => onChange({ subtitle: e.target.value })} />
      </Field>
      <Field label="维护期放行白名单" error={errors.allow_ips} hint="每行一个 IP 或 CIDR，也可用逗号分隔。白名单内的管理员 IP 可绕过维护页提前验证业务。">
        <textarea className="input num" rows={3} spellCheck={false} placeholder={'203.0.113.7\n10.0.0.0/8'} value={allowIps} onChange={(e) => onAllowIps(e.target.value)} />
      </Field>
      <div>
        <p className="mb-1 text-[13px] font-medium text-ink-2">503 维护页预览</p>
        <div className="overflow-hidden rounded-control border border-line-strong">
          <iframe title="503 维护页预览" sandbox="" srcDoc={html} className="block h-[30rem] w-full" />
        </div>
      </div>
    </>
  )
}

type EncryptFlag = 'encrypt_html' | 'encrypt_js' | 'anti_debug'

export const ENCRYPT_FLAGS: { key: EncryptFlag; label: string; hint: string }[] = [
  { key: 'encrypt_html', label: 'HTML 动态加密', hint: '每次响应使用新密钥，爬虫和扫描器看不到明文结构' },
  { key: 'encrypt_js', label: 'JS 混淆加密', hint: '对站点返回的脚本文件做同样处理' },
  { key: 'anti_debug', label: '反调试保护', hint: '检测到开发者工具打开时，在控制台输出警告' },
]

export function EncryptFlags({ value, onChange, disabled }: { value: Pick<DynamicEncryptConfig, EncryptFlag>; onChange: (key: EncryptFlag, on: boolean) => void; disabled?: boolean }) {
  return (
    <ul className="divide-y divide-line">
      {ENCRYPT_FLAGS.map((o) => (
        <li key={o.key} className="flex items-center justify-between gap-4 py-2.5">
          <span>
            <span className="block text-sm">{o.label}</span>
            <span className="block text-xs text-ink-2">{o.hint}</span>
          </span>
          <Switch label={o.label} checked={value[o.key]} disabled={disabled} onChange={(on) => onChange(o.key, on)} />
        </li>
      ))}
    </ul>
  )
}

