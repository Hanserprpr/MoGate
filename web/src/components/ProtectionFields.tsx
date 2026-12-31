import { Select } from './Select'
import { CircleAlert, FileUp, KeyRound, Link2Off, Search, ShieldCheck, type LucideIcon } from 'lucide-react'
import { useId, useState, type ReactNode } from 'react'
import { COMMON_COUNTRIES, COUNTRIES } from '../lib/countries'
import { inRange, type Errors } from '../lib/form'
import { duration } from '../lib/format'
import { useQuery } from '../lib/hooks'
import { DEFAULT_AI_BOTS, DEFAULT_TRAP_PATHS, shieldEnabled, shieldSettings, VIBE_LIMITS, type GatewayDraft } from '../lib/site'
import { CRS_LEVELS } from '../lib/meta'
import type { AIBotAction, BotChallengeConfig, CorazaGroups, CRSOverride, DLPConfig, GeoAction, GeoRuleConfig, TrapMode, VibeGuardConfig } from '../lib/types'
import { Flag } from './badges'
import { Badge, Button, cx, Field, NumberInput, Segmented, Skeleton, Switch } from './ui'

const Legend = ({ children }: { children: string }) => <p className="mb-1.5 text-[13px] font-medium text-ink-2">{children}</p>

const ErrorText = ({ id, children }: { id?: string; children: string }) => (
  <p id={id} className="mt-1.5 flex items-start gap-1 text-[13px] text-danger-text">
    <CircleAlert size={14} className="mt-[3px] shrink-0" aria-hidden />
    {children}
  </p>
)

interface PickerProps {
  value: string[]
  onChange: (codes: string[]) => void
  whitelist: boolean
  error?: string
}

function CountryPicker({ value, onChange, whitelist, error }: PickerProps) {
  const id = useId()
  const [text, setText] = useState('')
  const [all, setAll] = useState(false)
  const words = text.trim().toLowerCase()
  // 白名单始终放行内网，没有选择的必要
  const options = COUNTRIES.filter((c) => !(whitelist && c.code === 'LOCAL') || value.includes(c.code))
  const shown = words
    ? options.filter((c) => c.search.includes(words))
    : options.filter((c) => all || COMMON_COUNTRIES.includes(c.code) || value.includes(c.code) || c.code === 'LOCAL' || c.code === 'ZZ')
  const toggle = (code: string) => onChange(value.includes(code) ? value.filter((c) => c !== code) : [...value, code])

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="relative min-w-48 flex-1">
          <Search size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-ink-3" aria-hidden />
          <input
            className="input pl-8!"
            type="search"
            aria-label="搜索国家或地区"
            aria-invalid={!!error || undefined}
            aria-describedby={error ? `${id}-e` : undefined}
            placeholder="搜索名称或代码，如 日本、JP"
            value={text}
            onChange={(e) => setText(e.target.value)}
            // 在站点表单内按回车不应提交整个表单
            onKeyDown={(e) => e.key === 'Enter' && e.preventDefault()}
          />
        </div>
        <span className="text-[13px] text-ink-2">
          已选 <span className="num text-ink">{value.length}</span> 个
        </span>
        {value.length > 0 && (
          <button type="button" className="min-h-8 text-[13px] text-accent-text underline underline-offset-2 max-md:min-h-11" onClick={() => onChange([])}>
            清空
          </button>
        )}
      </div>
      <div role="group" aria-label="国家与地区" className="grid max-h-80 grid-cols-[repeat(auto-fill,minmax(9.5rem,1fr))] gap-1.5 overflow-y-auto p-0.5">
        {shown.map((c) => {
          const on = value.includes(c.code)
          return (
            <button
              key={c.code}
              type="button"
              aria-pressed={on}
              title={c.name}
              onClick={() => toggle(c.code)}
              className={cx(
                'flex min-h-9 min-w-0 items-center gap-2 rounded-control border px-2 text-left text-[13px] transition-colors duration-150 max-md:min-h-11',
                on ? 'border-accent bg-accent-soft font-medium text-ink' : 'border-line-strong text-ink-2 hover:border-ink-3 hover:text-ink',
              )}
            >
              <Flag code={c.code} />
              <span className="truncate">{c.name}</span>
            </button>
          )
        })}
      </div>
      {words && !shown.length && <p className="py-3 text-[13px] text-ink-2">没有匹配「{text.trim()}」的国家或地区。</p>}
      {!words && (
        <button type="button" className="mt-1.5 min-h-8 text-[13px] text-accent-text underline underline-offset-2 max-md:min-h-11" onClick={() => setAll(!all)}>
          {all ? '只显示常用地区' : `显示全部 ${options.length} 个地区`}
        </button>
      )}
      {error && <ErrorText id={`${id}-e`}>{error}</ErrorText>}
    </div>
  )
}

const GEO_ACTIONS: { value: GeoAction; label: string; hint: string }[] = [
  { value: 'block', label: '拦截', hint: '返回 403 拦截页。' },
  { value: 'challenge', label: '人机验证', hint: '通过浏览器验证后放行，适合有少量真实用户的地区。' },
  { value: 'observe', label: '仅记录', hint: '放行并写入日志，适合上线前评估影响。' },
]

/** 地区策略，供全局规则与站点抽屉共用；启用开关由调用方放置 */
export function GeoFields({ value: g, onChange, errors }: { value: GeoRuleConfig; onChange: (patch: Partial<GeoRuleConfig>) => void; errors: Errors }) {
  return (
    <>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,13rem),1fr))] gap-4">
        <div>
          <Legend>限制方式</Legend>
          <Segmented<GeoRuleConfig['mode']>
            full
            label="限制方式"
            value={g.mode}
            options={[
              { value: 'blacklist', label: '黑名单拦截' },
              { value: 'whitelist', label: '白名单仅放行' },
            ]}
            onChange={(mode) => onChange({ mode })}
          />
          <p className="mt-1 text-xs text-ink-3">{g.mode === 'blacklist' ? '处置选中地区的访问，其余正常放行。' : '只放行选中地区和内网，其余全部处置，包括归属地未知的地址。'}</p>
        </div>
        <div>
          <Legend>处置动作</Legend>
          <Segmented<GeoAction> full label="处置动作" value={g.action} options={GEO_ACTIONS} onChange={(action) => onChange({ action })} />
          <p className="mt-1 text-xs text-ink-3">{GEO_ACTIONS.find((a) => a.value === g.action)?.hint}</p>
        </div>
      </div>
      <div>
        <Legend>{g.mode === 'blacklist' ? '要限制的地区' : '允许访问的地区'}</Legend>
        <CountryPicker value={g.countries} whitelist={g.mode === 'whitelist'} error={errors.geo_countries} onChange={(countries) => onChange({ countries })} />
      </div>
    </>
  )
}

const seconds = (n: number) => (n < 1 ? n.toFixed(1) : String(Math.round(n)))

/** 以难度 16 在现代浏览器约 0.3 到 1.5 秒为基准，难度每加 1 计算量翻倍 */
export function powEstimate(difficulty: number) {
  const k = 2 ** (difficulty - 16)
  const time = 1.5 * k < 0.15 ? '不到 0.1 秒' : `约 ${0.3 * k < 0.05 ? '0.1' : seconds(0.3 * k)} 到 ${seconds(1.5 * k)} 秒`
  const feel = difficulty <= 14 ? '几乎无感' : difficulty <= 17 ? '短暂停顿' : difficulty <= 19 ? '明显等待' : '等待较长，旧手机可能更久'
  return { time, feel }
}

export const CHALLENGE_MODES = [
  { value: 'pow', label: 'PoW 算力验证（推荐 HTTPS）' },
  { value: 'captcha', label: 'SVG 图形验证码（兼容纯 HTTP）' },
] as const

export function PowFields({ value: p, onChange, errors }: { value: BotChallengeConfig; onChange: (patch: Partial<BotChallengeConfig>) => void; errors: Errors }) {
  const id = useId()
  const est = powEstimate(p.difficulty)
  return (
    <>
      <Field label="验证模式">
        <Select value={p.mode} onValue={(choice) => onChange({ mode: choice as BotChallengeConfig['mode'] })}>
          {CHALLENGE_MODES.map((m) => (
            <option key={m.value} value={m.value}>
              {m.label}
            </option>
          ))}
        </Select>
      </Field>
      <div className="flex items-center justify-between gap-4">
        <span>
          <span className="block text-sm">全站五秒盾</span>
          <span className="block text-xs text-ink-2">{shieldEnabled(p) ? '首次访问需验证，读取 /robots.txt 除外。' : '关闭后，等候室入场验证和规则验证仍按各自配置生效。'}</span>
        </span>
        <Switch label="全站五秒盾" checked={shieldEnabled(p)} onChange={(enabled) => onChange(shieldSettings(enabled))} />
      </div>
      {p.mode !== 'captcha' && (
        <div>
          <div className="mb-1 flex flex-wrap items-baseline justify-between gap-x-3">
            <label htmlFor={id} className="text-[13px] font-medium text-ink-2">
              计算难度 <span className="num text-ink">{p.difficulty}</span>
            </label>
            <span className="text-[13px]">
              {est.time}，<span className={p.difficulty > 19 ? 'text-warn-text' : 'text-ink-2'}>{est.feel}</span>
            </span>
          </div>
          <input
            id={id}
            className="range"
            type="range"
            min={12}
            max={22}
            value={p.difficulty}
            aria-valuetext={`难度 ${p.difficulty}，${est.time}`}
            onChange={(e) => onChange({ difficulty: e.target.valueAsNumber })}
          />
          <p className="mt-1 text-xs text-ink-3">难度每加 1，访客浏览器的计算量翻倍。以上为现代浏览器的估算值。</p>
        </div>
      )}
      <Field label="通行有效期（秒）" required error={errors.pow_ttl} hint={`通过验证后 ${Number.isInteger(p.ttl_sec) ? duration(p.ttl_sec) : '一段时间'}内不再要求验证。`}>
        <NumberInput min={60} value={p.ttl_sec} onValue={(ttl_sec) => onChange({ ttl_sec })} />
      </Field>
      <p className="text-xs text-ink-3">{p.mode === 'captcha' ? '访客需输入图中的答案，支持 HTTP 与 HTTPS。' : '访客需启用 JavaScript 与 Cookie，建议通过 HTTPS 访问。'}</p>
    </>
  )
}

const VIBE_FLAGS = [
  { key: 'block_debug_endpoints', label: '封禁调试与文档端点', hint: '/swagger、/openapi.json、/debug/pprof、/metrics、/actuator 等' },
  { key: 'block_source_maps', label: '封禁 SourceMap 与开发残留', hint: '*.js.map、/.cursor/、/.vscode/、docker-compose.yml、*.sql 等' },
  { key: 'block_graphql_introspect', label: '拦截 GraphQL Schema 内省', hint: '拦截 __schema 和 __type 内省请求，不影响正常业务查询。' },
] as const

const BOT_TONE: Record<AIBotAction, string> = {
  allow: 'bg-accent-soft text-accent-text',
  challenge: 'bg-warn-soft text-warn-text',
  block: 'bg-danger-soft text-danger-text',
}

const AI_BOT_GROUPS = [
  { key: 'search', label: '搜索收录', examples: 'OAI-SearchBot、Claude-SearchBot、PerplexityBot、Meta-WebIndexer、DuckAssistBot' },
  { key: 'training', label: '模型训练', examples: 'GPTBot、ClaudeBot、CCBot' },
  { key: 'user', label: '用户主动访问', examples: 'ChatGPT-User、Claude-User、Perplexity-User、Google-Agent、MistralAI-User' },
  { key: 'other', label: '其他自动采集', examples: 'Amazonbot、Diffbot、Scrapy' },
] as const

const TRAP_MODES: { value: TrapMode; label: string; hint: string }[] = [
  { value: 'off', label: '关闭', hint: '不检查陷阱路径。' },
  { value: 'observe', label: '仅记录', hint: '命中写入攻击日志，请求照常处理。建议先用几天，确认没有正常访问命中。' },
  { value: 'block', label: '拦截', hint: '命中返回 403，并计入自动封禁。' },
]

/** bans 表示命中后有自动封禁机制接手 */
export function TrapFields({ mode, paths, error, bans, protect, onMode, onPaths }: {
  mode: TrapMode
  paths: string
  error?: string
  bans: 'smart' | 'vibe' | null
  protect: boolean
  onMode: (mode: TrapMode) => void
  onPaths: (paths: string) => void
}) {
  return (
    <>
      <div className="space-y-2">
        <Segmented<TrapMode>
          full
          className="max-md:[&_button]:min-h-11"
          label="陷阱路径处理方式"
          value={mode}
          options={TRAP_MODES.map(({ value, label }) => ({ value, label }))}
          tone={(m) => (m === 'block' ? 'bg-danger-soft text-danger-text' : m === 'observe' ? 'bg-warn-soft text-warn-text' : 'bg-(--bg-selected) text-ink')}
          onChange={onMode}
        />
        <p className="text-xs text-ink-2">{TRAP_MODES.find((m) => m.value === mode)!.hint}</p>
      </div>
      {mode === 'block' && (
        !protect ? <p className="text-[13px] text-warn-text">站点未处于拦截模式，命中不会被拦截，也不会封禁来源。</p>
          : bans === 'smart' ? <p className="text-[13px] text-ink-2">智能封禁已启用。同一 IP 5 分钟内命中两次即临时封禁，首次 15 分钟。</p>
            : bans === 'vibe' ? <p className="text-[13px] text-warn-text">未启用智能封禁。命中按 Vibe 自动熔断的次数累计，达到阈值才封禁。</p>
              : <p className="text-[13px] text-warn-text">未启用智能封禁，命中只拦截当次请求。</p>
      )}
      {mode !== 'off' && (
        <div className="space-y-2">
          <Field label="陷阱路径" required error={error} hint="每行一条，不区分大小写。以 / 结尾时包含其下所有路径，否则只匹配该路径。请删除本站点真实使用的路径。">
            <textarea className="input num" rows={8} spellCheck={false} placeholder="/wp-login.php" value={paths} onChange={(e) => onPaths(e.target.value)} />
          </Field>
          <Button small className="max-md:min-h-11!" disabled={paths === DEFAULT_TRAP_PATHS.join('\n')} onClick={() => onPaths(DEFAULT_TRAP_PATHS.join('\n'))}>恢复默认清单</Button>
        </div>
      )}
      {mode === 'block' && <p className="text-xs leading-5 text-ink-2">从网页链接或嵌入内容带来的访问，以及自称搜索引擎的爬虫，只拦截、不计入封禁。</p>}
    </>
  )
}

export function VibeGuardFields({ value: v, onChange, errors }: {
  value: VibeGuardConfig
  onChange: (patch: Partial<VibeGuardConfig>) => void
  errors: Errors
}) {
  return (
    <>
      <ul className="divide-y divide-line">
        {VIBE_FLAGS.map(({ key, label, hint }) => (
          <li key={key} className="flex items-center justify-between gap-4 py-2.5">
            <span className="min-w-0">
              <span className="block text-sm">{label}</span>
              <span className="block text-xs wrap-anywhere text-ink-2">{hint}</span>
            </span>
            <Switch label={label} checked={v[key]} onChange={(on) => onChange({ [key]: on })} />
          </li>
        ))}
      </ul>
      <div>
        <div className="flex flex-wrap items-center justify-between gap-x-3">
          <h4 className="text-sm font-medium">AI 爬虫防护</h4>
          <Button small className="max-md:min-h-11!" onClick={() => onChange({ ai_bot_policies: { ...DEFAULT_AI_BOTS } })}>
            应用爬虫推荐值
          </Button>
        </div>
        <p className="mt-1 text-xs leading-5 text-ink-2">推荐允许搜索和用户主动访问，拦截模型训练，验证其他采集请求。</p>
        <ul className="divide-y divide-line">
          {AI_BOT_GROUPS.map(({ key, label, examples }) => (
            <li key={key} className="grid min-w-0 items-center gap-2 py-3 sm:grid-cols-[minmax(0,1fr)_13rem]">
              <div className="min-w-0">
                <p className="text-sm">{label}</p>
                <p className="text-xs wrap-anywhere text-ink-2">{examples}</p>
              </div>
              <Segmented<AIBotAction>
                full
                className="max-md:[&_button]:min-h-11"
                label={label}
                tone={(action) => BOT_TONE[action]}
                value={v.ai_bot_policies[key]}
                options={[
                  { value: 'allow', label: '允许' },
                  { value: 'challenge', label: '验证' },
                  { value: 'block', label: '拦截' },
                ]}
                onChange={(action) => onChange({ ai_bot_policies: { ...v.ai_bot_policies, [key]: action } })}
              />
            </li>
          ))}
        </ul>
        <p className="text-xs leading-5 text-ink-2">
          按 User-Agent 分类。允许后仍执行其他防护。读取 /robots.txt 免人机验证，直接拦截仍生效。
        </p>
        <div className="mt-3 flex items-center justify-between gap-4 border-t border-line pt-3">
          <div>
            <p className="text-sm">核验爬虫来源 IP</p>
            <p className="mt-1 text-xs leading-5 text-ink-2">
              对设为「允许」的搜索和用户访问核验来源，无法核实时要求人机验证。每 6 小时更新 OpenAI、Anthropic、Perplexity、Google、Mistral、Amazon 和 DuckDuckGo 官方地址段。Meta 按 RIPE 公布的网络（AS32934）匹配。Claude 连接器（MCP）和 GPT Actions 的出口地址也能通过核验。
            </p>
          </div>
          <Switch label="核验爬虫来源 IP" checked={v.verify_bot_ip} onChange={(verify_bot_ip) => onChange({ verify_bot_ip })} />
        </div>
        {v.verify_bot_ip && <p className="mt-1 text-xs text-warn-text">若使用 CDN 或反向代理，请先确认站点能正确获取真实客户端 IP。</p>}
      </div>
      <div className="flex items-center justify-between gap-4">
        <span>
          <span className="block text-sm">反 AI Agent 试探自动熔断</span>
          <span className="block text-xs text-ink-2">同一 IP 在统计窗口内触发次数达到阈值时，临时封禁该 IP。</span>
        </span>
        <Switch label="反 AI Agent 试探自动熔断" checked={v.adaptive_ban} onChange={(adaptive_ban) => onChange({ adaptive_ban })} />
      </div>
      {v.adaptive_ban && (
        <div className="grid gap-4 sm:grid-cols-3">
          {VIBE_LIMITS.map(({ key, label, min, max }) => (
            <Field key={key} label={label} required error={errors[key]} hint={`${min} – ${max}`}>
              <NumberInput min={min} max={max} value={v[key]} onValue={(n) => onChange({ [key]: n })} />
            </Field>
          ))}
        </div>
      )}
    </>
  )
}

type DLPFlag = Extract<keyof DLPConfig, `detect_${string}`>

/** type 与服务端预览返回的 matched_types 对应 */
export const DLP_FLAGS: { key: DLPFlag; type: string; label: string; hint: string }[] = [
  { key: 'detect_phone', type: 'phone', label: '手机号', hint: '138****5678' },
  { key: 'detect_id_card', type: 'id_card', label: '身份证号', hint: '110105********002X' },
  { key: 'detect_bank_card', type: 'bank_card', label: '银行卡号', hint: '4111 **** **** 1111' },
  { key: 'detect_email', type: 'email', label: '邮箱地址', hint: 'a***@example.com' },
  { key: 'detect_secrets', type: 'secret', label: '私钥、AI 与云服务密钥', hint: 'PEM 私钥、OpenAI / Anthropic / Gemini / Supabase / GitHub / Stripe / AWS 密钥' },
  { key: 'detect_stack_trace', type: 'stack_trace', label: '报错堆栈', hint: 'SQL 报错、Java 与 Python 堆栈' },
]

export function DlpFields({ value: d, onChange, saveLimit, disabled, paths, onPaths, pathsError, pathsAction }: {
  value: DLPConfig
  onChange: (patch: Partial<DLPConfig>) => void
  saveLimit?: (kb: number) => Promise<boolean>
  disabled?: boolean
  paths: string
  onPaths: (text: string) => void
  pathsError?: string
  pathsAction?: ReactNode
}) {
  // 策略卡片单独提交上限，站点编辑器则随外层表单一起保存。
  const [draft, setDraft] = useState<number | null>(null)
  const limit = draft ?? d.max_body_kb
  const valid = inRange(limit, 64, 10240)
  const strictLabel = '严格模式（超限或未知编码时直接阻断）'
  return (
    <>
      <div>
        <Legend>发现敏感信息时</Legend>
        <Segmented<DLPConfig['action']>
          full
          label="发现敏感信息时"
          value={d.action}
          disabled={disabled}
          options={[
            { value: 'mask', label: '脱敏后返回' },
            { value: 'block', label: '阻断响应' },
          ]}
          onChange={(action) => onChange({ action })}
        />
        <p className="mt-1 text-xs text-ink-3">{d.action === 'mask' ? '用星号替换敏感内容，页面其余部分照常返回。' : '整个响应替换为 403，访客看不到页面内容。'}</p>
      </div>
      <div className="flex items-center justify-between gap-4">
        <span>
          <span className="block text-sm">仅检测 4xx / 5xx 异常响应</span>
          <span className="block text-xs text-ink-2">推荐用于 New API 等会合法返回 Key 的站点。正常 200 响应不扫描，避免误伤，仅在报错时检测密钥、堆栈等敏感内容。</span>
        </span>
        <Switch label="仅检测 4xx / 5xx 异常响应" checked={d.errors_only} disabled={disabled} onChange={(errors_only) => onChange({ errors_only })} />
      </div>
      <div className="space-y-3 rounded-control border border-line p-3">
        <div className="flex items-center justify-between gap-3">
          <div>
            <p className="text-sm">{strictLabel}</p>
            <p className="mt-1 text-xs text-ink-2">响应体超限、编码不支持或解压失败时，开启后返回 403，关闭时放行原始响应。</p>
          </div>
          <Switch label={strictLabel} checked={d.strict_mode} disabled={disabled} onChange={(strict_mode) => onChange({ strict_mode })} />
        </div>
        <Field label="响应体检测上限（KiB）" hint="64–10240 KiB，默认 2048 KiB。" error={valid ? undefined : '请填写 64 到 10240 的整数'}>
          <NumberInput
            min={64}
            max={10240}
            disabled={disabled}
            value={limit}
            onValue={setDraft}
            onBlur={() => {
              if (saveLimit) return
              if (valid && limit !== d.max_body_kb) onChange({ max_body_kb: limit })
              setDraft(null)
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !saveLimit) {
                e.preventDefault()
                if (valid) e.currentTarget.blur()
              }
            }}
          />
        </Field>
        {saveLimit && limit !== d.max_body_kb && (
          <div className="flex gap-2">
            <Button small variant="primary" disabled={disabled || !valid} onClick={async () => {
              if (await saveLimit(limit)) setDraft(null)
            }}>保存检测上限</Button>
            <Button small disabled={disabled} onClick={() => setDraft(null)}>取消</Button>
          </div>
        )}
      </div>
      <div className="space-y-2">
        <Field label="排除路径前缀" error={pathsError} hint="每行一个或用逗号分隔，以 / 开头。匹配前缀的响应不扫描。">
          <textarea className="input num" rows={2} disabled={disabled} spellCheck={false} placeholder="/api/token, /api/channel" value={paths} onChange={(e) => onPaths(e.target.value)} />
        </Field>
        {pathsAction}
      </div>
      <fieldset disabled={disabled} className="@container min-w-0">
        <legend className="mb-1.5 text-[13px] font-medium text-ink-2">检测内容</legend>
        <div className="grid gap-1.5 @min-[21rem]:grid-cols-2">
          {DLP_FLAGS.map((o) => (
            <label
              key={o.key}
              className={cx(
                'flex min-h-11 cursor-pointer items-start gap-2.5 rounded-control border px-3 py-2',
                d[o.key] ? 'border-accent/50 bg-accent-soft' : 'border-line-strong',
              )}
            >
              <input type="checkbox" className="mt-1 size-4 accent-(--accent-primary)" checked={d[o.key]} onChange={(e) => onChange({ [o.key]: e.target.checked })} />
              <span className="min-w-0">
                <span className="block text-sm">{o.label}</span>
                <span className="block text-xs text-ink-2">{o.hint}</span>
              </span>
            </label>
          ))}
        </div>
        {!DLP_FLAGS.some((o) => d[o.key]) && <p className="mt-1.5 text-[13px] text-warn-text">没有选择检测内容，防泄漏不会生效。</p>}
      </fieldset>
    </>
  )
}

export function CrsFields({ value: c, onChange, errors }: { value: CRSOverride; onChange: (patch: Partial<CRSOverride>) => void; errors: Errors }) {
  const q = useQuery<CorazaGroups>('/rules/coraza/groups')
  return (
    <>
      <div>
        <Legend>偏执等级</Legend>
        <Segmented
          full
          label="偏执等级"
          value={String(c.paranoia_level)}
          options={CRS_LEVELS.map((l, i) => ({ value: String(i + 1), label: `${i + 1} ${l.name}` }))}
          onChange={(v) => onChange({ paranoia_level: Number(v) })}
        />
        <p className="mt-1 text-xs text-ink-3">
          {CRS_LEVELS[c.paranoia_level - 1]?.text}
          {q.data && `全局为 ${q.data.paranoia_level} 级。`}
        </p>
      </div>
      <Field
        label="异常评分阈值"
        required
        error={errors.crs_threshold}
        hint={`请求累计评分达到该值时处置，数值越小越严格。${q.data ? `全局为 ${q.data.anomaly_threshold}。` : ''}`}
      >
        <NumberInput min={1} max={1000} value={c.anomaly_threshold} onValue={(anomaly_threshold) => onChange({ anomaly_threshold })} />
      </Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="请求体总上限（KiB）" error={errors.crs_body} hint="0 沿用默认 1024 KiB，最高 65536 KiB。">
          <NumberInput min={0} max={65536} value={c.body_limit_kib ?? 0} onValue={(body_limit_kib) => onChange({ body_limit_kib })} />
        </Field>
        <Field label="非文件上限（KiB）" error={errors.crs_non_file} hint="包括 JSON、表单字段和多段边界。0 使用 128 KiB 或更小的总上限。">
          <NumberInput min={0} max={65536} value={c.non_file_limit_kib ?? 0} onValue={(non_file_limit_kib) => onChange({ non_file_limit_kib })} />
        </Field>
      </div>
      <p className="text-xs leading-5 text-ink-2">
        代理和上传防护的大小限制仍然生效。允许 64 MiB JSON 时，两项均填 65536，网关请求体上限填 67108864 字节。大请求会增加内存和临时磁盘用量。
      </p>
      <fieldset>
        <legend className="mb-1.5 text-[13px] font-medium text-ink-2">检测分类</legend>
        <p className="mb-2 text-xs text-ink-3">取消勾选后，本站点不再检测该类攻击。全局已关闭的分类需在攻击防护中开启。</p>
        {q.loading && !q.data && <Skeleton className="h-24" />}
        {q.error && !q.data && <p className="text-[13px] text-danger-text">读取分类失败：{q.error}</p>}
        <div className="grid gap-x-4 sm:grid-cols-2">
          {(q.data?.groups ?? []).map((g) => (
            <label key={g.id} className={cx('flex min-h-9 items-center gap-2.5 text-[13px] max-md:min-h-11', !g.enabled && 'text-ink-3')}>
              <input
                type="checkbox"
                className="size-4 shrink-0 accent-(--accent-primary)"
                checked={g.enabled && !c.disabled_groups.includes(g.id)}
                disabled={!g.enabled}
                onChange={(e) => onChange({ disabled_groups: e.target.checked ? c.disabled_groups.filter((x) => x !== g.id) : [...c.disabled_groups, g.id] })}
              />
              <span className="min-w-0 truncate" title={g.name}>
                {g.name}
              </span>
              {!g.enabled && <span className="ml-auto shrink-0 text-xs">全局已关闭</span>}
            </label>
          ))}
        </div>
      </fieldset>
    </>
  )
}

interface GatewayProps {
  value: GatewayDraft
  errors: Errors
  onChange: (patch: Partial<GatewayDraft>) => void
}

export function ProtocolFields({ tls, value: g, errors, onChange }: GatewayProps & { tls: boolean }) {
  return (
    <section aria-label="跳转与可选企业协议" className="divide-y divide-line rounded-card border border-line bg-(--bg-input) px-5">
      <div className="space-y-3 py-4">
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-sm font-semibold">强制 HTTP → HTTPS 跳转</h3>
          <Switch label="强制 HTTP → HTTPS 跳转" checked={g.force_https} onChange={(force_https) => onChange({ force_https })} />
        </div>
        {g.force_https && (
          <Field label="HTTPS 目标端口" error={errors.https_port} hint="请确认该端口已提供 HTTPS 服务。">
            <NumberInput min={1} max={65535} value={g.https_port} onValue={(https_port) => onChange({ https_port })} />
          </Field>
        )}
      </div>
      <div className="space-y-3 py-4">
        <h3 className="text-sm font-semibold">可选企业协议</h3>
        <div className="flex items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            启用 HTTP/3 (QUIC) <Badge>可选 · 需 HTTPS</Badge>
          </div>
          <Switch label="启用 HTTP/3 (QUIC)" disabled={!tls} checked={tls && g.http3_enabled} onChange={(http3_enabled) => onChange({ http3_enabled })} />
        </div>
        <div className="flex items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            WebSocket / gRPC 深度检测 <Badge>可选</Badge>
          </div>
          <Switch label="WebSocket / gRPC 深度检测" checked={g.ws_grpc_inspect} onChange={(ws_grpc_inspect) => onChange({ ws_grpc_inspect })} />
        </div>
      </div>
    </section>
  )
}

function GatewaySection({
  icon: Icon,
  title,
  hint,
  enabled,
  toggle,
  children,
}: {
  icon: LucideIcon
  title: string
  hint: string
  enabled: boolean
  toggle: (enabled: boolean) => void
  children: ReactNode
}) {
  return (
    <section className="py-4">
      <div className="flex items-center gap-3">
        <Icon size={17} className="shrink-0 text-ink-2" aria-hidden />
        <div className="min-w-0 flex-1">
          <h3 className="text-sm font-semibold">{title}</h3>
          <p className="text-xs text-ink-2">{hint}</p>
        </div>
        <Switch label={`启用${title}`} checked={enabled} onChange={toggle} />
      </div>
      {enabled && <div className="mt-4 space-y-4">{children}</div>}
    </section>
  )
}

const REFERRER_POLICIES = [
  'no-referrer',
  'no-referrer-when-downgrade',
  'origin',
  'origin-when-cross-origin',
  'same-origin',
  'strict-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
]

export function GatewayFields({ value, errors, onChange }: GatewayProps) {
  const { auth_gate: a, hotlink: h, security_headers: s, upload_guard: u } = value
  const gate = (patch: Partial<typeof a>) => onChange({ auth_gate: { ...a, ...patch } })
  const hotlink = (patch: Partial<typeof h>) => onChange({ hotlink: { ...h, ...patch } })
  const headers = (patch: Partial<typeof s>) => onChange({ security_headers: { ...s, ...patch } })
  const upload = (patch: Partial<typeof u>) => onChange({ upload_guard: { ...u, ...patch } })
  return (
    <div className="divide-y divide-line rounded-card border border-line bg-(--bg-input) px-5">
      <GatewaySection icon={KeyRound} title="站点前置认证门" hint="访客登录后才能访问受保护的路径。" enabled={a.enabled} toggle={(enabled) => gate({ enabled })}>
        <Field label="登录页标题">
          <input className="input" value={a.title} onChange={(e) => gate({ title: e.target.value })} />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="认证用户名" required error={errors.gate_username}>
            <input className="input" autoComplete="off" value={a.username} onChange={(e) => gate({ username: e.target.value })} />
          </Field>
          <Field label="认证密码" required={!a.password_set} error={errors.gate_password} hint={a.password_set && <Badge>已设置密码</Badge>}>
            <input
              className="input"
              type="password"
              autoComplete="new-password"
              placeholder={a.password_set ? '留空保留原密码' : '设置访客密码'}
              value={a.password}
              onChange={(e) => gate({ password: e.target.value })}
            />
          </Field>
          <Field label="登录有效期（秒）" required error={errors.gate_ttl}>
            <NumberInput min={1} value={a.ttl_sec} onValue={(ttl_sec) => gate({ ttl_sec })} />
          </Field>
          <Field label="免认证路径" hint="每行一个，以 / 开头。" error={errors.gate_paths}>
            <textarea className="input num" rows={2} spellCheck={false} placeholder="/health" value={a.exclude_paths} onChange={(e) => gate({ exclude_paths: e.target.value })} />
          </Field>
        </div>
      </GatewaySection>
      <GatewaySection icon={Link2Off} title="防盗链" hint="根据 Referer 限制外站引用指定资源。" enabled={h.enabled} toggle={(enabled) => hotlink({ enabled })}>
        <Field label="允许的来源域名" hint="每行一个域名，无需填写协议和路径。">
          <textarea
            className="input num"
            rows={2}
            spellCheck={false}
            placeholder="cdn.example.com"
            value={h.allowed_domains}
            onChange={(e) => hotlink({ allowed_domains: e.target.value })}
          />
        </Field>
        <Field label="受保护的扩展名" hint="多个扩展名用逗号分隔。">
          <input className="input num" value={h.extensions} onChange={(e) => hotlink({ extensions: e.target.value })} />
        </Field>
        <Switch showLabel label="允许空 Referer" checked={h.allow_empty_referer} onChange={(allow_empty_referer) => hotlink({ allow_empty_referer })} />
      </GatewaySection>
      <GatewaySection icon={ShieldCheck} title="安全响应头" hint="为浏览器指定连接、嵌入和内容加载策略。" enabled={s.enabled} toggle={(enabled) => headers({ enabled })}>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <Switch showLabel label="HSTS" checked={s.hsts} onChange={(hsts) => headers({ hsts })} />
          <Switch showLabel label="X-Content-Type-Options: nosniff" checked={s.x_content_type_nosniff} onChange={(x_content_type_nosniff) => headers({ x_content_type_nosniff })} />
        </div>
        <div className="grid gap-4 sm:grid-cols-[2fr_3fr]">
          <Field label="X-Frame-Options">
            <Select value={s.x_frame_options} onValue={(choice) => headers({ x_frame_options: choice as typeof s.x_frame_options })}>
              <option>SAMEORIGIN</option>
              <option>DENY</option>
              <option value="">关闭</option>
            </Select>
          </Field>
          <Field label="Referrer-Policy" className="min-w-0">
            <Select value={s.referrer_policy} onValue={(choice) => headers({ referrer_policy: choice })}>
              <option value="">关闭</option>
              {REFERRER_POLICIES.map((policy) => (
                <option key={policy}>{policy}</option>
              ))}
            </Select>
          </Field>
        </div>
        <Field label="Content-Security-Policy（CSP，选填）">
          <input className="input num" spellCheck={false} placeholder="default-src 'self'" value={s.csp} onChange={(e) => headers({ csp: e.target.value })} />
        </Field>
      </GatewaySection>
      <GatewaySection icon={FileUp} title="文件上传防护" hint="限制上传请求大小和文件类型。" enabled={u.enabled} toggle={(enabled) => upload({ enabled })}>
        <Field label="请求体上限（MB）" required error={errors.upload_size}>
          <NumberInput min={1} value={u.max_body_mb} onValue={(max_body_mb) => upload({ max_body_mb })} />
        </Field>
        <Field label="禁止的扩展名" hint="多个扩展名用逗号分隔。">
          <input className="input num" value={u.blocked_extensions} onChange={(e) => upload({ blocked_extensions: e.target.value })} />
        </Field>
        <Field label="允许的扩展名" hint="留空则不限定允许列表。">
          <input className="input num" placeholder=".png, .pdf" value={u.allowed_extensions} onChange={(e) => upload({ allowed_extensions: e.target.value })} />
        </Field>
      </GatewaySection>
    </div>
  )
}
