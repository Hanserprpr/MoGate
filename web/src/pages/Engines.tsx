import { BrainCircuit, ExternalLink, KeyRound, SearchX, ShieldCheck, Terminal, Users } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { confirmAction } from '../components/Feedback'
import { reportLabel } from '../lib/nodeReport'
import { Select } from '../components/Select'
import { SaveBar } from '../components/SaveBar'
import { Async, Badge, Button, CopyButton, cx, Empty, Field, NumberInput, Pagination, Panel, Segmented, Skeleton, SkeletonRows, Switch, tone } from '../components/ui'
import { useAccess } from '../lib/access'
import { api, qs } from '../lib/api'
import { engineStatus, type EngineMap } from '../lib/engines'
import { collect, inRange, validHttpUrl } from '../lib/form'
import { dateTime, dec2, int } from '../lib/format'
import { useAction, useForm, useQuery } from '../lib/hooks'
import { attackLabel, ENGINE_KEYS, engineMeta } from '../lib/meta'
import type { CrowdSecConfig, Decision, EngineKey, EngineStatus, OpenAppSecConfig, SemanticConfig } from '../lib/types'
import { Countdown } from './policies/IPTab'

const DESCRIPTIONS: Record<EngineKey, string> = {
  coraza: '按 OWASP CRS 规则检查请求内容。',
  semantic: '使用纯 Go AST 分析请求，可独立运行或与 Coraza 协同。',
  crowdsec: '按 CrowdSec 决策封禁 IP 或发起人机验证。',
  openappsec: '汇总外部 Agent 的机器学习检测告警。',
  cc: '按路径限制单个 IP 的访问频率。',
}

export default function Engines() {
  const q = useQuery<EngineMap>('/engines', { interval: 15_000 })
  return (
    <div className="module-stack">
      <Async
        q={q}
        skeleton={
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
              {ENGINE_KEYS.map((k) => (
                <Skeleton key={k} className="h-56" />
              ))}
            </div>
            <Skeleton className="h-96" />
          </div>
        }
      >
        {(d) => (
          <>
            {d.semantic?.config ? (
              <CoreEngines key={String(d.semantic.enabled)} engines={d} config={d.semantic.config as SemanticConfig} reload={q.reload} />
            ) : (
              <EngineGrid engines={d} />
            )}
            {d.crowdsec && <CrowdSecPanel e={d.crowdsec} onSaved={q.reload} />}
            {d.openappsec && <OpenAppSecPanel config={d.openappsec.config as OpenAppSecConfig} onSaved={q.reload} />}
          </>
        )}
      </Async>
    </div>
  )
}

const MODES = [
  { dual: true, title: '双引擎协同模式', tag: '默认推荐', icon: ShieldCheck,
    detail: 'Coraza OWASP CRS 扩大检测覆盖，墨关 AST 语义复核可减少误报。',
    spec: '约 80 MiB · 适合 2C4G' },
  { dual: false, title: '极速纯语义模式', tag: '超轻量', icon: BrainCircuit,
    detail: '仅运行墨关自研纯 Go AST 引擎，停用常规 CRS 规则编译。',
    spec: '约 25–30 MiB · 适合 1C1G / 2C2G · 吞吐目标为双引擎的 2 倍' },
] as const

function CoreEngines({ engines, config, reload }: { engines: EngineMap; config: SemanticConfig; reload: () => Promise<void> }) {
  const { readOnly } = useAccess()
  const { pending, run } = useAction()
  const { coraza, semantic } = engines
  const form = useForm<SemanticConfig>({ ...config, threshold: config.threshold ?? 60 }, () => ({}))
  const locked = readOnly || !!pending || form.pending || form.dirty
  const switchMode = (dual: boolean) => {
    if (!coraza || locked) return
    const mode = dual ? '双引擎协同模式' : '极速纯语义模式'
    void run(mode, async () => {
      try {
        if (!config.enabled) await api.saveSemantic({ ...config, enabled: true })
        if (coraza.enabled !== dual) await api.put('/rules/coraza/settings', { enabled: dual })
      } finally {
        // The first save can succeed even if the second fails.
        await reload()
      }
    }, `已切换至${mode}`)
  }

  return (
    <>
      {coraza && semantic && (
        <section className="card space-y-3 p-5" aria-label="核心检测模式">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-semibold">核心检测模式</h2>
            {!semantic.enabled && <Badge tone="neutral">仅 Coraza</Badge>}
            <span role="status" className="text-xs text-ink-2">
              {pending ? '正在切换…' : form.dirty ? '请先保存或放弃语义配置修改' : '内存与吞吐为估算值，实际表现取决于流量和配置。'}
            </span>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {MODES.map(({ dual, title, tag, icon: Icon, detail, spec }) => {
              const active = semantic.enabled && coraza.enabled === dual
              return (
                <button
                  key={title}
                  type="button"
                  aria-pressed={active}
                  disabled={locked || active}
                  onClick={() => switchMode(dual)}
                  className={cx('flex items-start gap-3 rounded-control border p-4 text-left transition-colors enabled:hover:border-accent-text focus-visible:outline-2 focus-visible:outline-accent-text',
                    active ? 'border-accent-text bg-accent-soft' : 'border-line-strong')}
                >
                  <Icon size={18} className="mt-0.5 shrink-0 text-accent-text" aria-hidden />
                  <span className="flex flex-1 flex-col gap-1.5">
                    <span className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                      {title}<span className="text-xs font-medium text-ink-2">{tag}</span>
                      {active && <span className="ml-auto text-xs text-accent-text">当前模式</span>}
                    </span>
                    <span className="text-[13px] text-ink-2">{detail}</span>
                    <span className="num text-xs font-medium">{spec}</span>
                  </span>
                </button>
              )
            })}
          </div>
          {config.mode === 'observe' && <p className="text-xs text-warn-text">语义引擎处于观察模式，切换至纯语义模式后，语义命中只记录、不拦截。</p>}
        </section>
      )}
      <EngineGrid engines={engines}>
        {coraza && (
          <span title={!semantic?.enabled ? '请先启用墨关语义引擎，再关闭 Coraza' : undefined}>
            <Switch label="启用 Coraza" checked={coraza.enabled} disabled={locked || !semantic?.enabled} onChange={switchMode} />
          </span>
        )}
      </EngineGrid>
      <SemanticPanel form={form} locked={!!pending} corazaEnabled={!!coraza?.enabled} onSaved={reload} />
    </>
  )
}

function EngineGrid({ engines, children }: { engines: EngineMap; children?: ReactNode }) {
  return (
    <div role="group" aria-label="引擎运行状态" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
      {ENGINE_KEYS.map((k) => (
        <EngineCard key={k} id={k} e={engines[k]}>{k === 'coraza' && children}</EngineCard>
      ))}
    </div>
  )
}

function EngineCard({ id, e, children }: { id: EngineKey; e: EngineStatus | undefined; children?: ReactNode }) {
  const m = engineMeta(id)
  const s = engineStatus(e)
  const memory = e?.memory_mb ?? 0
  const metrics: [string, string, string?][] = [
    ['平均延迟', `${dec2(e?.avg_latency_ms)} ms`],
    ['内存估算', memory < 0.1 ? '<0.1 MB' : `${dec2(memory)} MB`, '按配置数据量估算，不含规则引擎运行时占用。进程总内存见系统设置。'],
    ['版本', e?.version.replace('Coraza v', 'v').replace('OWASP CRS', 'CRS') || '—'],
  ]
  const configurable = id === 'semantic' || id === 'crowdsec' || id === 'openappsec'
  return (
    <section className="card flex flex-col gap-3 p-5" style={tone(m.color)}>
      <header className="flex items-start gap-3">
        <span className="tile">
          <m.icon size={18} aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h2 className="font-semibold">{m.label}</h2>
          <span className="mt-0.5 inline-block">
            <Badge tone={s.tone}>
              <span className={cx('size-1.5 rounded-full', s.tone === 'accent' && 'animate-pulse-dot')} style={{ background: `var(${s.dot})` }} aria-hidden />
              {!!e?.nodes?.length && '主控 · '}{s.label}
            </Badge>
          </span>
        </div>
        {children}
      </header>
      {!!e?.nodes?.length && (
        <ul className="space-y-1 text-xs text-ink-2" aria-label="节点运行状态">
          {e.nodes.map(n => (
            <li key={n.id} className="flex flex-wrap justify-between gap-x-2">
              <span className="break-all">{n.name || n.id}</span>
              <span className={n.state !== 'ready' || n.status === 'degraded' ? 'text-warn-text' : ''}>
                {n.state !== 'ready' ? reportLabel(n.state) : n.status === 'degraded' ? '连接异常' : engineStatus({ ...e, status: n.status ?? '', enabled: n.status !== 'disabled' }).label}
                {n.rule_count != null && ` · ${int(n.rule_count)} 条规则`}
                {!!n.feedback_lost && ` · 回传丢失 ${int(n.feedback_lost)} 条`}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="text-[13px] text-ink-2">{DESCRIPTIONS[id]}</p>
      {s.note && <p className="text-xs text-ink-2">{s.note}</p>}
      <p className="flex items-baseline gap-2">
        <span className="num text-3xl leading-tight font-semibold">{e ? int(e.hits_24h) : '—'}</span>
        <span className="text-xs text-ink-2">24h 命中</span>
      </p>
      <dl className="mt-auto space-y-1 border-t border-line pt-3">
        {metrics.map(([label, value, title]) => (
          <div key={label} title={title} className="flex items-baseline justify-between gap-3">
            <dt className="shrink-0 text-xs text-ink-2">{label}</dt>
            <dd className="num text-right text-[13px] font-medium wrap-anywhere">{e ? value : '—'}</dd>
          </div>
        ))}
      </dl>
      {configurable ? (
        <a href={`#${id}`} className="text-[13px] text-accent-text underline underline-offset-2">
          配置 {m.short}
        </a>
      ) : (
        <Link to={`/policies?tab=${id}`} className="text-[13px] text-accent-text underline underline-offset-2">
          管理{id === 'cc' ? '限流规则' : '检测规则'}
        </Link>
      )}
    </section>
  )
}

const ANALYZERS = [
  ['sqli', 'SQL 注入词法分析'],
  ['xss', 'HTML/JS XSS 状态机'],
  ['cmdi', 'Shell 命令注入分析'],
] as const

function SemanticPanel({ form, locked, corazaEnabled, onSaved }: {
  form: ReturnType<typeof useForm<SemanticConfig>>
  locked: boolean
  corazaEnabled: boolean
  onSaved: () => void
}) {
  const { admin } = useAccess()
  const m = engineMeta('semantic')
  const { f, set } = form
  return (
    <div id="semantic" className="scroll-mt-18">
      <Panel title={m.label} icon={m.icon} color={m.color} actions={<Badge tone="cyber">内置 · 纯 Go</Badge>}>
        <form
          ref={form.ref}
          onSubmit={async (e) => {
            e.preventDefault()
            if (await form.submit(api.saveSemantic, '墨关语义引擎配置已保存')) onSaved()
          }}
        >
          <fieldset disabled={!admin || form.pending || locked} className="min-w-0 space-y-4">
            <Switch showLabel label="启用墨关语义引擎" disabled={!corazaEnabled && f.enabled} checked={f.enabled} onChange={(enabled) => set({ enabled })} />
            <div className="grid gap-5 lg:grid-cols-2 lg:gap-8">
              <div className="space-y-4">
                <div>
                  <p className="mb-1 text-[13px] font-medium text-ink-2">处置模式</p>
                  <Segmented<SemanticConfig['mode']>
                    full
                    label="处置模式"
                    value={f.mode}
                    options={[
                      { value: 'block', label: '拦截模式' },
                      { value: 'observe', label: '观察模式' },
                    ]}
                    tone={(mode) => (mode === 'block' ? 'bg-accent-soft text-accent-text' : 'bg-warn-soft text-warn-text')}
                    onChange={(mode) => set({ mode })}
                  />
                  <p className="mt-1 text-xs text-ink-3">
                    {f.mode === 'block' ? '语义置信分达到阈值时拦截请求。' : '仅记录语义命中，其他引擎仍按各自策略处置。'}
                  </p>
                </div>
                <div>
                  <div className="flex items-baseline justify-between text-[13px]">
                    <label htmlFor="semantic-threshold" className="font-medium text-ink-2">判定阈值</label>
                    <output htmlFor="semantic-threshold" className="num text-base font-semibold">{f.threshold}%</output>
                  </div>
                  <input
                    id="semantic-threshold"
                    type="range"
                    className="range"
                    min={30}
                    max={95}
                    value={f.threshold}
                    aria-valuetext={`${f.threshold}%`}
                    onChange={(e) => set({ threshold: e.target.valueAsNumber })}
                  />
                  <p className="text-xs text-ink-3">可调范围 30%–95%，默认 60%。阈值越高，判定越严格，误报越少。</p>
                </div>
              </div>
              <div className="divide-y divide-line">
                {ANALYZERS.map(([key, label]) => (
                  <div key={key} className="flex items-center justify-between gap-4 py-2.5 first:pt-0 text-sm">
                    {label}
                    <Switch label={label} checked={f[key]} onChange={(on) => set({ [key]: on })} />
                  </div>
                ))}
                <div className="pt-2.5">
                  <div className="flex items-center justify-between gap-4 text-sm">
                    Coraza 误报语义复核
                    <Switch label="Coraza 误报语义复核" checked={f.verify_coraza_fp} onChange={(verify_coraza_fp) => set({ verify_coraza_fp })} />
                  </div>
                  <p className="mt-1 text-xs text-ink-3">对易误报的 CRS 规则（942100、932236、931130、941320）命中进行语义复核，真实攻击仍会被拦截。</p>
                </div>
              </div>
            </div>
            <SaveBar form={form} label="保存墨关语义配置" />
          </fieldset>
        </form>
      </Panel>
    </div>
  )
}

function CrowdSecPanel({ e: engine, onSaved }: { e: EngineStatus; onSaved: () => void }) {
  const { admin } = useAccess()
  if (engine.fleet_managed) {
    return (
      <Panel title="CrowdSec 联动" icon={Users} color="--engine-crowdsec" bodyClass="">
        <p id="crowdsec" className="scroll-mt-30 border-b border-line p-5 text-sm text-ink-2">
          本节点通过 Fleet 同步决策。请在主控配置 CrowdSec 和管理封禁。
        </p>
        <Decisions engine={engine} />
      </Panel>
    )
  }
  return <CrowdSecSettings engine={engine} onSaved={onSaved} admin={admin} />
}

function CrowdSecSettings({ engine, onSaved, admin }: { engine: EngineStatus; onSaved: () => void; admin: boolean }) {
  const config = engine.config as CrowdSecConfig
  const form = useForm<CrowdSecConfig>({ ...config, api_key: '' }, (f) =>
    collect({
      lapi_url: !validHttpUrl(f.lapi_url.trim()) && '请填写完整地址，例如 http://127.0.0.1:8080',
      poll_interval_sec: !inRange(f.poll_interval_sec, 1, 86400) && '请填写 1 到 86400 的整数',
      log_file_path: f.log_feedback_enabled && !f.log_file_path.trim() && '开启日志回传时需要填写文件路径',
    }),
  )
  const { f, set, errors: err } = form
  const save = async (v: CrowdSecConfig) => {
    const { api_key, ...rest } = v
    // 密钥不回显；留空时不提交，避免清掉已保存的值
    await api.put('/engines/crowdsec', { ...rest, lapi_url: v.lapi_url.trim(), log_file_path: v.log_file_path.trim(), ...(api_key.trim() ? { api_key: api_key.trim() } : {}) })
  }
  return (
    <Panel title="CrowdSec 联动" icon={Users} color="--engine-crowdsec" className="scroll-mt-18" bodyClass="">
      <QuickCommand id="crowdsec" command="sudo mogate-ctl crowdsec enable">
        集群只需在主控运行。子节点通过 Fleet 同步决策，无需安装 CrowdSec。请为要防护的站点开启 CrowdSec。
      </QuickCommand>
      <div className="grid xl:grid-cols-[24rem_minmax(0,1fr)]">
        <form
          ref={form.ref}
          noValidate
          className="min-w-0 border-line p-5 max-xl:border-b xl:border-r"
          onSubmit={async (e) => {
            e.preventDefault()
            if (!(await form.submit(save, 'CrowdSec 配置已保存'))) return
            form.reset({ ...f, api_key: '' })
            onSaved()
          }}
        >
          <fieldset disabled={!admin} className="min-w-0 space-y-4">
            <Switch showLabel label="启用 CrowdSec 联动" checked={f.enabled} onChange={(enabled) => set({ enabled })} />
            <Field label="LAPI 地址" required error={err.lapi_url}>
              <input className="input num" type="url" spellCheck={false} value={f.lapi_url} onChange={(e) => set({ lapi_url: e.target.value })} />
            </Field>
            <Field
              label="API Key"
              hint={
                <>
                  留空则保持不变。在 CrowdSec 主机运行 <code className="num text-ink-2">cscli bouncers add mogate</code> 获取。
                </>
              }
            >
              <input className="input num" type="password" autoComplete="off" spellCheck={false} value={f.api_key} onChange={(e) => set({ api_key: e.target.value })} />
            </Field>
            <Field label="轮询间隔（秒）" required error={err.poll_interval_sec}>
              <NumberInput min={1} max={86400} value={f.poll_interval_sec} onValue={(poll_interval_sec) => set({ poll_interval_sec })} />
            </Field>
            <div className="space-y-3 border-t border-line pt-4">
              <Switch showLabel label="回传攻击日志" checked={f.log_feedback_enabled} onChange={(log_feedback_enabled) => set({ log_feedback_enabled })} />
              <p className="text-xs text-ink-3">将本机和子节点上报的 Coraza、CC 和 open-appsec 攻击事件写入本机日志，供 CrowdSec 分析。</p>
              {!!engine.feedback_lost && (
                <p className="text-[13px] text-danger-text">
                  有 <span className="num">{int(engine.feedback_lost)}</span> 条事件未能写入，请检查文件路径和写入权限。
                </p>
              )}
              {f.log_feedback_enabled && (
                <Field label="日志文件路径" required error={err.log_file_path}>
                  <input className="input num" spellCheck={false} value={f.log_file_path} onChange={(e) => set({ log_file_path: e.target.value })} />
                </Field>
              )}
            </div>
            <SaveBar form={form} label="保存 CrowdSec 配置" />
          </fieldset>
        </form>
        <Decisions engine={engine} />
      </div>
    </Panel>
  )
}

/** 面板顶部的一键开启命令，同时作为引擎卡片的跳转目标 */
function QuickCommand({ id, command, children }: { id: string; command: string; children: ReactNode }) {
  return (
    <section id={id} aria-label="一键开启命令" className="scroll-mt-30 space-y-2 border-b border-line p-5">
      <h3 className="flex items-center gap-2 text-sm font-semibold">
        <Terminal size={15} className="text-accent-text" aria-hidden />
        傻瓜式一键开启命令
      </h3>
      <div className="flex items-center gap-2 rounded-control border border-line-strong bg-code py-1.5 pr-1.5 pl-3">
        <span className="num text-[13px] text-ink-3 select-none" aria-hidden>
          $
        </span>
        <code className="num min-w-0 flex-1 text-[13px] [overflow-wrap:anywhere]">{command}</code>
        <CopyButton text={command} what="一键开启命令" label="复制命令" />
      </div>
      <p className="text-xs text-ink-2">{id === 'openappsec' && '在 WAF 主机上运行。'}{children}</p>
    </section>
  )
}

type OriginFilter = 'all' | 'community' | 'local'
/** CAPI 与订阅列表来自社区，其余（crowdsec、cscli 等）为本机产生 */
const isCommunity = (origin: string) => /^(community|capi|lists)/i.test(origin)

/** Go 时长，如 3h59m12.5s；无法识别时返回 null */
function parseGoDuration(v: string): number | null {
  const unit: Record<string, number> = { h: 3600, m: 60, s: 1, ms: 0.001 }
  let total = 0
  const rest = v.replace(/(\d+(?:\.\d+)?)(ms|h|m|s)/g, (_, n, u) => {
    total += Number(n) * unit[u]
    return ''
  })
  return v && !rest ? total : null
}

const DECISION_TYPES: Record<string, string> = { ban: '封禁', captcha: '挑战' }

function Decisions({ engine }: { engine: EngineStatus }) {
  const { admin } = useAccess()
  const [node, setNode] = useState('')
  const [page, setPage] = useState(1)
  const remote = engine.nodes?.find(n => n.id === node)
  const query = node ? qs({ node_id: node, offset: (page - 1) * 100 }) : ''
  const q = useQuery<{ items?: Decision[] | null; total?: number; remote?: { state: string } }>(
    '/engines/crowdsec/decisions' + query, { interval: node ? 3000 : 15_000, resetOnChange: true },
  )
  const state = q.data?.remote?.state
  const lastSync = node ? remote?.last_sync : engine.last_sync
  const { pending, run } = useAction()
  const [origin, setOrigin] = useState<OriginFilter>('all')
  const all = q.data?.items ?? []
  const rows = all.filter((d) => origin === 'all' || (origin === 'community') === isCommunity(d.origin))

  const unban = async (d: Decision) => {
    const ok = await confirmAction({
      title: `解封 ${d.value}？`,
      body: `将移除这条${isCommunity(d.origin) ? '社区' : '本地'}决策（${d.scenario || '未注明场景'}），已连接的子节点将在同步后移除这条决策。`,
      action: '解封地址',
      danger: true,
    })
    if (ok && (await run(d.id, () => api.del(`/engines/crowdsec/decisions/${encodeURIComponent(d.id)}`), `已解封 ${d.value}`))) void q.reload()
  }

  return (
    <section aria-label="活跃封禁决策" className="flex min-w-0 flex-col">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
        <div className="mr-auto">
          <h3 className="text-sm font-semibold">
            活跃封禁决策 <span className="num text-ink-2">{q.data && (!state || state === 'ready') ? int(q.data.total ?? all.length) : ''}</span>
          </h3>
          {engine.enabled && lastSync && (
            <p className="text-xs text-ink-2">
              上次同步 <span className="num">{dateTime(lastSync)}</span>
            </p>
          )}
        </div>
        {(!!engine.nodes?.length || node) && (
          <Select aria-label="决策所在节点" className="max-w-xs" value={node} onValue={id => { setNode(id); setPage(1); setOrigin('all') }}>
            <option value="">主控本机</option>
            {node && !remote && <option value={node}>节点已移除</option>}
            {engine.nodes?.map(n => <option key={n.id} value={n.id}>{n.name || n.id}</option>)}
          </Select>
        )}
        <Segmented<OriginFilter>
          label="决策来源"
          value={origin}
          onChange={setOrigin}
          options={[
            { value: 'all', label: '全部' },
            { value: 'community', label: '社区' },
            { value: 'local', label: '本地' },
          ]}
        />
      </div>
      {node && <p className="px-5 pt-3 text-xs text-ink-2">远程决策为只读，来源筛选仅作用于当前页。</p>}
      <Async q={q} skeleton={<div className="p-5"><SkeletonRows rows={6} /></div>}>
        {() =>
          state && state !== 'ready' ? (
            <p role="status" className="p-5 text-sm text-warn-text">{reportLabel(state)}</p>
          ) : node && page > 1 && !all.length ? (
            <Empty icon={SearchX} title="当前页已无决策" action={<Button onClick={() => setPage(1)}>返回第一页</Button>} />
          ) : !rows.length ? (
            all.length ? (
              <Empty icon={SearchX} title="没有该来源的决策" action={<Button onClick={() => setOrigin('all')}>显示全部</Button>} />
            ) : (
              <Empty icon={ShieldCheck} title="当前没有封禁决策">
                {engine.fleet_managed || node ? '从主控同步到的决策会显示在这里。' : engine.enabled ? '从 LAPI 同步到的封禁会显示在这里。' : '启用 CrowdSec 联动并填写 API Key 后，这里会显示同步到的封禁。'}
              </Empty>
            )
          ) : (
            <div className="max-h-[32rem] overflow-auto">
              <table className="tbl tbl-pinned min-w-[760px]">
                <caption className="sr-only">CrowdSec 活跃决策</caption>
                <thead className="sticky top-0">
                  <tr>
                    <th scope="col">IP / 网段</th>
                    <th scope="col">来源</th>
                    <th scope="col">类型</th>
                    <th scope="col" className="w-1/3">触发场景</th>
                    <th scope="col">剩余时间</th>
                    <th scope="col">
                      <span className="sr-only">操作</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((d) => {
                    const secs = parseGoDuration(d.duration)
                    return (
                      <tr key={d.id}>
                        <td className="num whitespace-nowrap">{d.value}</td>
                        <td>
                          <span title={d.origin}>
                            <Badge tone={isCommunity(d.origin) ? 'cyber' : 'accent'}>{isCommunity(d.origin) ? '社区' : '本地'}</Badge>
                          </span>
                        </td>
                        <td>{DECISION_TYPES[d.type] ?? d.type}</td>
                        <td className="num text-xs [overflow-wrap:anywhere]">{d.scenario || '—'}</td>
                        <td className="num whitespace-nowrap" title={`同步于 ${dateTime(d.created_at)}`}>
                          {secs === null ? d.duration || '永久' : <Countdown until={new Date(d.created_at).getTime() + secs * 1000} />}
                        </td>
                        <td className="text-right">
                          {node || engine.fleet_managed ? <span className="text-xs text-ink-2">只读</span> : <Button small disabled={!admin} loading={pending === d.id} aria-label={`解封 ${d.value}`} onClick={() => unban(d)}>
                            解封
                          </Button>}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )
        }
      </Async>
      {node && (page > 1 || (q.data?.total ?? 0) > 100) && (
        <Pagination page={page} size={100} total={q.data?.total ?? page * 100} onPage={setPage} />
      )}
    </section>
  )
}

type OpenAppSecForm = Omit<OpenAppSecConfig, 'token_configured' | 'model_tier'> & { agent_token: string }

function OpenAppSecPanel({ config, onSaved }: { config: OpenAppSecConfig; onSaved: () => void }) {
  const { admin } = useAccess()
  const { token_configured: bound = false, model_tier: _, ...saved } = config
  const form = useForm<OpenAppSecForm>({ ...saved, agent_token: '' }, (f) => collect({ agent_url: f.agent_url.trim() && !validHttpUrl(f.agent_url.trim()) && '请填写完整地址，或留空' }))
  const { f, set, errors: err } = form
  const { pending, run } = useAction()
  const percent = Math.round(f.confidence_threshold * 100)
  const save = async (v: OpenAppSecForm) => {
    const { agent_token, ...rest } = v
    const token = agent_token.trim()
    // Token 不回显；留空时不提交，避免清掉已保存的值
    await api.put('/engines/openappsec', { ...rest, agent_url: v.agent_url.trim(), log_ingest_path: v.log_ingest_path.trim(), ...(token ? { agent_token: token } : {}) })
  }
  const clearToken = async () => {
    const ok = await confirmAction({
      title: '清空 Token，切回基础模型？',
      body: '将删除已保存的官方 Agent Token，改用内置的开源基础模型。需要恢复时，请到官方控制台重新复制 Token。',
      action: '清空 Token',
      danger: true,
    })
    if (!ok || !(await run('clear', () => api.put('/engines/openappsec', { clear_token: true }), '已清空 Token，切回开源基础模型'))) return
    set({ agent_token: '' })
    onSaved()
  }
  return (
    <Panel title="open-appsec 接入" icon={BrainCircuit} color="--engine-openappsec" bodyClass="" actions={<Badge tone={bound ? 'accent' : 'cyber'}>{bound ? '高级 ML 模型（官方 Token 已绑定）' : '开源基础模型（Basic Model）'}</Badge>}>
      <QuickCommand id="openappsec" command="sudo mogate-ctl openappsec enable">
        自动检测 2 核 4G 内存是否充足，引导粘贴官方 Token 或直接回车使用基础模型，并接通控制台。
      </QuickCommand>
      <div className="grid xl:grid-cols-[24rem_minmax(0,1fr)]">
        <form
          ref={form.ref}
          noValidate
          className="min-w-0 border-line p-5 max-xl:border-b xl:border-r"
          onSubmit={async (e) => {
            e.preventDefault()
            if (!(await form.submit(save, 'open-appsec 配置已保存'))) return
            form.reset({ ...f, agent_token: '' })
            onSaved()
          }}
        >
          <fieldset disabled={!admin} className="min-w-0 space-y-4">
            <Switch showLabel label="启用 open-appsec 接入" checked={f.enabled} onChange={(enabled) => set({ enabled })} />
            <section aria-label="官方 Agent Token" className="space-y-3 rounded-control border border-line bg-(--bg-input) p-3">
              <h3 className="flex items-center gap-2 text-sm font-semibold">
                <KeyRound size={15} className="text-(--engine-openappsec)" aria-hidden />
                官方 Agent Token（选填）
              </h3>
              <ol className="list-decimal space-y-1 pl-5 text-[13px] marker:text-ink-3">
                <li>
                  免费登录{' '}
                  <a href="https://my.openappsec.io" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent-text underline underline-offset-2">
                    官方控制台
                    <ExternalLink size={12} aria-label="（新窗口打开）" />
                  </a>
                  ，复制 Agent Token。
                </li>
                <li>粘贴到下方并保存，容器会自动拉取生产级 Advanced ML Model。</li>
              </ol>
              <Field label="Agent Token" hint={bound ? '已保存，不会回显。留空则保持不变，填写新值会替换。' : '留空则使用内置开源基础模型，零账号即可运行。'}>
                <input
                  className="input num"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={bound ? '••••••••••••' : ''}
                  value={f.agent_token}
                  onChange={(e) => set({ agent_token: e.target.value })}
                />
              </Field>
              {bound && (
                <Button small loading={!!pending} disabled={form.pending} onClick={clearToken}>
                  清空 Token 切回基础模型
                </Button>
              )}
            </section>
            <div>
              <p className="mb-1 text-[13px] font-medium text-ink-2">策略模式</p>
              <Segmented<OpenAppSecConfig['mode']>
                full
                label="策略模式"
                value={f.mode}
                options={[
                  { value: 'detect', label: '仅检测（Detect）' },
                  { value: 'prevent', label: '拦截（Prevent）' },
                ]}
                tone={(m) => (m === 'prevent' ? 'bg-accent-soft text-accent-text' : 'bg-warn-soft text-warn-text')}
                onChange={(mode) => set({ mode })}
              />
              <p className="mt-1 text-xs text-ink-3">
                {f.mode === 'prevent' ? 'Agent 报告已拦截的请求在攻击日志中记为「已拦截」。' : '所有告警在攻击日志中记为「仅记录」。'}拦截由 Agent 执行，请让两边的模式保持一致。
              </p>
            </div>
            <div>
              <div className="flex items-baseline justify-between text-[13px]">
                <label htmlFor="confidence" className="font-medium text-ink-2">
                  置信度阈值
                </label>
                <output htmlFor="confidence" className="num text-base font-semibold">
                  {percent}%
                </output>
              </div>
              <input
                id="confidence"
                type="range"
                className="range"
                min={0}
                max={100}
                step={5}
                value={percent}
                aria-valuetext={`${percent}%`}
                onChange={(e) => set({ confidence_threshold: e.target.valueAsNumber / 100 })}
              />
              <p className="text-xs text-ink-3">低于该值的告警会被忽略。Agent 的 Critical、High、Medium、Low 分别按 100%、80%、50%、25% 计算。</p>
            </div>
            <Field label="Agent 日志路径" hint="选填。末尾可用 * 匹配同一目录下的多个文件，最多 16 个。只读取启用之后新增的内容。">
              <input
                className="input num"
                spellCheck={false}
                placeholder="/var/log/nano_agent/*.log*"
                value={f.log_ingest_path}
                onChange={(e) => set({ log_ingest_path: e.target.value })}
              />
            </Field>
            <Field label="Agent 管理地址" error={err.agent_url} hint="选填，仅作备注，WAF 不会访问该地址。">
              <input className="input num" type="url" spellCheck={false} placeholder="http://127.0.0.1:7777" value={f.agent_url} onChange={(e) => set({ agent_url: e.target.value })} />
            </Field>
            <SaveBar form={form} label="保存 open-appsec 配置" />
          </fieldset>
        </form>
        <IngestGuide />
      </div>
    </Panel>
  )
}

const FIELD_MAP: [string, string][] = [
  ['client_ip 或 source_ip', '必填，来源 IP'],
  ['ml_score 或 confidence', '必填，0 到 1 的置信度'],
  ['uri 或 path', '请求路径，缺省为 /；查询参数不会保存'],
  ['attack_type', `攻击类型，缺省显示为「${attackLabel('ML')}」`],
  ['action', 'prevent、block 表示 Agent 已拦截；detect 始终记为仅记录'],
  ['method、host、user_agent、country、matched_payload', '选填，用于日志展示'],
  ['site_id、site_name', '选填，关联到防护站点'],
  ['rule_id、rule_msg、status_code、latency_ms', '选填'],
]

function Code({ text, what }: { text: string; what: string }) {
  return (
    <div className="overflow-hidden rounded-control border border-line bg-code">
      <div className="flex items-center justify-between border-b border-line py-1 pr-1 pl-3 text-xs text-ink-2">
        {what}
        <CopyButton text={text} what={what} />
      </div>
      <pre className="num overflow-x-auto p-3 text-xs leading-relaxed">{text}</pre>
    </div>
  )
}

function IngestGuide() {
  const url = `${location.origin}/api/v1/engines/openappsec/ingest`
  const compose = `services:
  appsec-agent:
    mem_limit: 1g
    memswap_limit: 1g
    cpus: 1.0
    restart: unless-stopped
    volumes:
      - /var/log/nano_agent:/var/log/nano_agent`
  const login = `TOKEN=$(curl -s ${location.origin}/api/v1/auth/login \\
  -H 'Content-Type: application/json' \\
  -d '{"username":"admin","password":"你的密码"}' | jq -r .data.token)`
  const alert = `curl ${url} \\
  -H "Authorization: Bearer $TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{"source_ip":"203.0.113.7","path":"/login","method":"POST",
       "attack_type":"SQLi","confidence":0.92,"action":"prevent"}'`
  return (
    <section aria-label="接入指引" className="min-w-0 space-y-6 p-5">
      <div>
        <h3 className="mb-2 text-sm font-semibold">手动部署（2 核 4G 主机）</h3>
        <ol className="list-decimal space-y-4 pl-5 marker:text-ink-3">
          <li>
            <p>
              按{' '}
              <a href="https://docs.openappsec.io" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent-text underline underline-offset-2">
                open-appsec 官方文档
                <ExternalLink size={12} aria-label="（新窗口打开）" />
              </a>{' '}
              部署 Agent，在策略中开启本地日志。加上下面的资源限制，避免挤占 WAF 和业务进程。1 GB 是起始值，运行后用 <code className="num text-[13px]">docker stats</code> 观察再调整。
            </p>
            <div className="mt-2">
              <Code what="docker-compose 资源限制与日志挂载" text={compose} />
            </div>
          </li>
          <li>在表单中填写宿主机上的日志路径并启用接入。墨关 MoGate 进程需要有该文件的读取权限。</li>
          <li>触发一次告警。上方状态变为「运行中」，事件会出现在攻击日志中。</li>
        </ol>
      </div>

      <div className="border-t border-line pt-5">
        <h3 className="text-sm font-semibold">通过 Webhook 接入</h3>
        <p className="mb-2 text-[13px] text-ink-2">Agent 在其他主机上，或无法共享日志文件时使用。逐条 POST Agent 的 JSON 告警即可。</p>
        <div className="flex flex-wrap items-center gap-2 rounded-control border border-line-strong bg-code py-1.5 pr-1.5 pl-3">
          <span className="text-xs font-semibold text-accent-text">POST</span>
          <code className="num min-w-0 flex-1 text-[13px] [overflow-wrap:anywhere]">{url}</code>
          <CopyButton text={url} what="Webhook 地址" label="复制地址" />
        </div>
        <div className="mt-4 space-y-3">
          <p>请求需要携带访问令牌。令牌 24 小时后过期，修改管理员密码也会使它失效，转发程序需要定期重新获取。</p>
          <Code what="获取令牌" text={login} />
          <Code what="发送一条测试告警" text={alert} />
          <details className="rounded-control border border-line">
            <summary className="px-3 py-2 text-[13px] font-medium max-md:py-3">自定义告警的 JSON 字段（单条不超过 64KB）</summary>
            <dl className="divide-y divide-line border-t border-line text-[13px]">
              {FIELD_MAP.map(([k, v]) => (
                <div key={k} className="grid gap-x-4 px-3 py-2 sm:grid-cols-[minmax(0,18rem)_1fr]">
                  <dt className="num">{k}</dt>
                  <dd className="text-ink-2">{v}</dd>
                </div>
              ))}
            </dl>
          </details>
        </div>
      </div>
    </section>
  )
}
