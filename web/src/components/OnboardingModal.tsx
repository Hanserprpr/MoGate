import { Select } from './Select'
import { BookOpen, Braces, Check, HardDrive, Play, Upload } from 'lucide-react'
import { useRef, useState } from 'react'
import { api, errorText } from '../lib/api'
import { focusInvalid } from '../lib/form'
import type { APISchema, DrillResult, RulePreset, Site } from '../lib/types'
import { Dialog } from './Dialog'
import { MODE_NOTES, VECTORS } from './DrillModal'
import { useFleet } from './Layout'
import { EMPTY_SITE_DRAFT, MinimalSiteFields, minimalSiteErrors, minimalSiteInput } from './MinimalSiteFields'
import { NginxImportModal } from './NginxImportModal'
import { Badge, Button, cx, FieldGroup } from './ui'

const scenarios = [
  { id: 'blog', title: '个人博客 / CMS', icon: BookOpen, detail: '启用 WordPress 和富文本防误报预设，减少后台编辑时的误拦截。' },
  { id: 'api', title: 'API / 前后端分离', icon: Braces, detail: '开启 API 观察，记录未声明的接口，不拦截请求。' },
  { id: 'nas', title: 'NAS / 私有工具', icon: HardDrive, detail: '了解 Auth Gate 登录保护和 GeoIP 地区限制，按需设置访问权限。' },
] as const
type Scenario = (typeof scenarios)[number]['id']
const steps = ['选择业务场景', '极简添加首个站点', '一键实弹演练']

// 预设在服务端按 ID 唯一保存。重开向导时保留全局配置和其他站点的作用域。
async function applyScenario(scenario: Scenario, site: Site) {
  if (scenario === 'blog') {
    const { items } = await api.get<{ items: RulePreset[] }>('/rules/presets')
    const skipped: string[] = []
    for (const id of ['wordpress', 'rich_text_editor']) {
      const preset = items.find((p) => p.id === id)
      if (preset?.enabled) {
        if (preset.site_id && preset.site_id !== site.id) skipped.push(preset.name || id)
        continue
      }
      await api.put('/rules/presets/' + id, { enabled: true, site_id: site.id })
    }
    return skipped.length ? skipped.join('、') + ' 已用于其他站点，已保留原配置。' : 'WordPress 和富文本防误报预设已生效。'
  }
  if (scenario === 'api') {
    const path = '/api-shield/schemas/' + encodeURIComponent(site.id)
    const schema = await api.get<APISchema>(path)
    if (schema.enabled && schema.strict_mode && schema.action === 'block') return '当前站点已启用 API 严格拦截，已保留原配置。'
    await api.put(path, { ...schema, enabled: true, strict_mode: true, action: 'observe' })
    return '已开启 API 观察，可在策略中心查看影子 API。'
  }
  return '在站点完整配置中开启 Auth Gate 登录验证，并通过 GeoIP 限制访问地区。请先确认自己的出口 IP 所在地。'
}

export function OnboardingModal({ sites, onClose, onChanged }: { sites: Site[]; onClose: () => void; onChanged: () => void }) {
  const [step, setStep] = useState(0)
  const [scenario, setScenario] = useState<Scenario>()
  const [draft, setDraft] = useState(EMPTY_SITE_DRAFT)
  const [submitted, setSubmitted] = useState(false)
  const form = useRef<HTMLFormElement>(null)
  const [target, setTarget] = useState<Site>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [scenarioError, setScenarioError] = useState('')
  const [note, setNote] = useState('')
  const [results, setResults] = useState<DrillResult[]>()
  const [importingNginx, setImportingNginx] = useState(false)
  const nodes = useFleet().data?.items ?? []
  const demo = sites.find((s) => s.id === 'site-1' && s.enabled)
  const [existingId, setExistingId] = useState('')
  const existing = sites.filter((s) => s.enabled && s.id !== demo?.id)
  const close = () => { if (!busy) onClose() }

  async function configure(site: Site) {
    setScenarioError('')
    setBusy(true)
    try {
      if (scenario) setNote(await applyScenario(scenario, site))
    } catch (e) {
      setScenarioError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  async function next(selected?: Site) {
    if (!selected) {
      setSubmitted(true)
      if (Object.keys(minimalSiteErrors(draft)).length) return focusInvalid(form.current)
    }
    setBusy(true)
    setError('')
    try {
      const site = selected ?? await api.post<Site>('/sites', minimalSiteInput(draft))
      setTarget(site)
      setStep(2)
      if (!selected) onChanged()
      if (scenario) await configure(site)
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  async function drill(site: Site) {
    setBusy(true)
    setResults(undefined)
    setError('')
    try {
      const response = await api.post<{ results: DrillResult[] | null }>('/engines/test', {
        site_id: site.id, vectors: VECTORS.map((v) => v.id),
      })
      setResults(response.results ?? [])
      onChanged()
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
    <Dialog title={steps[step]} subtitle={`墨关 MoGate · 极速上手　${step + 1} / 3`} width="36rem" onClose={close}
      footer={<>
        <Button small variant="ghost" className="mr-auto" disabled={busy} onClick={close}>跳过向导</Button>
        {step === 0 && <Button variant="primary" onClick={() => setStep(1)}>{scenario ? '下一步' : '跳过场景'}</Button>}
        {step === 1 && <>
          <Button disabled={busy} onClick={() => { setStep(0); setError('') }}>上一步</Button>
          <Button type="submit" form="onboarding-site" variant="primary" loading={busy}>创建并继续</Button>
        </>}
        {step === 2 && <Button variant="primary" disabled={busy} onClick={close}>完成并进入大盘</Button>}
      </>}>
      <div className="mb-5 flex gap-1.5" aria-hidden>
        {steps.map((s, i) => <span key={s} className={cx('h-0.5 flex-1 rounded-full', i <= step ? 'bg-accent' : 'bg-line-strong')} />)}
      </div>
      {step === 0 && <div className="space-y-3">
        <p className="text-[13px] text-ink-2">场景设置将在下一步应用到你选择的站点。再次点击可取消选择。</p>
        {scenarios.map(({ id, title, icon: Icon, detail }) => (
          <button key={id} type="button" aria-pressed={scenario === id} onClick={() => setScenario(scenario === id ? undefined : id)}
            className={cx('flex w-full items-start gap-3 rounded-card border p-4 text-left transition-colors',
              scenario === id ? 'border-accent bg-accent-soft' : 'border-line-strong bg-surface hover:bg-hover')}>
            <Icon size={19} className="mt-0.5 shrink-0 text-accent-text" aria-hidden />
            <span className="flex-1"><strong className="font-medium">{title}</strong><span className="mt-1 block text-[13px] text-ink-2">{detail}</span></span>
            {scenario === id && <Check size={17} className="text-accent-text" aria-hidden />}
          </button>
        ))}
      </div>}
      {step === 1 && <form id="onboarding-site" ref={form} noValidate onSubmit={(e) => { e.preventDefault(); void next() }}>
        <fieldset disabled={busy} className="min-w-0 space-y-4">
          <MinimalSiteFields value={draft} onChange={setDraft} errors={submitted ? minimalSiteErrors(draft) : {}} />
          {scenario && <p className="text-[13px] text-ink-2">{scenarios.find((s) => s.id === scenario)?.detail}</p>}
          <FieldGroup title="其他接入方式">
            <Button className="w-full" icon={Upload} onClick={() => setImportingNginx(true)}>从 Nginx 配置导入</Button>
            {demo && <Button className="w-full" onClick={() => next(demo)}>先用默认演示站点继续</Button>}
            {!!existing.length && <div className="flex gap-2">
              <Select aria-label="已有站点" className="min-w-0" value={existingId} onValue={setExistingId}>
                <option value="">选择已有站点</option>
                {existing.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </Select>
              <Button disabled={!existing.some((s) => s.id === existingId)} onClick={() => next(existing.find((s) => s.id === existingId))}>使用此站点</Button>
            </div>}
          </FieldGroup>
        </fieldset>
      </form>}
      {step === 2 && target && <div className="space-y-4">
        <div><h3 className="font-semibold break-all">{target.name}</h3>
          {note && <p className="mt-1 text-[13px] text-ink-2">{note}</p>}
          {scenarioError && <div role="alert" className="mt-2 space-y-2 text-[13px] text-danger-text">
            <p>场景配置未全部完成，已保留成功的设置。{scenarioError}</p>
            <Button small disabled={busy} onClick={() => configure(target)}>重试场景配置</Button>
          </div>}
        </div>
        <p className="text-[13px] text-ink-2">向此站点发送 5 个受控测试请求。未拦截的请求可能到达上游。</p>
        {!target.enabled && <div className="space-y-2 rounded-control bg-warn-soft p-3 text-[13px] text-warn-text">
          <p>该站点当前处于禁用状态（防止与运行中的 Nginx 抢占端口）。停掉 Nginx 并在「站点管理」启用该站点后即可发起演练。</p>
          {demo && <Button small disabled={busy} onClick={() => { setTarget(demo); setResults(undefined); setError('') }}>改用默认演示站点体验演练</Button>}
        </div>}
        {target.enabled && target.mode !== 'protect' && <p className="text-warn-text">{MODE_NOTES[target.mode]}</p>}
        <ul className="divide-y divide-line rounded-control border border-line-strong">
          {VECTORS.map((v) => {
            const row = results?.find((r) => r.vector === v.id)
            return <li key={v.id} className="flex flex-wrap items-center gap-2 px-3 py-2.5">
              <span className="mr-auto">{v.label}</span>
              {row ? <><span className="num text-xs text-ink-2">规则 {row.rule_id || '—'}</span>
                <Badge tone={row.blocked ? 'accent' : 'danger'}>{row.blocked ? '已拦截' : '未拦截'}</Badge></>
                : <span className="text-xs text-ink-2">{results ? '未返回结果' : '待演练'}</span>}
            </li>
          })}
        </ul>
        <div className="flex items-center justify-between">
          <Button icon={Play} loading={busy} disabled={!target.enabled} onClick={() => drill(target)}>{results ? '重新演练' : '开始演练'}</Button>
          <span role="status">{results && `已拦截 ${VECTORS.filter((v) => results.find((r) => r.vector === v.id)?.blocked).length} / ${VECTORS.length}`}</span>
        </div>
      </div>}
      {error && <p role="alert" className="mt-3 text-[13px] text-danger-text">{error}</p>}
    </Dialog>
      {importingNginx && (
        <NginxImportModal
          nodes={nodes}
          onClose={() => setImportingNginx(false)}
          onImported={(items) => {
            setImportingNginx(false)
            onChanged()
            const picked = items?.find((s) => s.enabled) ?? items?.[0]
            if (picked) void next(picked)
          }}
        />
      )}
    </>
  )
}
