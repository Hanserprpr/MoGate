import { Eye, RotateCw, ScanEye } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Select } from '../../components/Select'
import { SaveBar } from '../../components/SaveBar'
import { useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, Field, FieldGroup, Panel, Skeleton, Switch } from '../../components/ui'
import { useAccess, WriteOnly } from '../../lib/access'
import { api, qs } from '../../lib/api'
import { inRange, type Errors } from '../../lib/form'
import { dateTime } from '../../lib/format'
import { useForm, useQuery } from '../../lib/hooks'
import type { BotMonitorConfig, EventPage, Site } from '../../lib/types'
import { NoSites } from './WaitingRoomTab'

const thresholds = [
  ['window_sec', '时间窗口（秒）', 5, 3600],
  ['requests', '读取次数', 2, 100000],
  ['resources', '不同资源数', 2, 128],
  ['sequence', '连续编号数', 3, 100],
  ['concurrent', '并发读取数', 2, 1000],
] as const

type Draft = Omit<BotMonitorConfig, 'prefixes' | 'exclude_paths'> & { prefixes: string; exclude_paths: string }
const lines = (s: string) => s.split('\n').map(v => v.trim()).filter(Boolean)
const bytes = (s: string) => new TextEncoder().encode(s).length

function validate(f: Draft) {
  const errors: Errors = {}
  for (const [key, , min, max] of thresholds) {
    if (!inRange(f[key], min, max)) errors[key] = `请输入 ${min}–${max} 的整数`
  }
  for (const key of ['prefixes', 'exclude_paths'] as const) {
    const paths = lines(f[key])
    if (key === 'prefixes' && !paths.length) errors[key] = '至少填写一个前缀，全部路径填 /'
    else if (paths.length > 32 || paths.length !== new Set(paths).size) errors[key] = '最多 32 个前缀，请删除重复行'
    else if (paths.some(p => !p.startsWith('/') || /[\s*?#]/.test(p) || bytes(p) > 256)) errors[key] = '以 / 开头，限 256 字节，不含空格、通配符或查询串'
  }
  if (f.key_type !== 'ip' && !/^[a-zA-Z0-9!#$%&'*+.^_`|~-]{1,128}$/.test(f.key_name)) errors.key_name = '请填写有效的名称，限 128 个字符'
  if (/[\s?&#=]/.test(f.resource_param) || bytes(f.resource_param) > 64) errors.resource_param = '仅填写参数名，限 64 字节'
  return errors
}

export function BotMonitorTab() {
  const q = useSites()
  const [params, setParams] = useSearchParams()
  return (
    <Async q={q} skeleton={<Skeleton className="h-96" />}>
      {({ items }) => {
        if (!items?.length) return <NoSites />
        const site = items.find(s => s.id === params.get('site_id')) ?? items[0]
        return (
          <div className="module-stack">
            <Panel bodyClass="p-4">
              <Field label="防护站点">
                <Select value={site.id} onValue={site_id => setParams({ tab: 'bot-monitor', site_id }, { replace: true })}>
                  {items.map(s => <option key={s.id} value={s.id}>{s.name} · {s.domains?.[0] ?? s.id} · {s.bot_monitor?.mode === 'observe' ? '已配置观察' : '关闭'}</option>)}
                </Select>
              </Field>
            </Panel>
            {items.map(s => s.bot_monitor && (
              <div key={s.id} hidden={s.id !== site.id}>
                <Editor active={s.id === site.id} site={s} config={s.bot_monitor} saved={next => q.setData(d => ({ items: d.items?.map(v => v.id === next.id ? { ...v, ...next } : v) ?? [] }))} />
              </div>
            ))}
            {!site.bot_monitor && <p role="alert">当前服务端尚未提供反爬配置，请先升级。</p>}
            <Observations key={site.id} id={site.id} />
          </div>
        )
      }}
    </Async>
  )
}

function Editor({ active, site, config, saved }: { active: boolean; site: Site; config: BotMonitorConfig; saved: (next: Site) => void }) {
  const { readOnly } = useAccess()
  const form = useForm<Draft>({ ...config, prefixes: config.prefixes.join('\n'), exclude_paths: config.exclude_paths.join('\n') }, validate)
  if (!active && !form.dirty) return null
  const { f, set, errors } = form
  const paused = !site.enabled || site.mode === 'bypass' || site.mode === 'maintenance'
  return (
    <Panel title="行为反爬" icon={ScanEye} color="--engine-cc" actions={<Badge tone="accent" icon={Eye}>仅观察</Badge>}>
      <form ref={form.ref} noValidate onSubmit={e => {
        e.preventDefault()
        if (readOnly || !form.dirty) return
        void form.submit(async draft => {
          const bot_monitor = { ...draft, prefixes: lines(draft.prefixes), exclude_paths: lines(draft.exclude_paths) }
          saved(await api.put<Site>('/sites/' + encodeURIComponent(site.id), { bot_monitor }))
        }, '「' + site.name + '」反爬设置已保存')
      }}>
        <fieldset disabled={readOnly || form.pending} className="min-w-0 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Switch label="启用行为观察" showLabel checked={f.mode === 'observe'} onChange={on => set({ mode: on ? 'observe' : 'off' })} />
            <span className="text-[13px] text-ink-2">{config.mode === 'off' ? '当前已关闭' : paused ? '当前站点状态暂停观察' : '已保存观察策略'}</span>
          </div>
          <p className="text-[13px] leading-relaxed text-ink-2">只观察已放行的 GET 读取，跳过常见静态资源、预取和等候室心跳。风险分只用于记录，不触发验证、限流或封禁。</p>
          <FieldGroup title="观察范围" className="sm:grid-cols-2">
            <Field label="路径前缀" hint="每行一组，组内合计。重叠时按最长前缀统计。" error={errors.prefixes}>
              <textarea className="input num" rows={3} value={f.prefixes} spellCheck={false} onChange={e => set({ prefixes: e.target.value })} />
            </Field>
            <Field label="排除前缀" hint="每行一个，优先排除。可填写自动刷新接口。" error={errors.exclude_paths}>
              <textarea className="input num" rows={3} value={f.exclude_paths} spellCheck={false} onChange={e => set({ exclude_paths: e.target.value })} />
            </Field>
          </FieldGroup>
          <FieldGroup title="统计方式" className={f.key_type === 'ip' ? 'sm:grid-cols-2' : 'sm:grid-cols-2 xl:grid-cols-3'}>
            <Field label="访客标识" hint={f.key_type === 'ip' ? '共享出口可能合并多位访客。' : '标识缺失时按 IP 统计。'}>
              <Select disabled={readOnly || form.pending} value={f.key_type} onValue={v => set({ key_type: v as Draft['key_type'], key_name: '' })}>
                <option value="ip">客户端 IP</option><option value="cookie">会话 Cookie</option><option value="header">请求头</option>
              </Select>
            </Field>
            {f.key_type !== 'ip' && <Field label={f.key_type === 'cookie' ? 'Cookie 名称' : '请求头名称'} error={errors.key_name} hint={f.key_type === 'header' ? '仅使用可信网关写入的标识。' : '使用稳定的会话标识，勿填实际值。'}>
              <input className="input num" value={f.key_name} onChange={e => set({ key_name: e.target.value })} />
            </Field>}
            <Field label="资源参数名（可选）" hint="默认按路径区分。填 id 可区分同路径下的不同 id。" error={errors.resource_param}>
              <input className="input num" value={f.resource_param} placeholder="例如 id" onChange={e => set({ resource_param: e.target.value })} />
            </Field>
          </FieldGroup>
          <FieldGroup title="观察阈值" className="grid-cols-2 md:grid-cols-3 xl:grid-cols-5">
            {thresholds.map(([key, label, min, max]) => <Field key={key} label={label} error={errors[key]}>
              <input className="input num" type="number" inputMode="numeric" min={min} max={max} value={f[key] || ''} onChange={e => set({ [key]: Number(e.target.value) })} />
            </Field>)}
          </FieldGroup>
          <p className="text-[13px] leading-relaxed text-ink-2">达到阈值后记录风险，等间隔访问和连续窗口异常也参与评分。每个节点独立统计，同一窗口只在首次命中或风险升级时记录。</p>
          <WriteOnly><SaveBar form={form} label="保存本站设置" /></WriteOnly>
        </fieldset>
      </form>
    </Panel>
  )
}

function Observations({ id }: { id: string }) {
  const filter = { engine: 'botmonitor', site_id: id, action: 'observed' }
  const events = useQuery<EventPage>('/events' + qs({ ...filter, page: 1, page_size: 5 }), { interval: 30000 })
  return (
    <Panel title="最近观察记录" actions={<div className="flex items-center gap-3">
      <Button small icon={RotateCw} loading={events.loading} onClick={events.reload}>刷新</Button>
      <Link className="text-[13px] text-accent-text hover:underline" to={'/events' + qs(filter)}>查看全部</Link>
    </div>}>
      <Async q={events}>{({ items }) => !items?.length ? <p className="text-sm text-ink-2">该站点暂无反爬观察记录。</p> :
        <ul className="divide-y divide-line">{items.map(e => (
          <li key={e.id} className="flex flex-wrap gap-3 py-3 first:pt-0 last:pb-0">
            <span><Badge tone={e.ml_score >= .7 ? 'warn' : 'neutral'}>{Math.round(e.ml_score * 100)} 分</Badge></span>
            <div className="min-w-0 flex-1 basis-52 space-y-1 text-[13px]">
              <p className="num break-all">{e.uri} · {e.client_ip}</p>
              <p className="text-ink-2">{e.rule_msg}</p>
              <p className="text-xs text-ink-2">{dateTime(e.timestamp)} · {e.node_name || '本机'}</p>
            </div>
          </li>))}</ul>}
      </Async>
    </Panel>
  )
}
