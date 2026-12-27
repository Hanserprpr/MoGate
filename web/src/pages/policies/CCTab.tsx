import { Bot, Gauge, Pencil, Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { EngineNotice } from '../../components/EngineNotice'
import { confirmAction } from '../../components/Feedback'
import { FormDialog } from '../../components/FormDialog'
import { CHALLENGE_MODES, PowFields, powEstimate } from '../../components/ProtectionFields'
import { siteName, SiteSelect, useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, cx, Empty, Field, FieldGroup, IconButton, NumberInput, Panel, Segmented, SkeletonRows, Switch, tone } from '../../components/ui'
import { useAccess, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { collect, inRange } from '../../lib/form'
import { duration, int } from '../../lib/format'
import { useAction, useQuery } from '../../lib/hooks'
import { renderPowPage } from '../../lib/powpage'
import { botChallenge, powErrors } from '../../lib/site'
import type { BotChallengeConfig, CCRule, Settings, Site } from '../../lib/types'

type KeyType = NonNullable<CCRule['key_type']>
const KEYS = {
  ip: { label: '源 IP', examples: [] },
  header: { label: '请求头', examples: ['Authorization', 'X-API-Key'] },
  cookie: { label: 'Cookie', examples: ['session_id', 'session'] },
  query: { label: '查询参数', examples: ['user_id', 'api_key'] },
}

const ACTIONS: Record<CCRule['action'], { label: string; hint: string }> = {
  block: { label: '阻断', hint: '超限后直接返回拦截页。' },
  challenge: { label: '人机验证', hint: '超限后触发站点配置的人机验证。API 与非浏览器客户端无法通过。' },
}

export function CCTab() {
  const { readOnly } = useAccess()
  const q = useQuery<{ items: CCRule[] | null }>('/rules/cc')
  const sites = useSites().data?.items
  const { pending, run } = useAction()
  const [editing, setEditing] = useState<CCRule | 'new' | null>(null)

  const toggle = async (r: CCRule, enabled: boolean) => {
    if (await run(r.id, () => api.put(`/rules/cc/${r.id}`, { enabled }), `「${r.name}」已${enabled ? '启用' : '停用'}`))
      q.setData((d) => ({ items: (d.items ?? []).map((x) => (x.id === r.id ? { ...x, enabled } : x)) }))
  }
  const remove = async (r: CCRule) => {
    const ok = await confirmAction({ title: `删除限流规则「${r.name}」？`, body: `路径 ${r.path_pattern} 将不再限流。此操作无法撤销。`, action: '删除规则', danger: true })
    if (ok && (await run('del', () => api.del(`/rules/cc/${r.id}`), `已删除规则「${r.name}」`))) void q.reload()
  }
  const create = (
    <WriteOnly>
      <Button variant="primary" icon={Plus} onClick={() => setEditing('new')}>
        新建限流规则
      </Button>
    </WriteOnly>
  )

  return (
    <div className="module-stack">
      <EngineNotice engine="cc" />
      <Panel title="限流规则" icon={Gauge} color="--engine-cc" actions={create} bodyClass="">
        <Async
          q={q}
          skeleton={
            <div className="p-5">
              <SkeletonRows />
            </div>
          }
        >
          {({ items }) =>
            !items?.length ? (
              <Empty
                icon={Gauge}
                title="还没有限流规则"
                action={create}
              >
                建议先为登录、搜索等容易被刷的接口设置频率上限。
              </Empty>
            ) : (
              <div className="overflow-x-auto">
                <table className="tbl tbl-pinned min-w-[980px]">
                  <caption className="sr-only">CC 限流规则</caption>
                  <thead>
                    <tr>
                      <th scope="col">启用</th>
                      <th scope="col">名称</th>
                      <th scope="col">站点</th>
                      <th scope="col">路径</th>
                      <th scope="col">限流维度</th>
                      <th scope="col">频率上限</th>
                      <th scope="col">超限动作</th>
                      <th scope="col">封禁时长</th>
                      <th scope="col">
                        <span className="sr-only">操作</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((r) => (
                      <tr key={r.id}>
                        <td>
                          <Switch checked={r.enabled} disabled={readOnly || !!pending} onChange={(v) => toggle(r, v)} label={`启用规则 ${r.name}`} />
                        </td>
                        <td className="max-w-52 font-medium [overflow-wrap:anywhere]">{r.name}</td>
                        <td>{siteName(sites, r.site_id)}</td>
                        <td className="num max-w-64 [overflow-wrap:anywhere]">{r.path_pattern}</td>
                        <td className="max-w-48 [overflow-wrap:anywhere]">
                          {KEYS[r.key_type ?? 'ip']?.label ?? '源 IP'}
                          {r.key_type && r.key_type !== 'ip' && <span className="num block text-xs text-ink-2">{r.key_name}</span>}
                        </td>
                        <td className="whitespace-nowrap">
                          <span className="num">{int(r.max_requests)}</span> 次 / <span className="num">{int(r.window_seconds)}</span> 秒
                        </td>
                        <td>
                          <Badge tone={r.action === 'block' ? 'danger' : 'cyber'}>{ACTIONS[r.action]?.label ?? r.action}</Badge>
                        </td>
                        <td className="num whitespace-nowrap">{r.ban_seconds > 0 ? duration(r.ban_seconds) : '不封禁'}</td>
                        <td className="text-right whitespace-nowrap">
                          <WriteOnly><IconButton label={`编辑 ${r.name}`} icon={Pencil} onClick={() => setEditing(r)} /></WriteOnly>
                          <WriteOnly><IconButton label={`删除 ${r.name}`} icon={Trash2} danger onClick={() => remove(r)} /></WriteOnly>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Async>
      </Panel>
      <PowSection />
      {editing && <CCForm rule={editing === 'new' ? null : editing} onClose={() => setEditing(null)} onSaved={q.reload} />}
    </div>
  )
}

function PowSection() {
  const settings = useQuery<Settings>(useAccess().admin ? '/system/settings' : null)
  const q = useQuery<{ items: Site[] | null }>('/sites')
  const [selected, setSelected] = useState('')
  const [editing, setEditing] = useState<Site | null>(null)
  const [done, setDone] = useState(false)
  const items = q.data?.items ?? []
  const current = items.find((s) => s.id === selected) ?? items[0]
  const update = (next: Site) => q.setData((d) => ({ items: (d.items ?? []).map((s) => (s.id === next.id ? { ...s, ...next } : s)) }))

  return (
    <Panel title="人机验证" icon={Bot} color="--engine-pow" bodyClass="">
      <p className="border-b border-line px-5 py-3 text-[13px] text-ink-2">规则触发时使用站点指定的验证模式。开启全站五秒盾后，所有访客首次访问都需要验证。</p>
      <Async
        q={q}
        skeleton={
          <div className="p-5">
            <SkeletonRows />
          </div>
        }
      >
        {() =>
          !current ? (
            <Empty icon={Bot} title="还没有防护站点">
              人机验证按站点配置，请先添加一个站点。
            </Empty>
          ) : (
            <div className="grid xl:grid-cols-[minmax(0,1fr)_30rem]">
              <div className="grid content-start gap-3 p-5 md:grid-cols-2 xl:grid-cols-1 2xl:grid-cols-2">
                {items.map((s) => (
                  <PowCard key={s.id} site={s} selected={s.id === current.id} onSelect={() => setSelected(s.id)} onEdit={() => setEditing(s)} onUpdate={update} />
                ))}
              </div>
              <div className="border-line p-5 max-xl:border-t xl:border-l">
                {botChallenge(current).mode === 'captcha' ? (
                  <div className="rounded-control border border-line bg-subtle p-5">
                    <h3 className="font-medium break-all">「{current.name}」的 SVG 图形验证码</h3>
                    <p className="mt-2 text-[13px] text-ink-2">访客需输入图片中的字符或算式答案。验证码在访问站点时随机生成，可用于纯 HTTP 站点。</p>
                  </div>
                ) : (
                  <>
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <h3 className="min-w-0 truncate text-[13px] font-medium text-ink-2">「{current.name}」的验证页预览</h3>
                      <Segmented
                        label="预览状态"
                        value={done ? 'done' : 'working'}
                        options={[
                          { value: 'working', label: '验证中' },
                          { value: 'done', label: '已通过' },
                        ]}
                        onChange={(v) => setDone(v === 'done')}
                      />
                    </div>
                    <iframe
                      title="人机验证页预览"
                      sandbox=""
                      srcDoc={renderPowPage(botChallenge(current).difficulty, done, settings.data?.page_theme, current.name)}
                      className="h-[30rem] w-full rounded-control border border-line-strong bg-code"
                    />
                  </>
                )}
              </div>
            </div>
          )
        }
      </Async>
      {editing && <PowForm site={editing} onClose={() => setEditing(null)} onUpdate={update} />}
    </Panel>
  )
}

async function putPow(s: Site, patch: Partial<BotChallengeConfig>) {
  const config = { ...botChallenge(s), ...patch }
  const next = await api.put<Site>(`/sites/${s.id}`, { bot_challenge: config })
  return { ...s, ...next, bot_challenge: { ...config, ...next?.bot_challenge } }
}

interface PowCardProps {
  site: Site
  selected: boolean
  onSelect: () => void
  onEdit: () => void
  onUpdate: (s: Site) => void
}

function PowCard({ site: s, selected, onSelect, onEdit, onUpdate }: PowCardProps) {
  const { readOnly } = useAccess()
  const pow = botChallenge(s)
  const { pending, run } = useAction()
  const change = (patch: Partial<BotChallengeConfig>, msg: string) => run('pow', async () => onUpdate(await putPow(s, patch)), msg)
  return (
    <article className={cx('rounded-card border bg-(--bg-input) p-5', selected ? 'border-(--tone)' : 'border-line')} style={tone('--engine-pow')} aria-label={s.name}>
      <header className="flex items-center gap-3">
        <h3 className="mr-auto min-w-0 truncate font-semibold">{s.name}</h3>
        <Switch
          label={`为 ${s.name} 启用人机验证`}
          checked={pow.enabled}
          disabled={readOnly || !!pending}
          onChange={(enabled) => change({ enabled }, `「${s.name}」已${enabled ? '启用' : '停用'}人机验证`)}
        />
      </header>
      <Field label="验证模式" className="mt-3">
        <select
          className="input"
          value={pow.mode}
          disabled={readOnly || !!pending}
          onChange={(e) => {
            onSelect()
            void change({ mode: e.target.value as BotChallengeConfig['mode'] }, '验证模式已更新')
          }}
        >
          {CHALLENGE_MODES.map((m) => (
            <option key={m.value} value={m.value}>
              {m.label}
            </option>
          ))}
        </select>
      </Field>
      <dl className={cx('mt-3 space-y-2 text-[13px]', !pow.enabled && 'grayscale')}>
        <div className="flex items-center justify-between gap-3">
          <dt className="text-ink-2">全站五秒盾</dt>
          <dd>
            <Switch
              label={`为 ${s.name} 开启全站五秒盾`}
              checked={pow.always_on}
              disabled={readOnly || !pow.enabled || !!pending}
              onChange={(always_on) => change({ always_on }, `「${s.name}」已${always_on ? '开启' : '关闭'}全站五秒盾`)}
            />
          </dd>
        </div>
        {pow.mode !== 'captcha' && (
          <div className="flex items-center justify-between gap-3">
            <dt className="text-ink-2">计算难度</dt>
            <dd>
              <span className="num font-semibold">{pow.difficulty}</span>，{powEstimate(pow.difficulty).time}
            </dd>
          </div>
        )}
        <div className="flex items-center justify-between gap-3">
          <dt className="text-ink-2">通行有效期</dt>
          <dd>{duration(pow.ttl_sec)}</dd>
        </div>
      </dl>
      <div className="mt-3 flex gap-2 border-t border-line pt-3">
        <Button small icon={Pencil} disabled={readOnly || !!pending} onClick={onEdit}>
          调整参数
        </Button>
        <Button small variant="ghost" aria-pressed={selected} onClick={onSelect}>
          {pow.mode === 'captcha' ? (selected ? '已选中' : '查看说明') : selected ? '正在预览' : '预览验证页'}
        </Button>
      </div>
    </article>
  )
}

function PowForm({ site, onClose, onUpdate }: { site: Site; onClose: () => void; onUpdate: (s: Site) => void }) {
  const [initial] = useState(() => botChallenge(site))
  return (
    <FormDialog<BotChallengeConfig>
      title={`「${site.name}」的人机验证`}
      width="36rem"
      initial={initial}
      validate={(f) => collect(powErrors(f))}
      save={async (f) => onUpdate(await putPow(site, f))}
      submitLabel="保存参数"
      success="人机验证参数已保存"
      onClose={onClose}
      onSaved={() => {}}
    >
      {(f, set, err) => (
        <>
          <Switch showLabel label="启用人机验证" checked={f.enabled} onChange={(enabled) => set({ enabled })} />
          <PowFields value={f} errors={err} onChange={set} />
        </>
      )}
    </FormDialog>
  )
}

const NEW_RULE: Omit<CCRule, 'id'> = { name: '', enabled: true, site_id: '', path_pattern: '/*', window_seconds: 60, max_requests: 120, action: 'block', ban_seconds: 300 }

function CCForm({ rule, onClose, onSaved }: { rule: CCRule | null; onClose: () => void; onSaved: () => void }) {
  const [initial] = useState<Omit<CCRule, 'id'>>(() => ({ ...NEW_RULE, ...rule, key_type: rule?.key_type ?? 'ip', key_name: rule?.key_name ?? '' }))
  return (
    <FormDialog
      title={rule ? `编辑限流规则「${rule.name}」` : '新建限流规则'}
      width="36rem"
      initial={initial}
      validate={(f) =>
        collect({
          name: !f.name.trim() && '请填写规则名称',
          path_pattern: !/^(\*$|\/)/.test(f.path_pattern.trim()) && '路径需以 / 开头，或填 * 匹配全部路径',
          key_name: f.key_type !== 'ip' && !f.key_name?.trim() && '请填写限流字段名称',
          window_seconds: !inRange(f.window_seconds, 1, 86400) && '请填写 1 到 86400 的整数',
          max_requests: !inRange(f.max_requests, 1, 65536) && '请填写 1 到 65536 的整数',
          ban_seconds: !inRange(f.ban_seconds, 0, 31536000) && '请填写 0 到 31536000 的整数',
        })
      }
      save={(f) => {
        const body = { ...f, key_name: f.key_type === 'ip' ? '' : f.key_name?.trim(), name: f.name.trim(), path_pattern: f.path_pattern.trim() }
        return rule ? api.put(`/rules/cc/${rule.id}`, body) : api.post('/rules/cc', body)
      }}
      submitLabel={rule ? '保存规则' : '创建规则'}
      success={rule ? '限流规则已保存并生效' : '限流规则已创建并生效'}
      onClose={onClose}
      onSaved={onSaved}
    >
      {(f, set, err) => (
        <div className="module-stack">
          <FieldGroup title="生效范围" className="sm:grid-cols-2">
            <Field label="规则名称" required error={err.name}>
              <input className="input" maxLength={80} value={f.name} onChange={(e) => set({ name: e.target.value })} />
            </Field>
            <Field label="生效站点">
              <SiteSelect value={f.site_id} onValue={(site_id) => set({ site_id })} />
            </Field>
            <Field label="路径" className="sm:col-span-2" required error={err.path_pattern} hint="* 可匹配任意字符，例如 /api/* 匹配该前缀下的全部路径。不含 * 时只匹配完全相同的路径。">
              <input className="input num" spellCheck={false} value={f.path_pattern} onChange={(e) => set({ path_pattern: e.target.value })} />
            </Field>
          </FieldGroup>
          <FieldGroup title="限流条件">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="限流维度">
                <select className="input" value={f.key_type} onChange={(e) => set({ key_type: e.target.value as KeyType, key_name: '' })}>
                  {Object.entries(KEYS).map(([key, item]) => (
                    <option key={key} value={key}>
                      {item.label}
                    </option>
                  ))}
                </select>
              </Field>
              {f.key_type && f.key_type !== 'ip' && (
                <div>
                  <Field label={`${KEYS[f.key_type]?.label ?? ''}名称`} required error={err.key_name}>
                    <input className="input num" value={f.key_name ?? ''} spellCheck={false} onChange={(e) => set({ key_name: e.target.value })} />
                  </Field>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {KEYS[f.key_type]?.examples.map((key_name) => (
                      <Button small key={key_name} onClick={() => set({ key_name })}>
                        {key_name}
                      </Button>
                    ))}
                  </div>
                </div>
              )}
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="统计窗口（秒）" required error={err.window_seconds}>
                <NumberInput min={1} value={f.window_seconds} onValue={(window_seconds) => set({ window_seconds })} />
              </Field>
              <Field label="窗口内最多请求数" required error={err.max_requests} hint="按所选维度与路径分别计数">
                <NumberInput min={1} max={65536} value={f.max_requests} onValue={(max_requests) => set({ max_requests })} />
              </Field>
            </div>
          </FieldGroup>
          <FieldGroup title="超限处理">
            <div>
              <p className="mb-1 text-[13px] font-medium text-ink-2">超限动作</p>
              <Segmented<CCRule['action']>
                label="超限动作"
                value={f.action}
                options={(['block', 'challenge'] as const).map((a) => ({ value: a, label: ACTIONS[a].label }))}
                onChange={(action) => set({ action })}
              />
              <p className="mt-1 text-xs text-ink-3">{ACTIONS[f.action]?.hint}</p>
            </div>
            <Field
              label="封禁时长（秒）"
              required
              error={err.ban_seconds}
              hint={f.ban_seconds > 0 ? `超限后处置持续 ${duration(f.ban_seconds)}` : '填 0 表示只处置超限的请求，不持续封禁'}
            >
              <NumberInput min={0} value={f.ban_seconds} onValue={(ban_seconds) => set({ ban_seconds })} />
            </Field>
            <Switch showLabel label="启用规则" checked={f.enabled} onChange={(enabled) => set({ enabled })} />
          </FieldGroup>
        </div>
      )}
    </FormDialog>
  )
}
