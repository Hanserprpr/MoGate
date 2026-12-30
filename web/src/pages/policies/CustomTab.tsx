import { Select } from '../../components/Select'
import { Pencil, Plus, SlidersHorizontal, Trash2, X } from 'lucide-react'
import { useState } from 'react'
import { confirmAction } from '../../components/Feedback'
import { FormDialog } from '../../components/FormDialog'
import { siteName, SiteSelect, useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, CopyButton, Empty, Field, FieldGroup, IconButton, NumberInput, Panel, Segmented, SkeletonRows, Switch, type Tone } from '../../components/ui'
import { useAccess, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { collect, inRange, validIpCidr, type Errors } from '../../lib/form'
import { useAction, useQuery } from '../../lib/hooks'
import { toSecLang } from '../../lib/seclang'
import type { CustomRule, RuleCondition } from '../../lib/types'

const FIELDS: Record<string, string> = {
  uri: 'URI 路径',
  ip: '来源 IP',
  method: '请求方法',
  ua: 'User-Agent',
  header: '请求头',
  query: '查询参数',
  body: '请求体',
  ja3: 'JA3 指纹',
  ja4: 'JA4 指纹',
}
const OPERATORS: Record<string, string> = {
  eq: '等于',
  neq: '不等于',
  contains: '包含',
  not_contains: '不包含',
  prefix: '开头是',
  suffix: '结尾是',
  regex: '匹配正则',
  cidr: '属于网段',
}
const ACTIONS: { value: CustomRule['action']; label: string; tone: Tone; hint: string }[] = [
  { value: 'block', label: '拦截', tone: 'danger', hint: '返回拦截页，请求不会到达上游。' },
  { value: 'challenge', label: '人机验证', tone: 'cyber', hint: '访客通过站点配置的人机验证后放行。' },
  { value: 'observe', label: '仅记录', tone: 'warn', hint: '写入攻击日志，不拦截。' },
  { value: 'allow', label: '放行', tone: 'accent', hint: '跳过后续检测，直接转发到上游。' },
]
const actionOf = (a: string) => ACTIONS.find((x) => x.value === a) ?? { label: a, tone: 'neutral' as const, hint: '' }

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']
const PLACEHOLDER: Record<string, string> = { uri: '/admin', ip: '203.0.113.7', ua: 'curl', body: '' }

const describe = (c: RuleCondition) => `${FIELDS[c.field] ?? (c.field === 'rule_id' ? '规则 ID' : c.field)}${c.key ? ` ${c.key}` : ''} ${OPERATORS[c.operator] ?? c.operator} ${c.value || '（空）'}`

export function CustomTab() {
  const { readOnly } = useAccess()
  const q = useQuery<{ items: CustomRule[] | null }>('/rules/custom')
  const sites = useSites().data?.items
  const { pending, run } = useAction()
  const [editing, setEditing] = useState<CustomRule | 'new' | null>(null)

  const toggle = async (r: CustomRule, enabled: boolean) => {
    if (await run(r.id, () => api.put(`/rules/custom/${r.id}`, { enabled }), `「${r.name}」已${enabled ? '启用' : '停用'}`))
      q.setData((d) => ({ items: (d.items ?? []).map((x) => (x.id === r.id ? { ...x, enabled } : x)) }))
  }
  const remove = async (r: CustomRule) => {
    const ok = await confirmAction({ title: `删除规则「${r.name}」？`, body: '删除后立即停止生效。此操作无法撤销，如只需暂停，可以改为停用。', action: '删除规则', danger: true })
    if (ok && (await run('del', () => api.del(`/rules/custom/${r.id}`), `已删除规则「${r.name}」`))) void q.reload()
  }

  return (
    <>
      <Panel
        title="自定义规则"
        icon={SlidersHorizontal}
        color="--engine-custom"
        actions={
          <WriteOnly>
            <Button variant="primary" icon={Plus} onClick={() => setEditing('new')}>
              新建规则
            </Button>
          </WriteOnly>
        }
        bodyClass=""
      >
        <Async q={q} skeleton={<div className="p-5"><SkeletonRows /></div>}>
          {({ items }) =>
            !items?.length ? (
              <Empty icon={SlidersHorizontal} title="还没有自定义规则" action={<WriteOnly><Button icon={Plus} onClick={() => setEditing('new')}>新建规则</Button></WriteOnly>}>
                例如只允许办公网段访问 /admin，或拦截指定的 User-Agent。在攻击日志中加白也会在这里生成规则。
              </Empty>
            ) : (
              <div className="overflow-x-auto">
                <table className="tbl tbl-pinned min-w-[720px]">
                  <caption className="sr-only">自定义规则，按优先级排列</caption>
                  <thead>
                    <tr>
                      <th scope="col">启用</th>
                      <th scope="col" className="text-right!" title="数字小的先匹配">优先级</th>
                      <th scope="col">名称</th>
                      <th scope="col" className="w-2/5">条件</th>
                      <th scope="col">动作</th>
                      <th scope="col">
                        <span className="sr-only">操作</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...items]
                      .sort((a, b) => a.priority - b.priority)
                      .map((r) => {
                        const a = actionOf(r.action)
                        return (
                          <tr key={r.id}>
                            <td>
                              <Switch checked={r.enabled} disabled={readOnly || !!pending} onChange={(v) => toggle(r, v)} label={`启用规则 ${r.name}`} />
                            </td>
                            <td className="num text-right">{r.priority}</td>
                            <td className="max-w-60 [overflow-wrap:anywhere]">
                              <span className="font-medium">{r.name}</span>
                              <span className="block text-xs text-ink-2">{siteName(sites, r.site_id)}{!!r.excluded_bindings?.length && ` · 已排除 ${r.excluded_bindings.length} 个绑定`}</span>
                            </td>
                            <td className="[overflow-wrap:anywhere]">
                              {(r.conditions ?? []).map((c, i) => (
                                <span key={i} className="block">
                                  {i > 0 && <span className="text-ink-3">{r.logic === 'OR' ? '或 ' : '且 '}</span>}
                                  {describe(c)}
                                </span>
                              ))}
                            </td>
                            <td>
                              <Badge tone={a.tone}>{a.label}</Badge>
                            </td>
                            <td className="text-right whitespace-nowrap">
                              <WriteOnly><IconButton label={`编辑 ${r.name}`} icon={Pencil} onClick={() => setEditing(r)} /></WriteOnly>
                              <WriteOnly><IconButton label={`删除 ${r.name}`} icon={Trash2} danger onClick={() => remove(r)} /></WriteOnly>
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
      </Panel>
      {editing && <RuleForm rule={editing === 'new' ? null : editing} onClose={() => setEditing(null)} onSaved={q.reload} />}
    </>
  )
}

type Draft = Omit<CustomRule, 'id' | 'generated_seclang' | 'conditions'> & { conditions: RuleCondition[] }

const BLANK: RuleCondition = { field: 'uri', operator: 'prefix', key: '', value: '' }

function conditionValueError(c: RuleCondition): string | false {
  if (c.operator === 'cidr') return !validIpCidr(c.value.trim(), true) && '请填写带前缀的网段，例如 10.0.0.0/8'
  if (c.operator === 'regex') {
    if (!c.value) return '请填写正则表达式'
    // 服务端使用 RE2，这里只排除它不支持的写法，其余语法由服务端校验
    return /\(\?(=|!|<=|<!)|\\[1-9]/.test(c.value) && '不支持环视和反向引用，请改写表达式'
  }
  if (c.field === 'ip' && ['eq', 'neq'].includes(c.operator)) return !validIpCidr(c.value.trim()) || c.value.includes('/') ? '请填写单个 IP，网段请改用「属于网段」' : false
  // 「等于空」用于匹配空值，其余空值会匹配所有请求
  return !c.value && !['eq', 'neq'].includes(c.operator) && '请填写匹配内容'
}

function validateRule(f: Draft): Errors {
  return collect({
    name: !f.name.trim() && '请填写规则名称',
    priority: !Number.isInteger(f.priority) && '请填写整数',
    status_code: f.action === 'block' && !inRange(f.status_code, 400, 599) && '请填写 400 到 599',
    ...Object.fromEntries(
      f.conditions.flatMap((c, i) => [
        [`key${i}`, c.field === 'header' && !c.key.trim() && '请填写请求头名称'],
        [`value${i}`, conditionValueError(c)],
      ]),
    ),
  })
}

function RuleForm({ rule, onClose, onSaved }: { rule: CustomRule | null; onClose: () => void; onSaved: () => void }) {
  const bindings = (useSites().data?.items ?? []).flatMap(s => (s.domains ?? []).filter(domain => /^[a-z0-9.-]+$/.test(domain)).map(domain => ({site_id: s.id, domain, port: s.listen_port, name: s.name})))
  const [initial] = useState<Draft>(() => {
    if (!rule) return { name: '', enabled: true, priority: 100, site_id: '', logic: 'AND', conditions: [BLANK], action: 'block', status_code: 403 }
    const { name, enabled, priority, site_id, logic, action, status_code } = rule
    return { excluded_bindings: rule.excluded_bindings ?? [], name, enabled, priority, site_id, logic, action, status_code: status_code || 403, conditions: rule.conditions?.length ? rule.conditions.map((c) => ({ ...BLANK, ...c })) : [BLANK] }
  })
  const generated = rule?.id.startsWith('whitelist-')
  return (
    <FormDialog<Draft>
      title={rule ? `编辑规则「${rule.name}」` : '新建自定义规则'}
      subtitle={generated ? '由攻击日志加白生成。修改动作、站点或条件可能使例外失效。' : undefined}
      placement="right"
      width="64rem"
      initial={initial}
      validate={validateRule}
      save={(f) => {
        const body = {
          ...f,
          name: f.name.trim(),
          conditions: f.conditions.map((c) => ({ ...c, key: ['header', 'query'].includes(c.field) ? c.key.trim() : '', value: c.field === 'ip' ? c.value.trim() : c.value })),
        }
        return rule ? api.put(`/rules/custom/${rule.id}`, body) : api.post('/rules/custom', body)
      }}
      submitLabel={rule ? '保存规则' : '创建规则'}
      success={rule ? '规则已保存并生效' : '规则已创建并生效'}
      onClose={onClose}
      onSaved={onSaved}
    >
      {(f, set, err) => {
        const setCondition = (i: number, patch: Partial<RuleCondition>) => set({ conditions: f.conditions.map((c, j) => (j === i ? { ...c, ...patch } : c)) })
        const seclang = toSecLang(f)
        return (
          <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
            <div className="module-stack">
              <FieldGroup title="规则与范围" className="sm:grid-cols-[minmax(0,1fr)_minmax(0,12rem)_7rem]">
                <Field label="规则名称" required error={err.name}>
                  <input className="input" maxLength={80} value={f.name} onChange={(e) => set({ name: e.target.value })} />
                </Field>
                <Field label="生效站点">
                  <SiteSelect value={f.site_id} onValue={(site_id) => set({ site_id, excluded_bindings: [] })} />
                </Field>
                <Field label="优先级" required error={err.priority} hint="数字小的先匹配">
                  <NumberInput value={f.priority} onValue={(priority) => set({ priority })} />
                </Field>
              </FieldGroup>

              {!generated && (!f.site_id || f.site_id === '*') && (
                <details>
                  <summary className="cursor-pointer text-sm">排除站点域名（{f.excluded_bindings?.length ?? 0}）</summary>
                  <p className="my-2 text-xs text-ink-3">仅当请求域名与指定站点的绑定完全一致时跳过本规则。其他规则继续生效。</p>
                  <div className="grid max-h-56 gap-2 overflow-auto">
                    {bindings.map(({site_id,domain,port,name}) => {
                      const selected = f.excluded_bindings ?? []
                      const rest = selected.filter(b => b.site_id !== site_id || b.domain !== domain)
                      return <label key={site_id + '/' + domain} className="flex items-center gap-2 text-sm">
                        <input type="checkbox" aria-label={domain + ':' + port + ' ' + name} checked={rest.length !== selected.length}
                          onChange={e => set({excluded_bindings: e.target.checked ? [...rest,{site_id,domain}] : rest})} />
                        {domain}:{port} · {name}
                      </label>
                    })}
                    {f.excluded_bindings?.map(b => bindings.some(v => v.site_id === b.site_id && v.domain === b.domain) ? null :
                      <Button small key={b.site_id + '/' + b.domain} onClick={() => set({excluded_bindings: f.excluded_bindings?.filter(v => v !== b)})}>移除失效绑定 {b.domain}</Button>)}
                  </div>
                </details>
              )}
              <FieldGroup title="匹配条件">
                <div>
                  <Segmented<Draft['logic']>
                    label="条件关系"
                    value={f.logic}
                    options={[
                      { value: 'AND', label: '满足全部（AND）' },
                      { value: 'OR', label: '满足任一（OR）' },
                    ]}
                    onChange={(logic) => set({ logic })}
                  />
                </div>
                <ul className="divide-y divide-line rounded-control border border-line-strong">
                  {f.conditions.map((c, i) => (
                    <li key={i} className="flex items-start gap-1 p-3">
                      <ConditionRow c={c} keyError={err[`key${i}`]} valueError={err[`value${i}`]} onChange={(patch) => setCondition(i, patch)} />
                      <IconButton
                        label={`移除第 ${i + 1} 个条件`}
                        icon={X}
                        className="mt-5.5"
                        disabled={f.conditions.length === 1}
                        onClick={() => set({ conditions: f.conditions.filter((_, j) => j !== i) })}
                      />
                    </li>
                  ))}
                </ul>
                <Button small className="justify-self-start" icon={Plus} onClick={() => set({ conditions: [...f.conditions, BLANK] })}>
                  添加条件
                </Button>
              </FieldGroup>

              <FieldGroup title="命中后动作">
                <div>
                  <Segmented<CustomRule['action']> label="命中后动作" value={f.action} options={ACTIONS} onChange={(action) => set({ action })} />
                  <p className="mt-1 text-xs text-ink-3">{actionOf(f.action).hint}</p>
                </div>
                {f.action === 'block' && (
                  <Field label="返回状态码" error={err.status_code} className="w-40">
                    <NumberInput min={400} max={599} value={f.status_code} onValue={(status_code) => set({ status_code })} />
                  </Field>
                )}
                <Switch showLabel label="启用规则" checked={f.enabled} onChange={(enabled) => set({ enabled })} />
              </FieldGroup>
            </div>

            <section aria-label="SecLang 预览" className="flex min-w-0 flex-col gap-2 lg:sticky lg:top-0 lg:self-start">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold">SecLang 预览</h3>
                <CopyButton text={seclang} what="SecLang 规则" />
              </div>
              <pre className="num overflow-x-auto rounded-control border border-line bg-code p-3 text-xs leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">{seclang}</pre>
              <p className="text-xs text-ink-3">随表单实时更新，供核对和迁移使用。实际匹配由内置规则引擎按左侧条件执行。</p>
            </section>
          </div>
        )
      }}
    </FormDialog>
  )
}

interface ConditionProps {
  c: RuleCondition
  keyError?: string
  valueError?: string
  onChange: (patch: Partial<RuleCondition>) => void
}

function ConditionRow({ c, keyError, valueError, onChange }: ConditionProps) {
  const hasKey = c.field === 'header' || c.field === 'query'
  const operators = Object.entries(OPERATORS).filter(([op]) => op !== 'cidr' || c.field === 'ip')
  const changeField = (field: string) =>
    onChange({ field, key: '', value: field === 'method' ? 'GET' : '', operator: field === 'ip' ? 'cidr' : ['method', 'ja3', 'ja4'].includes(field) || c.operator === 'cidr' ? 'eq' : c.operator })
  return (
    <div className="grid min-w-0 flex-1 grid-cols-2 gap-2 sm:grid-cols-6">
      <Field label="字段" className="sm:col-span-2">
        <Select value={c.field} onValue={changeField}>
          {Object.entries(FIELDS).map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
          {!FIELDS[c.field] && <option value={c.field}>{c.field === 'rule_id' ? '规则 ID' : c.field}</option>}
        </Select>
      </Field>
      <Field label="关系" className="sm:col-span-2">
        <Select value={c.operator} onValue={(choice) => onChange({ operator: choice })}>
          {operators.map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </Select>
      </Field>
      {hasKey && (
        <Field label={c.field === 'header' ? '请求头名称' : '参数名'} required={c.field === 'header'} error={keyError} className="col-span-2">
          <input className="input num" spellCheck={false} placeholder={c.field === 'header' ? 'X-Api-Key' : '留空匹配整个查询串'} value={c.key} onChange={(e) => onChange({ key: e.target.value })} />
        </Field>
      )}
      <Field label="匹配内容" error={valueError} hint={c.field === 'body' ? '只检查请求体前 16KB' : undefined} className={hasKey ? 'col-span-2 sm:col-span-6' : 'col-span-2'}>
        {c.field === 'method' && ['eq', 'neq'].includes(c.operator) ? (
          <Select className="num" value={c.value} onValue={(choice) => onChange({ value: choice })}>
            {[...new Set([...METHODS, c.value])].map((m) => (
              <option key={m}>{m}</option>
            ))}
          </Select>
        ) : (
          <input className="input num" spellCheck={false} placeholder={c.operator === 'cidr' ? '10.0.0.0/8' : PLACEHOLDER[c.field]} value={c.value} onChange={(e) => onChange({ value: e.target.value })} />
        )}
      </Field>
    </div>
  )
}
