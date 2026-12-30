import { Select } from '../../components/Select'
import { PackageCheck, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { confirmAction } from '../../components/Feedback'
import { FormDialog } from '../../components/FormDialog'
import { useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, Empty, Field, IconButton, Panel, Segmented, Switch } from '../../components/ui'
import { useAccess, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { collect, validHttpUrl } from '../../lib/form'
import { dateTime, int } from '../../lib/format'
import { useAction, useQuery } from '../../lib/hooks'
import type { RulePreset, Site, VirtualPatch } from '../../lib/types'

export function PresetsPatchesTab() {
  const presets = useQuery<{ items?: RulePreset[] | null }>('/rules/presets')
  const sites = useSites()
  return (
    <div className="module-stack">
      <Panel title="常见业务一键防误报预设包" icon={PackageCheck}>
        <p className="mb-4 text-[13px] text-ink-2">预设仅作用于匹配的业务请求，启用后立即生效。Discourse 需单独选择一个站点。</p>
        <Async q={presets}>
          {(data) =>
            !data?.items?.length ? (
              <Empty title="暂无可用预设" icon={PackageCheck} />
            ) : (
              <Async q={sites}>
                {(list) => (
                  <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                    {data.items?.map((item) => (
                      <PresetCard
                        key={item.id}
                        item={item}
                        sites={list?.items ?? []}
                        onSaved={(next) => presets.setData((d) => ({ items: d.items?.map((p) => (p.id === next.id ? next : p)) }))}
                      />
                    ))}
                  </div>
                )}
              </Async>
            )
          }
        </Async>
      </Panel>
      <Patches />
    </div>
  )
}

function PresetCard({ item, sites, onSaved }: { item: RulePreset; sites: Site[]; onSaved: (item: RulePreset) => void }) {
  const { readOnly } = useAccess()
  const [scope, setScope] = useState(item.site_id ?? '')
  const { pending, run } = useAction()
  const discourse = item.id === 'discourse'
  const name = item.name || item.id
  const save = async (enabled: boolean, site_id: string) => {
    const body = { enabled, site_id }
    if (await run('save', () => api.put(`/rules/presets/${encodeURIComponent(item.id)}`, body), `「${name}」预设已更新`)) {
      setScope(site_id)
      onSaved({ ...item, ...body })
    }
  }
  return (
    <article className="flex min-w-0 flex-col gap-3 rounded-card border border-line p-4">
      <header className="flex items-center justify-between gap-2">
        <h3 className="font-semibold break-words">{name}</h3>
        <Switch label={`启用 ${name} 预设`} checked={!!item.enabled} disabled={readOnly || !!pending || !item.id || (discourse && !scope)} onChange={(v) => save(v, scope)} />
      </header>
      <div className="flex-1 space-y-2 text-[13px] text-ink-2 [overflow-wrap:anywhere]">
        {item.description && <p>{item.description}</p>}
        {!!item.paths?.length && <p className="num text-xs">{item.paths.join(' · ')}</p>}
        {!!item.excluded_rules?.length && (
          <p className="text-xs">
            排除规则 <span className="num">{item.excluded_rules.join(' / ')}</span>
          </p>
        )}
      </div>
      <Field label="生效站点">
        <Select
          aria-label={`${name} 生效站点`}
          value={scope}
          disabled={readOnly || !!pending || (discourse && item.enabled)}
          onValue={(next) => {
            if (item.enabled) void save(true, next)
            else setScope(next)
          }}
        >
          <option value="" disabled={discourse}>{discourse ? '请选择论坛站点' : '全部站点'}</option>
          {scope && !sites.some((s) => s.id === scope) && <option value={scope}>原站点不可用</option>}
          {sites.map((s) => (
            <option key={s.id} value={s.id}>
              {discourse ? `${s.name || s.id} · ${s.domains?.[0] ?? ''}:${s.listen_port}` : s.name || s.id}
            </option>
          ))}
        </Select>
      </Field>
      {discourse && item.enabled && <p className="text-xs text-ink-2">如需更换站点，请先关闭此预设。</p>}
    </article>
  )
}

const levels = { critical: 'danger', high: 'warn', medium: 'cyber' } as const

function Patches() {
  const { readOnly } = useAccess()
  const q = useQuery<{ items?: VirtualPatch[] | null }>('/rules/patches')
  const [adding, setAdding] = useState(false)
  const { pending, run } = useAction()
  const change = async (patch: VirtualPatch, operation: 'toggle' | 'delete' | 'sync') => {
    const path = `/rules/patches/${encodeURIComponent(patch.id)}`
    if (
      operation === 'delete' &&
      !(await confirmAction({
        title: `删除「${patch.name || patch.cve || patch.id}」？`,
        body: '删除后补丁将立即停止生效，无法恢复。',
        action: '删除补丁',
        danger: true,
      }))
    )
      return
    const actions = {
      toggle: () => api.put(path, { enabled: !patch.enabled }),
      delete: () => api.del(path),
      sync: () => api.post(`${path}/sync`),
    }
    const message = { toggle: patch.enabled ? '补丁已停用' : '补丁已启用', delete: '补丁已删除', sync: '订阅已同步' }
    if (await run(operation + patch.id, actions[operation], message[operation])) void q.reload()
  }
  return (
    <Panel
      title="CVE 虚拟补丁与规则热订阅"
      icon={ShieldCheck}
      bodyClass=""
      actions={
        <WriteOnly>
          <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
            添加补丁
          </Button>
        </WriteOnly>
      }
    >
      <Async q={q}>
        {(data) =>
          !data?.items?.length ? (
            <Empty icon={ShieldCheck} title="暂无虚拟补丁">
              可粘贴 SecLang 规则或订阅在线规则。
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="tbl tbl-pinned min-w-[760px]">
                <caption className="sr-only">虚拟补丁列表</caption>
                <thead>
                  <tr>
                    {['启用', '补丁 / CVE', '严重程度', '24h 命中', '来源', '上次更新', '操作'].map((h) => (
                      <th scope="col" key={h}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <Switch checked={!!p.enabled} label={`启用补丁 ${p.name || p.id}`} disabled={readOnly || !!pending || q.loading || !p.id} onChange={() => change(p, 'toggle')} />
                      </td>
                      <td className="max-w-64 [overflow-wrap:anywhere]">
                        <p className="font-medium">{p.name || p.id}</p>
                        <span className="num text-xs text-ink-2">{p.cve || '—'}</span>
                      </td>
                      <td>
                        <Badge tone={p.severity ? levels[p.severity] : 'neutral'}>{p.severity || '未分级'}</Badge>
                      </td>
                      <td className="num">{int(p.hits_24h)}</td>
                      <td>{p.builtin ? '内置' : p.source_url ? '在线订阅' : '自定义'}</td>
                      <td className="num text-xs text-ink-2">{dateTime(p.updated_at)}</td>
                      <td>
                        <div className="flex items-center justify-end gap-1">
                          {p.source_url && (
                            <Button small icon={RefreshCw} disabled={readOnly || !!pending || q.loading} loading={pending === 'sync' + p.id} onClick={() => change(p, 'sync')}>
                              立即同步
                            </Button>
                          )}
                          {!p.builtin && p.id && (
                            <IconButton icon={Trash2} danger label={`删除补丁 ${p.name || p.id}`} disabled={readOnly || !!pending || q.loading} onClick={() => change(p, 'delete')} />
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Async>
      {adding && <AddPatch onClose={() => setAdding(false)} onSaved={q.reload} />}
    </Panel>
  )
}

function AddPatch({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const initial = { name: '', cve: '', severity: 'high', source_url: '', seclang: '', source: 'local' }
  return (
    <FormDialog
      title="添加虚拟补丁"
      width="36rem"
      initial={initial}
      submitLabel="添加补丁"
      success="已添加虚拟补丁"
      onClose={onClose}
      onSaved={onSaved}
      validate={(f) =>
        collect({
          name: !f.name.trim() && '请输入补丁名称',
          seclang: f.source === 'local' && !f.seclang.trim() && '请填写 SecLang 规则',
          source_url: f.source === 'remote' && !validHttpUrl(f.source_url.trim()) && '请输入完整的 HTTP 或 HTTPS 地址',
        })
      }
      save={(f) =>
        api.post('/rules/patches', {
          name: f.name.trim(),
          cve: f.cve.trim(),
          severity: f.severity,
          ...(f.source === 'local' ? { seclang: f.seclang.trim() } : { source_url: f.source_url.trim() }),
        })
      }
    >
      {(f, set, err) => (
        <>
          <Field label="补丁名称" required error={err.name}>
            <input className="input" value={f.name} onChange={(e) => set({ name: e.target.value })} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="CVE 编号">
              <input className="input num" placeholder="CVE-2021-44228" value={f.cve} onChange={(e) => set({ cve: e.target.value })} />
            </Field>
            <Field label="严重程度">
              <Select value={f.severity} onValue={(choice) => set({ severity: choice })}>
                {Object.keys(levels).map((l) => (
                  <option key={l}>{l}</option>
                ))}
              </Select>
            </Field>
          </div>
          <Segmented
            label="补丁来源"
            options={[
              { value: 'local', label: '自定义 SecLang' },
              { value: 'remote', label: '在线订阅' },
            ]}
            value={f.source}
            onChange={(source) => set({ source })}
          />
          {f.source === 'local' ? (
            <Field label="SecLang 规则" required error={err.seclang}>
              <textarea className="input num" rows={8} spellCheck={false} value={f.seclang} onChange={(e) => set({ seclang: e.target.value })} />
            </Field>
          ) : (
            <Field label="订阅 URL" required hint="仅订阅可信来源。同步后服务器将重新加载远程规则。" error={err.source_url}>
              <input className="input num" type="url" placeholder="https://" value={f.source_url} onChange={(e) => set({ source_url: e.target.value })} />
            </Field>
          )}
        </>
      )}
    </FormDialog>
  )
}
