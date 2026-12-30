import { Select } from '../../components/Select'
import { FileJson, Network, Upload } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { confirmDiscard } from '../../components/Feedback'
import { SaveBar } from '../../components/SaveBar'
import { useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, Empty, Field, Panel, Segmented, Switch } from '../../components/ui'
import { WriteFields } from '../../lib/access'
import { api, qs } from '../../lib/api'
import { collect } from '../../lib/form'
import { inventoryNotice, type InventoryState } from '../../lib/nodeReport'
import { int } from '../../lib/format'
import { useDebounced, useForm, useQuery } from '../../lib/hooks'
import { toast } from '../../lib/toast'
import type { APIEndpoint, APISchema } from '../../lib/types'
import { NoSites } from './WaitingRoomTab'

export function APIShieldTab() {
  const sites = useSites()
  const [selection, setSelection] = useState('')
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const changeSite = async (id: string) => {
    if (dirty && !(await confirmDiscard())) return
    setDirty(false)
    setSelection(id)
  }
  return (
    <Async q={sites}>
      {(list) => {
        const site = list?.items?.find((s) => s.id === selection) ?? list?.items?.[0]
        if (!site?.id) return <NoSites />
        return (
          <div className="module-stack">
            <div className="flex flex-wrap items-center gap-3">
              <label htmlFor="api-site" className="text-[13px] font-medium text-ink-2">
                防护站点
              </label>
              <Select id="api-site" className="max-w-xs" disabled={saving} value={site.id} onValue={changeSite}>
                {list.items?.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name || s.id}
                  </option>
                ))}
              </Select>
            </div>
            <SiteShield key={site.id} siteId={site.id} onDirty={setDirty} onSaving={setSaving} />
          </div>
        )
      }}
    </Async>
  )
}

interface EditorProps {
  siteId: string
  onDirty: (dirty: boolean) => void
  onSaving: (saving: boolean) => void
}

function SiteShield({ siteId, onDirty, onSaving }: EditorProps) {
  const [search, setSearch] = useState('')
  const [shadow, setShadow] = useState(false)
  const query = useDebounced(search.trim(), 250)
  const endpoints = useQuery<InventoryState & { items?: APIEndpoint[] | null; total?: number; shadow_count?: number }>(
    '/api-shield/endpoints' + qs({ site_id: siteId, q: query, shadow_only: String(shadow) }),
    { interval: 3000, resetOnChange: true },
  )
  const notice = endpoints.data ? inventoryNotice(endpoints.data) : ''
  const schema = useQuery<APISchema>(`/api-shield/schemas/${encodeURIComponent(siteId)}`)
  return (
    <>
      <Panel
        title={
          <span className="flex flex-wrap items-center gap-2">
            自动发现的 API 资产
            {endpoints.data?.total != null && <Badge mono>{endpoints.data.state === 'partial' && '小计 '}{int(endpoints.data.total)}</Badge>}
            {endpoints.data?.shadow_count != null && <Badge tone="warn">影子 API · {int(endpoints.data.shadow_count)}</Badge>}
          </span>
        }
        icon={Network}
        bodyClass=""
        actions={
          <div className="flex flex-wrap items-center gap-3">
            <input type="search" aria-label="搜索 API" className="input sm:w-60" placeholder="搜索方法或路径" value={search} onChange={(e) => setSearch(e.target.value)} />
            <Switch label="仅看影子 API" showLabel checked={shadow} onChange={setShadow} />
          </div>
        }
      >
        <Async q={endpoints}>
          {(data) => (
            <>
              {notice && (
                <div role="status" className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-[13px] text-warn-text">
                  {notice}
                  <Button small variant="ghost" disabled={endpoints.loading} onClick={endpoints.reload}>刷新</Button>
                </div>
              )}
              {!data.items?.length ? !notice && (
                <Empty icon={Network} title={query || shadow ? '未找到匹配的 API' : '尚未发现 API'}>
                  {query || shadow ? '请调整搜索词或关闭影子 API 筛选。' : '站点收到请求后，列表会自动更新。'}
                </Empty>
              ) : (
                <div className="max-h-[27rem] overflow-auto" aria-busy={endpoints.loading}>
                  <table className="tbl min-w-[680px]">
                    <caption className="sr-only">已发现的 API 资产</caption>
                    <thead>
                      <tr>
                        {['方法', '路径模板', '请求数', '拦截数', '最近状态码', '纳管状态'].map((label) => (
                          <th scope="col" key={label}>
                            {label}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((row) => (
                        <tr key={`${row.method}-${row.path_template}`}>
                          <td>
                            <Badge tone="cyber" mono>
                              {row.method || '—'}
                            </Badge>
                          </td>
                          <td className="num max-w-md break-all">{row.path_template || '—'}</td>
                          <td className="num">{int(row.requests)}</td>
                          <td className="num">{int(row.blocked)}</td>
                          <td className="num">{row.last_status || '—'}</td>
                          <td>{row.shadow ? <Badge tone="warn">影子 API</Badge> : row.in_schema ? <Badge tone="accent">已纳管</Badge> : <Badge>未纳管</Badge>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </Async>
      </Panel>
      <Panel title="OpenAPI Schema 严格校验" icon={FileJson}>
        <Async q={schema}>{(data) => <WriteFields><SchemaEditor siteId={siteId} initial={data} onDirty={onDirty} onSaving={onSaving} onSaved={endpoints.reload} /></WriteFields>}</Async>
      </Panel>
    </>
  )
}

const verbs = new Set(['get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'trace'])

function inspectSpec(raw: string) {
  if (!raw.trim()) return { count: 0, error: '' }
  try {
    const spec = JSON.parse(raw)
    if (!/^3\.0(\.\d+)?$/.test(spec?.openapi) || !spec?.paths || typeof spec.paths !== 'object' || Array.isArray(spec.paths)) {
      return { count: 0, error: '请提供包含 paths 的 OpenAPI 3.0 JSON 文档' }
    }
    let count = 0
    for (const [path, item] of Object.entries(spec.paths)) {
      if (!path.startsWith('/') || !item || typeof item !== 'object') continue
      count += Object.entries(item).filter(([verb, op]) => verbs.has(verb) && op && typeof op === 'object' && !Array.isArray(op)).length
    }
    return { count, error: '' }
  } catch {
    return { count: 0, error: 'JSON 格式有误，请检查引号、逗号和括号' }
  }
}

function SchemaEditor({ siteId, initial, onDirty, onSaving, onSaved }: EditorProps & { initial: APISchema; onSaved: () => void }) {
  const file = useRef<HTMLInputElement>(null)
  const [uploading, setUploading] = useState(false)
  const inspect = useCallback(
    (raw: string) => {
      // 保留服务端已有的 YAML 或手动路由，编辑 JSON 后由服务端重新生成 routes。
      if (raw === (initial?.raw_spec ?? '') && initial?.routes?.length) return { count: initial.routes.length, error: '' }
      return inspectSpec(raw)
    },
    [initial],
  )
  const form = useForm(
    {
      enabled: initial?.enabled ?? false,
      strict_mode: initial?.strict_mode ?? false,
      action: initial?.action ?? 'observe',
      raw_spec: initial?.raw_spec ?? '',
    },
    (f) => {
      const result = inspect(f.raw_spec)
      return collect({ raw_spec: result.error || (f.enabled && !result.count && '请先导入至少一条有效路由') })
    },
  )
  const { f, set } = form
  useEffect(() => onDirty(form.dirty), [form.dirty, onDirty])
  const unchanged = f.raw_spec === (initial?.raw_spec ?? '')
  const preview = useMemo(() => inspect(f.raw_spec), [inspect, f.raw_spec])
  const upload = async (input: HTMLInputElement) => {
    const selected = input.files?.[0]
    input.value = ''
    if (!selected) return
    setUploading(true)
    try {
      const text = await selected.text()
      const result = inspectSpec(text)
      if (result.error || !text.trim()) return toast.error(result.error || '文件为空')
      set({ raw_spec: text })
    } catch {
      toast.error('无法读取文件，请重新选择')
    } finally {
      setUploading(false)
    }
  }
  return (
    <form
      ref={form.ref}
      className="space-y-4"
      onSubmit={async (e) => {
        e.preventDefault()
        onSaving(true)
        const saved = await form.submit(
          (body) =>
            api.put(`/api-shield/schemas/${encodeURIComponent(siteId)}`, {
              ...body,
              routes: unchanged ? (initial?.routes ?? []) : [],
            }),
          'API 校验配置已保存',
        )
        onSaving(false)
        if (saved) onSaved()
      }}
    >
      <fieldset disabled={form.pending || uploading} className="grid min-w-0 items-start gap-5 lg:grid-cols-[minmax(15rem,1fr)_2fr]">
        <div className="space-y-4">
          <Switch label="启用 Schema 校验" showLabel checked={f.enabled} onChange={(enabled) => set({ enabled })} />
          <div className="border-y border-line py-4">
            <Switch label="严格模式" showLabel checked={f.strict_mode} onChange={(strict_mode) => set({ strict_mode })} />
            <p className="mt-1 text-[13px] text-ink-2">未声明的请求方法或路径会标记为影子 API，按下方动作处理。</p>
          </div>
          <Segmented
            label="处理动作"
            value={f.action}
            onChange={(action) => set({ action })}
            options={[
              { value: 'observe', label: '观察' },
              { value: 'block', label: '拦截' },
            ]}
          />
          {f.enabled && f.strict_mode && f.action === 'block' && <p className="text-[13px] text-warn-text">未列入规范的 API 将被拦截，请先核对路由范围。</p>}
        </div>
        <div className="min-w-0 space-y-2">
          <Field label="OpenAPI 3.0 JSON" error={preview.error || form.errors.raw_spec}>
            <textarea
              className="input num text-[13px]!"
              placeholder="粘贴 OpenAPI 文档，或从本地导入 JSON 文件"
              spellCheck={false}
              rows={10}
              value={f.raw_spec}
              onChange={(e) => set({ raw_spec: e.target.value })}
            />
          </Field>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <input type="file" ref={file} hidden accept=".json,application/json" onChange={(e) => upload(e.target)} />
            <Button small icon={Upload} loading={uploading} onClick={() => file.current?.click()}>
              上传 JSON
            </Button>
            <span role="status" className="text-[13px] text-ink-2">
              已解析 <span className="num font-medium text-ink">{int(preview.count)}</span> 条路由
            </span>
          </div>
        </div>
      </fieldset>
      <SaveBar form={{ ...form, pending: form.pending || uploading }} label="保存校验配置" />
    </form>
  )
}
