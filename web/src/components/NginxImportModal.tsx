import { Info, Lock, ScanSearch, Upload } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useAccess } from '../lib/access'
import { api, ApiError, errorText } from '../lib/api'
import { hasStatic, routeLabel } from '../lib/routes'
import { upstreams } from '../lib/site'
import { toast } from '../lib/toast'
import type { FleetNode, NginxImportCandidate, NginxImportPlan, Site } from '../lib/types'
import { Dialog } from './Dialog'
import { Badge, Button, Field, Switch } from './ui'

interface Props {
  nodes: FleetNode[]
  onClose: () => void
  onImported: (items?: Site[]) => void
}

const example = `server {
    listen 443 ssl;
    server_name app.example.com;
    root /srv/www/dist;
    location / {
        try_files $uri $uri/ /index.html;
    }
    location /api/ {
        proxy_pass http://127.0.0.1:3000;
    }
}`

function selectable(c: NginxImportCandidate) {
  return c.supported && !!c.site.domains?.length && (!!c.site.routes?.length || !!upstreams(c.site).length)
}

function recommendedIds(candidates: NginxImportCandidate[]) {
  return new Set(candidates.filter((c) => c.recommended && !c.conflicts?.length && selectable(c)).map((c) => c.id))
}

function Warnings({ items }: { items?: string[] }) {
  if (!items?.length) return null
  return (
    <ul className="list-disc space-y-1 rounded-control bg-warn-soft py-2 pr-3 pl-7 text-[13px] break-words text-warn-text">
      {items.map((message, i) => <li key={i}>{message}</li>)}
    </ul>
  )
}

function CandidateRow({ candidate: c, checked, onChange }: {
  candidate: NginxImportCandidate
  checked: boolean
  onChange: (checked: boolean) => void
}) {
  const { site } = c
  const domains = site.domains?.join(', ') || site.name || '未指定域名'
  const targets = upstreams(site)
  return (
    <li className="space-y-2 rounded-card border border-line bg-surface p-3">
      <label className="flex items-start gap-2.5">
        <input type="checkbox" className="mt-0.5 size-4 shrink-0 accent-(--accent-solid)" checked={checked}
          disabled={!selectable(c)} onChange={(e) => onChange(e.target.checked)} />
        <span className="flex min-w-0 flex-wrap items-center gap-1.5">
          <span className="font-medium [overflow-wrap:anywhere]">{domains}</span>
          <Badge mono>:{site.listen_port}</Badge>
          {site.tls_enabled && <Badge tone="accent" icon={Lock}>HTTPS</Badge>}
          {c.redirect_merged && <Badge tone="accent">已合并 80→443 跳转</Badge>}
          {c.cert_imported && <Badge>已读取证书</Badge>}
          {!c.supported ? <Badge tone="warn">不支持自动迁移</Badge> : c.recommended && !c.conflicts?.length && <Badge tone="accent">推荐</Badge>}
        </span>
      </label>
      <div className="space-y-2 pl-6.5 text-[13px] text-ink-2 [overflow-wrap:anywhere]">
        {!!site.routes?.length && (
          <ul className="space-y-1.5">
            {site.routes.map((r, i) => (
              <li key={i}>
                <Badge tone={r.root ? 'accent' : 'cyber'}>{r.root ? r.alias ? 'alias' : 'root' : '代理'}</Badge>{' '}
                <code>{routeLabel(r)}</code>{' '}
                <span className="text-xs text-ink-2">
                  {r.root ? `首页 ${r.index || 'index.html'}${r.spa ? ' · SPA 回退' : ''}${r.cache_seconds ? ` · 缓存 ${r.cache_seconds} 秒` : ''}`
                    : `${r.strip_prefix ? '替换匹配路径' : '保留原路径'}${(r.upstreams?.length ?? 0) > 1 ? ` · 权重 ${r.upstreams?.map((n) => n.weight ?? 1).join(' / ')}` : ''}`}
                </span>
              </li>
            ))}
          </ul>
        )}
        {!!targets.length && <div className="flex flex-wrap gap-x-3">
          <span>默认上游{targets.length > 1 && `（${targets.length} 个）`}</span>
          <div>
            {targets.map(({ url, weight }, i) => (
              <div key={i}><code>{url}</code>{(targets.length > 1 || (weight ?? 1) > 1) && `（权重 ${weight ?? 1}）`}</div>
            ))}
          </div>
        </div>}
        {c.conflicts?.map((message, i) => (
          <div key={i} className="flex items-start gap-2 text-danger-text"><Badge tone="danger">冲突</Badge>{message}</div>
        ))}
        <Warnings items={c.warnings} />
      </div>
    </li>
  )
}

export function NginxImportModal({ nodes, onClose, onImported }: Props) {
  const fileInput = useRef<HTMLInputElement>(null)
  const editor = useRef<HTMLTextAreaElement>(null)
  const summary = useRef<HTMLParagraphElement>(null)
  const alert = useRef<HTMLDivElement>(null)
  const [config, setConfig] = useState('')
  const [mode, setMode] = useState<'observe' | 'protect'>('observe')
  const [enabled, setEnabled] = useState(false)
  const [nodeId, setNodeId] = useState('')
  const [plan, setPlan] = useState<NginxImportPlan | null>(null)
  const [selected, setSelected] = useState(new Set<string>())
  const [pending, setPending] = useState<'read' | 'preview' | 'scan' | 'apply' | null>(null)
  const [error, setError] = useState('')
  const { admin } = useAccess()
  const candidates = plan?.candidates ?? []
  const busy = pending !== null

  useEffect(() => {
    if (error) alert.current?.focus()
    else if (!pending) (plan ? summary : editor).current?.focus()
  }, [plan, error, pending])

  async function run(action: NonNullable<typeof pending>, task: () => Promise<void>) {
    setPending(action)
    setError('')
    try {
      await task()
    } catch (e) {
      setError(e instanceof ApiError && e.status === 403
        ? `权限不足（403）。静态目录、本机或内网上游请联系超级管理员导入。服务端提示：${e.message}`
        : errorText(e))
    } finally {
      setPending(null)
    }
  }

  function readFiles(files: File[]) {
    if (!files.length) return
    void run('read', async () => {
      const parts = await Promise.all(files.map(async (file) => {
        const name = file.name.replace(/[\r\n]/g, ' ')
        const content = await file.text()
        if (!content.trim()) throw new Error(`文件「${name}」为空`)
        return `# --- ${name} ---\n${content}`
      }))
      setConfig((previous) => [previous, ...parts].filter(Boolean).join('\n\n'))
    })
  }

  const preview = () => run('preview', async () => {
    const result = await api.post<NginxImportPlan>('/sites/import/nginx/preview', {
      config, default_mode: mode, default_enabled: enabled, node_id: nodeId,
    })
    setSelected(recommendedIds(result.candidates ?? []))
    setPlan(result)
  })

  const scanLocal = () => run('scan', async () => {
    const result = await api.post<NginxImportPlan>('/sites/import/nginx/scan-local', {
      default_mode: mode, default_enabled: enabled, node_id: nodeId,
    })
    setSelected(recommendedIds(result.candidates ?? []))
    setPlan(result)
  })

  const apply = () => run('apply', async () => {
    const sites = candidates.filter((c) => selected.has(c.id)).map((c) => ({ ...c.site, mode, enabled, node_id: nodeId }))
    const result = await api.post<{ imported: number; items: Site[] }>('/sites/import/nginx/apply', { sites })
    toast.ok(`已成功导入 ${result.imported} 个站点`)
    onImported(result.items ?? [])
    onClose()
  })

  return (
    <Dialog
      title="从 Nginx 导入"
      subtitle={plan ? '2 / 2　预览解析结果与勾选导入' : '1 / 2　粘贴或上传 Nginx 配置'}
      width="46rem"
      onClose={() => { if (pending !== 'apply') onClose() }}
      footer={plan ? (
        <>
          <Button disabled={busy} onClick={() => { setError(''); setPlan(null) }}>返回修改配置</Button>
          <Button variant="primary" loading={pending === 'apply'} disabled={!selected.size} onClick={apply}>
            导入已选站点 ({selected.size})
          </Button>
        </>
      ) : (
        <>
          <Button onClick={onClose}>取消</Button>
          <Button variant="primary" loading={pending === 'preview'} disabled={busy || !config.trim()} onClick={preview}>解析配置</Button>
        </>
      )}
    >
      {error && <div ref={alert} tabIndex={-1} role="alert" className="mb-3 rounded-control bg-danger-soft p-3 text-sm break-words text-danger-text">{error}</div>}
      {plan ? (
        <fieldset disabled={busy} className="min-w-0 space-y-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p ref={summary} tabIndex={-1} aria-live="polite">
              共识别 {candidates.length} 个 server 块，可迁移 {candidates.filter(selectable).length} 个，已选 {selected.size} 个
            </p>
            <Button small disabled={!candidates.length} onClick={() => setSelected(recommendedIds(candidates))}>全选推荐项</Button>
          </div>
          <Warnings items={plan.warnings} />
          {candidates.some((c) => hasStatic(c.site.routes)) && (
            <p className="rounded-control bg-subtle p-3 text-[13px] text-ink-2">
              仅导入目录配置。请确认每个目标节点已有前端文件，且墨关服务可读取目录。路径前的 = 表示精确匹配。
            </p>
          )}
          {!candidates.length && <p className="py-6 text-center text-ink-2">未找到站点，请返回并粘贴包含 server 块的配置。</p>}
          <ul className="space-y-2">
            {candidates.map((c) => (
              <CandidateRow key={c.id} candidate={c} checked={selected.has(c.id)} onChange={(checked) => {
                const next = new Set(selected)
                if (checked) next.add(c.id)
                else next.delete(c.id)
                setSelected(next)
              }} />
            ))}
          </ul>
        </fieldset>
      ) : (
        <fieldset disabled={busy} className="min-w-0 space-y-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <input ref={fileInput} hidden type="file" multiple accept=".conf,.nginx,.txt" onChange={(e) => {
                readFiles(Array.from(e.target.files ?? []))
                e.target.value = ''
              }} />
              <Button small icon={Upload} loading={pending === 'read'} onClick={() => fileInput.current?.click()}>上传配置文件</Button>
              {admin && (
                <Button small variant="primary" icon={ScanSearch} loading={pending === 'scan'} onClick={scanLocal}>扫描本机 Nginx</Button>
              )}
              <span className="text-xs text-ink-3">支持多选 .conf、.nginx、.txt 或一键扫描本机标准目录</span>
            </div>
            <textarea ref={editor} aria-label="Nginx 配置" className="input resize-y font-mono! md:text-[13px]! leading-5" rows={10}
              spellCheck={false} placeholder={example} value={config} onChange={(e) => setConfig(e.target.value)} />
          </div>
          <div className="flex flex-wrap items-start gap-3">
            <Field label="默认防护模式" className="min-w-40 flex-1">
              <select className="input" value={mode} onChange={(e) => setMode(e.target.value === 'protect' ? 'protect' : 'observe')}>
                <option value="observe">观察模式（推荐）</option>
                <option value="protect">防护模式</option>
              </select>
            </Field>
            {nodes.length > 0 && (
              <Field label="目标节点" className="min-w-36 flex-1">
                <select className="input" value={nodeId} onChange={(e) => setNodeId(e.target.value)}>
                  <option value="">本机（主控）</option>
                  {nodes.map((node) => <option key={node.id} value={node.id}>{node.name || node.id}</option>)}
                  <option value="*">全网节点</option>
                </select>
              </Field>
            )}
            <div className="space-y-1">
              <Switch label="导入后立即启用" showLabel checked={enabled} onChange={setEnabled} />
              <p className={enabled ? 'text-xs text-warn-text' : 'text-xs text-ink-3'}>
                {enabled ? '请先确认 Nginx 已释放监听端口' : '先禁用，停掉 Nginx 后再启用'}
              </p>
            </div>
          </div>
          <div className="flex gap-2 rounded-control bg-subtle p-3 text-[13px] text-ink-2">
            <Info size={15} aria-hidden className="mt-0.5 shrink-0" />
            <p>「扫描本机 Nginx」自动读取本机 <code>/etc/nginx</code>、宝塔与 1Panel 配置；HTTPS 站点默认切换为自动证书（ACME）。如需连本地 SSL 私钥文件一起导入，请在服务器执行 <code>sudo mogate-ctl import-nginx --certs</code>。</p>
          </div>
        </fieldset>
      )}
    </Dialog>
  )
}
