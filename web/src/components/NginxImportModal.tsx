import { Info, Lock, ScanSearch, Upload } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useAccess } from '../lib/access'
import { api, ApiError, errorText } from '../lib/api'
import type { DirectiveReport, HeaderRule } from '../lib/web'
import { hasStatic, routeKind, routeLabel } from '../lib/routes'
import { upstreams } from '../lib/site'
import { toast } from '../lib/toast'
import type { FleetNode, NginxImportCandidate, NginxImportPlan, Site } from '../lib/types'
import { Dialog } from './Dialog'
import { Badge, Button, Field, Switch } from './ui'

function RemovedHeaders({ rules }: { rules?: HeaderRule[] }) {
  const names = rules?.filter((h) => h.op === 'remove').map((h) => h.name)
  return names?.length ? <p className="text-xs text-ink-2">回源时移除 <code>{names.join('、')}</code></p> : null
}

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
  return c.supported && !c.conflicts?.length && (!!c.site.stream || !!c.site.domains?.length && (!!c.site.routes?.length || !!upstreams(c.site).length || !!c.site.web?.rewrites?.length))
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

const reportLabels = { converted: '已转换', changed: '行为有差异', skipped: '已跳过', unsupported: '不支持' }

function Report({ rows, label }: { rows?: DirectiveReport[]; label: string }) {
  const [open, setOpen] = useState(false)
  const [review, setReview] = useState(false)
  if (!rows?.length) return null
  const concerns = rows.filter((r) => r.status !== 'converted')
  return (
    <details className="border-t border-line pt-2 text-[13px]" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer font-medium text-ink">{label}（{rows.length} 项{concerns.length ? '，' + concerns.length + ' 项需核对' : ''}）</summary>
      {open && (
        <>
          {!!concerns.length && <div className="mt-2"><Switch showLabel label="只看需核对的指令" checked={review} onChange={setReview} /></div>}
          <ul tabIndex={0} aria-label={label} className="mt-2 max-h-72 divide-y divide-line overflow-auto rounded-control bg-subtle px-3 [overflow-wrap:anywhere]">
            {(review ? concerns : rows).map((r, i) => (
              <li key={i} className="space-y-1 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={r.status === 'unsupported' ? 'danger' : r.status === 'converted' ? 'accent' : 'warn'}>{reportLabels[r.status]}</Badge>
                  <code>{r.directive}</code><span className="text-xs text-ink-2">{r.scope}</span>
                </div>
                {(r.file || !!r.line) && <p className="text-xs text-ink-2">{r.file} {r.line ? '第 ' + r.line + ' 行' : ''}</p>}
                {r.detail && <p>{r.detail}</p>}
              </li>
            ))}
          </ul>
        </>
      )}
    </details>
  )
}

function CandidateRow({ candidate: c, checked, onChange }: {
  candidate: NginxImportCandidate
  checked: boolean
  onChange: (checked: boolean) => void
}) {
  const { site } = c
  const domains = site.stream ? site.name || '四层转发' : site.domains?.join(', ') || site.name || '未指定域名'
  const targets = upstreams(site)
  const ip = site.web?.real_ip
  return (
    <li className="space-y-2 rounded-card border border-line bg-surface p-3">
      <label className="flex items-start gap-2.5">
        <input type="checkbox" className="mt-0.5 size-4 shrink-0 accent-(--accent-solid)" checked={checked}
          disabled={!selectable(c)} onChange={(e) => onChange(e.target.checked)} />
        <span className="flex min-w-0 flex-wrap items-center gap-1.5">
          <span className="font-medium [overflow-wrap:anywhere]">{domains}</span>
          <Badge mono>:{site.listen_port}</Badge>
          {c.supported && !c.recommended && <Badge tone="warn">需核对 · 仅存为禁用草稿</Badge>}
          {site.tls_enabled && <Badge tone="accent" icon={Lock}>HTTPS</Badge>}
          {site.stream && <Badge tone="cyber">{site.stream.protocol.toUpperCase()} 透传</Badge>}
          {c.redirect_merged && <Badge tone="accent">已合并 {site.web?.redirect_port}→{site.listen_port} 跳转（{site.web?.redirect_code || 301}）</Badge>}
          {c.cert_imported && <Badge>已读取证书</Badge>}
          {!c.supported ? <Badge tone="warn">不支持自动迁移</Badge> : c.recommended && !c.conflicts?.length && <Badge tone="accent">推荐</Badge>}
        </span>
      </label>
      <div className="space-y-2 pl-6.5 text-[13px] text-ink-2 [overflow-wrap:anywhere]">
        {!!site.listen_addresses?.length && <p>监听地址 <code>{site.listen_addresses.join('、')}</code></p>}
        {ip && <p>真实 IP 取自 <code>{ip.header}</code>，{ip.recursive ? '递归解析' : '取最后一跳'}。可信代理 <code>{ip.trusted_proxies?.join('、') || '无，仅使用直连地址'}</code></p>}
        {site.stream && (
          <div>
            <p>默认目标 <code>{site.stream.target || '无'}</code></p>
            {site.stream.sni?.map((v) => <div key={v.name}>{v.name} → <code>{v.target}</code></div>)}
            <p className="text-xs text-warn-text">四层转发不适用 HTTP 防护模式。</p>
          </div>
        )}
        <RemovedHeaders rules={site.web?.request_headers} />
        {!!site.routes?.length && (
          <ul className="space-y-1.5">
            {site.routes.map((r, i) => (
              <li key={i}>
                <Badge tone={r.root ? 'accent' : 'cyber'}>{routeKind(r)}</Badge>{' '}
                <code>{routeLabel(r)}</code>{' '}
                <span className="text-xs text-ink-2">
                  {r.root ? `首页 ${r.index || 'index.html'}${r.spa ? ' · SPA 回退' : ''}${r.cache_seconds ? ` · 缓存 ${r.cache_seconds} 秒` : ''}`
                    : r.upstreams?.length ? `${r.strip_prefix ? '替换匹配路径' : '保留原路径'}${(r.upstreams?.length ?? 0) > 1 ? ` · 权重 ${r.upstreams?.map((n) => (n.backup ? '备 ' : '') + (n.weight ?? 1)).join(' / ')}` : ''}` : ''}
                </span>
                <RemovedHeaders rules={r.policy?.request_headers} />
              </li>
            ))}
          </ul>
        )}
        {!!targets.length && <div className="flex flex-wrap gap-x-3">
          <span>默认上游{targets.length > 1 && `（${targets.length} 个）`}</span>
          <div>
            {targets.map(({ url, weight, backup }, i) => (
              <div key={i}><code>{url}</code>{backup && <Badge>备用</Badge>}{(targets.length > 1 || (weight ?? 1) > 1) && `（权重 ${weight ?? 1}）`}</div>
            ))}
          </div>
        </div>}
        {c.conflicts?.map((message, i) => (
          <div key={i} className="flex items-start gap-2 text-danger-text"><Badge tone="danger">冲突</Badge>{message}</div>
        ))}
        <Warnings items={c.warnings} />
        <Report rows={c.report} label="指令转换详情" />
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
  const running = useRef(false)
  const [uncertain, setUncertain] = useState(false)
  const drafts = candidates.filter((c) => !c.recommended && selected.has(c.id)).length

  useEffect(() => {
    if (error) alert.current?.focus()
    else if (!pending) (plan ? summary : editor).current?.focus()
  }, [plan, error, pending])

  async function run(action: NonNullable<typeof pending>, task: () => Promise<void>) {
    if (running.current || uncertain) return
    running.current = true
    setPending(action)
    setError('')
    try {
      await task()
    } catch (e) {
      if (action === 'apply' && (!(e instanceof ApiError) || e.status >= 500 || e.status < 400)) {
        setUncertain(true)
        setError('暂时无法确认导入结果。请关闭此窗口并刷新站点列表，核对后再操作。')
        return
      }
      setError(e instanceof ApiError && e.status === 403
        ? `权限不足（403）。静态目录、高级策略、四层转发和内网上游请联系超级管理员导入。服务端提示：${e.message}`
        : errorText(e))
    } finally {
      running.current = false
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
    const sites = candidates.filter((c) => selected.has(c.id)).map((c) => ({ ...c.site, mode: c.site.stream ? 'bypass' : mode, enabled: c.recommended && enabled, node_id: nodeId }))
    const result = await api.post<{ imported: number; items: Site[] }>('/sites/import/nginx/apply', { sites })
    toast.ok(`已导入 ${result.imported} 个站点${drafts ? `，其中 ${drafts} 个为禁用草稿` : ''}`)
    onImported(result.items ?? [])
    onClose()
  })

  return (
    <Dialog
      title="从 Nginx 导入"
      subtitle={plan ? '2 / 2　预览解析结果与勾选导入' : '1 / 2　粘贴或上传 Nginx 配置'}
      width="46rem"
      onClose={() => {
        if (pending === 'apply') return
        if (uncertain) onImported()
        onClose()
      }}
      footer={uncertain ? <Button onClick={() => { onImported(); onClose() }}>关闭并核对站点</Button> : plan ? (
        <>
          <Button disabled={busy} onClick={() => { setError(''); setPlan(null) }}>返回修改配置</Button>
          <Button variant="primary" loading={pending === 'apply'} disabled={busy || !selected.size || selected.size > 100} onClick={apply}>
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
        <fieldset disabled={busy || uncertain} className="min-w-0 space-y-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p ref={summary} tabIndex={-1} aria-live="polite">
              共识别 {candidates.length} 个 server 块，可迁移 {candidates.filter(selectable).length} 个，已选 {selected.size} 个
            </p>
            <Button small disabled={!candidates.length} onClick={() => setSelected(recommendedIds(candidates))}>全选推荐项</Button>
          </div>
          <p role="status" className="text-[13px] text-ink-2">
            {selected.size > 100 ? '每次最多导入 100 个站点，请减少勾选。' : `导入后启用 ${enabled ? selected.size - drafts : 0} 个，停用 ${enabled ? drafts : selected.size} 个。`}
            {!!drafts && `其中 ${drafts} 个草稿需由管理员编辑核对后才能启用。`}
          </p>
          <Warnings items={plan.warnings} />
          <Report rows={plan.report} label="全局指令转换详情" />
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
            <p>「扫描本机 Nginx」自动读取本机 <code>/etc/nginx</code>、宝塔与 1Panel 配置。HTTPS 站点默认切换为自动证书（ACME）。如需连本地 SSL 私钥文件一起导入，请在服务器执行 <code>sudo mogate-ctl import-nginx --certs</code>。</p>
          </div>
        </fieldset>
      )}
    </Dialog>
  )
}
