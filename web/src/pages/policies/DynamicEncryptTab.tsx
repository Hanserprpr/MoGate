import { Select } from '../../components/Select'
import { useSites } from '../../components/SiteSelect'
import { ArrowRight, FileLock2, Fingerprint, RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { SaveBar } from '../../components/SaveBar'
import { EncryptFlags } from '../../components/SiteFeatures'
import { Async, Badge, Button, CopyButton, cx, Field, Panel, Skeleton, Switch, tone } from '../../components/ui'
import { WriteFields, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { collect } from '../../lib/form'
import { dec1, int } from '../../lib/format'
import { useAction, useForm } from '../../lib/hooks'
import { dynamicEncrypt, pathsError, splitPaths } from '../../lib/site'
import type { DynamicEncryptConfig, EncryptPreview, Site } from '../../lib/types'
import { NoSites } from './WaitingRoomTab'

export function DynamicEncryptTab() {
  const q = useSites()
  const update = (next: Site) => q.setData((d) => ({ items: (d.items ?? []).map((s) => (s.id === next.id ? { ...s, ...next } : s)) }))
  return (
    <Async q={q} skeleton={<Skeleton className="h-96" />}>
      {({ items }) =>
        !items?.length ? (
          <NoSites />
        ) : (
          <div className="module-stack">
            <WriteFields>
              <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,22rem),1fr))] gap-4">
                {items.map((s) => (
                  <EncryptCard key={s.id} site={s} onUpdate={update} />
                ))}
              </div>
            </WriteFields>
            <WriteOnly><Previewer sites={items} /></WriteOnly>
          </div>
        )
      }
    </Async>
  )
}

function EncryptCard({ site: s, onUpdate }: { site: Site; onUpdate: (s: Site) => void }) {
  const enc = dynamicEncrypt(s)
  const { pending, run } = useAction()
  const form = useForm({ exclude: enc.exclude_paths.join('\n') }, (f) => collect({ exclude: pathsError(f.exclude) }))
  const put = async (patch: Partial<DynamicEncryptConfig>) => onUpdate(await api.put<Site>(`/sites/${s.id}`, { dynamic_encrypt: { ...enc, ...patch } }))

  return (
    <article className="card p-5" style={tone(enc.enabled ? '--engine-encrypt' : '--text-muted')} aria-label={s.name}>
      <header className="flex items-center gap-3">
        <span className="tile">
          <FileLock2 size={17} aria-hidden />
        </span>
        <div className="mr-auto min-w-0">
          <h2 className="truncate font-semibold">{s.name}</h2>
          <p className="text-xs text-ink-2">{enc.enabled ? '动态加密已启用' : '动态加密未启用'}</p>
        </div>
        <Switch
          label={`为 ${s.name} 启用动态加密`}
          checked={enc.enabled}
          disabled={!!pending}
          onChange={(enabled) => run('enabled', () => put({ enabled }), `「${s.name}」已${enabled ? '启用' : '停用'}动态加密`)}
        />
      </header>
      <div className={cx('mt-3 border-t border-line', !enc.enabled && 'grayscale')}>
        <EncryptFlags value={enc} disabled={!enc.enabled || !!pending} onChange={(key, on) => run(key, () => put({ [key]: on }), '加密设置已更新')} />
      </div>
      <form
        ref={form.ref}
        noValidate
        className="space-y-3 border-t border-line pt-3"
        onSubmit={(e) => {
          e.preventDefault()
          void form.submit((f) => put({ exclude_paths: splitPaths(f.exclude) }), '排除路径已保存')
        }}
      >
        <Field label="排除路径" error={form.errors.exclude} hint="每行一个，匹配该前缀的响应不加密">
          <textarea className="input num" rows={2} spellCheck={false} placeholder="/api/" value={form.f.exclude} onChange={(e) => form.set({ exclude: e.target.value })} />
        </Field>
        {(form.dirty || form.pending) && <SaveBar form={form} label="保存排除路径" />}
      </form>
    </article>
  )
}

const SAMPLE = `<!doctype html>
<html lang="zh-CN">
  <head><title>会员中心</title></head>
  <body>
    <h1>欢迎回来，张三</h1>
    <form action="/transfer" method="post">
      <input name="amount" placeholder="转账金额">
      <button>确认转账</button>
    </form>
  </body>
</html>`

function Previewer({ sites }: { sites: Site[] }) {
  const [siteId, setSiteId] = useState(sites[0].id)
  const [html, setHtml] = useState(SAMPLE)
  const [antiDebug, setAntiDebug] = useState(false)
  const [runs, setRuns] = useState<{ n: number; result: EncryptPreview; previous?: string } | null>(null)
  const { pending, run } = useAction()
  const id = sites.some((s) => s.id === siteId) ? siteId : sites[0].id

  const generate = () =>
    run('preview', async () => {
      const result = await api.post<EncryptPreview>(`/sites/${id}/encrypt-preview`, { sample_html: html, encrypt_html: true, anti_debug: antiDebug })
      setRuns((r) => ({ n: (r?.n ?? 0) + 1, result, previous: r?.result.key_fingerprint }))
    })

  const r = runs?.result
  const extra = r ? r.encrypted_bytes - r.original_bytes : 0
  return (
    <Panel
      title="加密前后对比"
      icon={Fingerprint}
      color="--engine-encrypt"
      bodyClass=""
      actions={
        <div className="flex flex-wrap items-center gap-3">
          <Switch showLabel label="反调试" checked={antiDebug} onChange={setAntiDebug} />
          <Select aria-label="预览使用的站点" className="w-auto! max-w-44" value={id} onValue={setSiteId}>
            {sites.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </Select>
          <Button variant="primary" icon={RefreshCw} loading={!!pending} disabled={!html.trim()} onClick={generate}>
            生成实时动态密文
          </Button>
        </div>
      }
    >
      <div className="grid lg:grid-cols-2">
        <div className="flex min-w-0 flex-col p-5">
          <label htmlFor="encrypt-sample" className="mb-2 flex min-h-7 items-center text-[13px] font-medium text-ink-2">
            原始 HTML（可编辑）
          </label>
          <textarea id="encrypt-sample" className="input num h-80 resize-none text-[13px]!" spellCheck={false} value={html} onChange={(e) => setHtml(e.target.value)} />
        </div>
        <div className="flex min-w-0 flex-col border-line p-5 max-lg:border-t lg:border-l">
          <div className="mb-2 flex min-h-7 items-center justify-between gap-2">
            <h3 className="text-[13px] font-medium text-ink-2">访客收到的内容{runs && `（第 ${runs.n} 次生成）`}</h3>
            {r && <CopyButton text={r.encrypted_html} what="密文" />}
          </div>
          <div className="h-80 overflow-y-auto rounded-control border border-line bg-code p-3" aria-live="polite" aria-busy={!!pending}>
            {r ? (
              <pre key={runs.n} className="num animate-reveal text-xs leading-relaxed break-all whitespace-pre-wrap">
                {r.encrypted_html}
              </pre>
            ) : (
              <p className="flex h-full items-center justify-center px-6 text-center text-[13px] text-ink-2">点击「生成实时动态密文」，查看同一页面每次下发的不同内容。</p>
            )}
          </div>
        </div>
      </div>
      {r && (
        <dl className="flex flex-wrap items-center gap-x-8 gap-y-3 border-t border-line px-5 py-3 text-[13px]">
          <div className="flex flex-wrap items-center gap-2">
            <dt className="text-ink-2">密钥指纹</dt>
            <dd className="flex flex-wrap items-center gap-2">
              {runs.previous && (
                <>
                  <span className="num text-xs text-ink-3 line-through">{runs.previous}</span>
                  <ArrowRight size={13} className="text-ink-3" aria-label="变为" />
                </>
              )}
              <Badge tone="cyber" icon={Fingerprint} mono>
                {r.key_fingerprint || '无'}
              </Badge>
            </dd>
          </div>
          <div className="flex items-center gap-2">
            <dt className="text-ink-2">体积</dt>
            <dd className="num">
              {int(r.original_bytes)} → {int(r.encrypted_bytes)} 字节
            </dd>
          </div>
          <div className="flex items-center gap-2">
            <dt className="text-ink-2">额外开销</dt>
            <dd className="num">
              {extra >= 0 ? '+' : ''}
              {int(extra)} 字节（{dec1((extra / (r.original_bytes || 1)) * 100)}%）
            </dd>
          </div>
        </dl>
      )}
      <p className="border-t border-line px-5 py-3 text-xs text-ink-2">
        浏览器会自动解密，访客看到的页面不变。动态加密用于提高爬取和自动化攻击的成本，不能替代访问控制。超过 2 MB 或带有严格内容安全策略的页面会原样返回。
      </p>
    </Panel>
  )
}
