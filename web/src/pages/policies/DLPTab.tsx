import { Select } from '../../components/Select'
import { useSites } from '../../components/SiteSelect'
import { FlaskConical, ScanEye } from 'lucide-react'
import { useState } from 'react'
import { DLP_FLAGS, DlpFields } from '../../components/ProtectionFields'
import { Async, Badge, Button, CopyButton, cx, Panel, Skeleton, Switch, tone } from '../../components/ui'
import { WriteFields, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { int } from '../../lib/format'
import { useAction, useQuery } from '../../lib/hooks'
import { dlpConfig, pathsError, splitPaths } from '../../lib/site'
import type { DLPConfig, DLPPreview, DLPStats, Site } from '../../lib/types'
import { NoSites } from './WaitingRoomTab'

const COUNTERS: [keyof DLPStats, string][] = [
  ['inspected', '已完整检测'], ['masked', '已脱敏'], ['blocked', '已阻断'],
  ['truncated', '超限截断'], ['skipped_encoding', '未支持编码'], ['strict_blocked', '严格模式阻断'],
]

function Coverage() {
  const stats = useQuery<DLPStats & { state?: string; reporting_nodes?: number; total_nodes?: number }>('/system/dlp/stats', { interval: 10_000 })
  return (
    <Panel bodyClass="px-5 py-4">
      <Async q={stats} skeleton={<Skeleton className="h-12" />}>
        {(data) => (
          <div>
            <p role="status" className={cx('mb-3 text-xs', data.state === 'partial' ? 'text-warn-text' : 'text-ink-2')}>
              各实例自启动以来累计{data.total_nodes ? ` · 已上报 ${data.reporting_nodes} / ${data.total_nodes}（含本机）` : ''}
              {data.state === 'partial' && ' · 未计入离线或数据过期的节点'}
            </p>
            <dl aria-label="数据防泄漏检测统计" className="grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-6">
              {COUNTERS.map(([key, label]) => {
                const warn = (key === 'truncated' || key === 'skipped_encoding') && data[key] > 0
                return (
                  <div key={key}>
                    <dt className="text-xs text-ink-2">{label}</dt>
                    <dd className="num mt-1 text-lg font-semibold">
                      {warn ? <Badge tone="warn" mono>{int(data[key])}</Badge> : int(data[key])}
                    </dd>
                  </div>
                )
              })}
            </dl>
          </div>
        )}
      </Async>
    </Panel>
  )
}

export function DLPTab() {
  return (
    <div className="module-stack">
      <Coverage />
      <DLPSites />
    </div>
  )
}

function DLPSites() {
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
                  <DLPCard key={s.id} site={s} onUpdate={update} />
                ))}
              </div>
            </WriteFields>
            <WriteOnly><Tester sites={items} /></WriteOnly>
          </div>
        )
      }
    </Async>
  )
}

function DLPCard({ site: s, onUpdate }: { site: Site; onUpdate: (s: Site) => void }) {
  const dlp = dlpConfig(s)
  const [draft, setDraft] = useState<string | null>(null)
  const paths = draft ?? dlp.exclude_paths.join('\n')
  const error = pathsError(paths)
  const { pending, run } = useAction()
  const put = async (patch: Partial<DLPConfig>) => onUpdate(await api.put<Site>(`/sites/${s.id}`, { dlp: { ...dlp, ...patch } }))
  return (
    <article className="card p-5" style={tone(dlp.enabled ? '--engine-dlp' : '--text-muted')} aria-label={s.name}>
      <header className="flex items-center gap-3">
        <span className="tile">
          <ScanEye size={17} aria-hidden />
        </span>
        <div className="mr-auto min-w-0">
          <h2 className="truncate font-semibold">{s.name}</h2>
          <p className="text-xs text-ink-2">{dlp.enabled ? '正在检查返回内容' : '防泄漏未启用'}</p>
        </div>
        <Switch
          label={`为 ${s.name} 启用数据防泄漏`}
          checked={dlp.enabled}
          disabled={!!pending}
          onChange={(enabled) => run('enabled', () => put({ enabled }), `「${s.name}」已${enabled ? '启用' : '停用'}数据防泄漏`)}
        />
      </header>
      <div className={cx('mt-3 space-y-4 border-t border-line pt-3', !dlp.enabled && 'grayscale')}>
        <DlpFields
          value={dlp}
          disabled={!dlp.enabled || !!pending}
          onChange={(patch) => run('fields', () => put(patch), `「${s.name}」防泄漏设置已更新`)}
          saveLimit={(max_body_kb) => run('limit', () => put({ max_body_kb }), '响应体检测上限已保存')}
          paths={paths}
          onPaths={setDraft}
          pathsError={error}
          pathsAction={draft !== null && (
            <div className="flex gap-2">
              <Button small variant="primary" disabled={!dlp.enabled || !!pending || !!error} onClick={async () => {
                if (await run('paths', () => put({ exclude_paths: splitPaths(paths) }), '排除路径已保存')) setDraft(null)
              }}>保存排除路径</Button>
              <Button small disabled={!!pending} onClick={() => setDraft(null)}>取消</Button>
            </div>
          )}
        />
      </div>
    </article>
  )
}

/** 均为公开的示例号码与虚构密钥 */
const SAMPLE = `{
  "name": "张三",
  "phone": "13812345678",
  "id_card": "11010519491231002X",
  "bank_card": "4111 1111 1111 1111",
  "email": "zhangsan@example.com",
  "api_key": "sk-demo0000000000000000example",
  "aws_key": "AKIAIOSFODNN7EXAMPLE"
}

SQLSTATE[42000]: Syntax error or access violation near 'FROM users'`

/** 服务端的脱敏格式，用于在结果中标出被替换的位置 */
const MASKED = /(\[STACK TRACE REDACTED\]|\[REDACTED\]|\d{6}\*{8}\d{3}[\dXx]|\d{4} \*{4} \*{4} \d{4}|\d{3}\*{4}\d{4}|[\w.%+-]\*{3}@[\w.-]+)/

const typeLabel = (t: string) => DLP_FLAGS.find((o) => o.type === t)?.label ?? t

function Tester({ sites }: { sites: Site[] }) {
  const [siteId, setSiteId] = useState(sites[0].id)
  const [text, setText] = useState(SAMPLE)
  const [all, setAll] = useState(true)
  const [result, setResult] = useState<DLPPreview | null>(null)
  const { pending, run } = useAction()
  const site = sites.find((s) => s.id === siteId) ?? sites[0]

  const test = () =>
    run('preview', async () => {
      const every = all ? Object.fromEntries(DLP_FLAGS.map((o) => [o.key, true])) : {}
      setResult(await api.post<DLPPreview>(`/sites/${site.id}/dlp-preview`, { sample_text: text, dlp: { ...dlpConfig(site), ...every } }))
    })
  // 条件变化后旧结果不再对应，清掉以免误读
  const change = (fn: () => void) => {
    fn()
    setResult(null)
  }

  return (
    <Panel
      title="脱敏效果测试"
      icon={FlaskConical}
      color="--engine-dlp"
      bodyClass=""
      actions={
        <div className="flex flex-wrap items-center gap-3">
          <Switch showLabel label="检测全部类型" checked={all} onChange={(v) => change(() => setAll(v))} />
          <Select aria-label="测试使用的站点" className="w-auto! max-w-44" value={site.id} onValue={(choice) => change(() => setSiteId(choice))}>
            {sites.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </Select>
          <Button variant="primary" icon={ScanEye} loading={!!pending} disabled={!text.trim()} onClick={test}>
            测试脱敏效果
          </Button>
        </div>
      }
    >
      <div className="grid lg:grid-cols-2">
        <div className="flex min-w-0 flex-col p-5">
          <label htmlFor="dlp-sample" className="mb-2 flex min-h-7 items-center text-[13px] font-medium text-ink-2">
            站点返回的内容（可编辑）
          </label>
          <textarea id="dlp-sample" className="input num h-72 resize-none text-[13px]!" spellCheck={false} value={text} onChange={(e) => change(() => setText(e.target.value))} />
        </div>
        <div className="flex min-w-0 flex-col border-line p-5 max-lg:border-t lg:border-l">
          <div className="mb-2 flex min-h-7 items-center justify-between gap-2">
            <h3 className="text-[13px] font-medium text-ink-2">脱敏后的内容</h3>
            {result && <CopyButton text={result.masked_text} what="脱敏结果" />}
          </div>
          <div className="h-72 overflow-y-auto rounded-control border border-line bg-code p-3" aria-live="polite" aria-busy={!!pending}>
            {result ? (
              <pre className="num animate-reveal text-[13px] leading-relaxed [overflow-wrap:anywhere] whitespace-pre-wrap">
                {result.masked_text.split(MASKED).map((part, i) =>
                  i % 2 ? (
                    <mark key={i} className="attack-tag inline! font-semibold whitespace-normal!" style={tone('--engine-dlp')}>
                      {part}
                    </mark>
                  ) : (
                    part
                  ),
                )}
              </pre>
            ) : (
              <p className="flex h-full items-center justify-center px-6 text-center text-[13px] text-ink-2">点击「测试脱敏效果」，查看示例中的敏感信息如何被替换。</p>
            )}
          </div>
        </div>
      </div>
      {result && (
        <div className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3 text-[13px]">
          {result.hit_count ? (
            <>
              <span>
                发现 <span className="num font-semibold">{int(result.hit_count)}</span> 处敏感信息
              </span>
              {(result.matched_types ?? []).map((t) => (
                <Badge key={t}>{typeLabel(t)}</Badge>
              ))}
            </>
          ) : (
            '没有发现敏感信息。身份证号和银行卡号会校验真伪，随意编写的号码不会命中。'
          )}
        </div>
      )}
      <p className="border-t border-line px-5 py-3 text-xs text-ink-2">测试只展示脱敏结果，不会修改站点配置。动作为「阻断响应」的站点，命中后访客看到的是 403 页面。</p>
    </Panel>
  )
}
