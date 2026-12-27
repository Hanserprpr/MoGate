import { CircleCheck, CircleX, Hourglass, Play, TriangleAlert } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, errorText } from '../lib/api'
import { dec1 } from '../lib/format'
import { useQuery } from '../lib/hooks'
import { createStore } from '../lib/store'
import type { DrillResult, Site, SiteMode } from '../lib/types'
import { EngineTag } from './badges'
import { Dialog } from './Dialog'
import { Badge, Button, cx, ErrorState, Field, SkeletonRows } from './ui'

const drillStore = createStore(false)
export const openDrill = () => drillStore.set(true)

export const VECTORS = [
  { id: 'sqli', label: 'SQL 注入', hint: '联合查询与恒真条件' },
  { id: 'xss', label: '跨站脚本', hint: '脚本标签注入' },
  { id: 'lfi', label: '文件包含', hint: '目录穿越读取系统文件' },
  { id: 'rce', label: '命令执行', hint: 'Shell 命令拼接' },
  { id: 'scanner', label: '扫描器', hint: '扫描工具的特征请求' },
]

export const MODE_NOTES: Record<Exclude<SiteMode, 'protect'>, string> = {
  observe: '该站点处于观察模式：攻击会被记录，但不会拦截。',
  maintenance: '该站点处于维护模式：白名单以外的请求都会返回 503，演练结果不能说明检测引擎是否生效。',
  bypass: '该站点处于直通模式：请求不经过检测，攻击会直达上游。',
}

type Row = { status: 'waiting' } | { status: 'running' } | { status: 'done'; result: DrillResult } | { status: 'failed'; message: string }

export function DrillHost() {
  return drillStore.use((o) => o) ? <DrillModal onClose={() => drillStore.set(false)} /> : null
}

function DrillModal({ onClose }: { onClose: () => void }) {
  const sites = useQuery<{ items: Site[] | null }>('/sites')
  const items = (sites.data?.items ?? []).filter((s) => s.enabled)
  const [siteId, setSiteId] = useState('')
  const [picked, setPicked] = useState(VECTORS.map((v) => v.id))
  const [rows, setRows] = useState<Record<string, Row>>({})
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const alive = useRef(true)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])

  const site = items.find((s) => s.id === siteId) ?? items[0]
  const done = Object.values(rows).filter((r) => r.status === 'done')
  const blocked = done.filter((r) => r.result.blocked).length

  const run = async () => {
    if (!picked.length) return setError('请至少选择一种攻击类型')
    setError('')
    setRunning(true)
    const queue = VECTORS.filter((v) => picked.includes(v.id))
    setRows(Object.fromEntries(queue.map((v) => [v.id, { status: 'waiting' }])))
    // 逐个发送，让每一项的结果在返回时立即可见
    for (const v of queue) {
      if (!alive.current) return
      const set = (row: Row) => setRows((r) => ({ ...r, [v.id]: row }))
      set({ status: 'running' })
      try {
        const r = await api.post<{ results: DrillResult[] | null }>('/engines/test', { site_id: site.id, vectors: [v.id] })
        const result = r.results?.[0]
        set(result ? { status: 'done', result } : { status: 'failed', message: '引擎没有返回结果' })
      } catch (e) {
        set({ status: 'failed', message: errorText(e) })
      }
    }
    if (alive.current) setRunning(false)
  }

  const toggle = (id: string) => {
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]))
    setError('')
  }

  return (
    <Dialog
      title="安全演练"
      subtitle="向所选站点发送受控的攻击请求，检验防护是否生效"
      width="42rem"
      onClose={onClose}
      footer={
        <>
          {done.length > 0 && !running && (
            <span className="mr-auto text-[13px] text-ink-2">
              已拦截 <span className="num font-semibold text-ink">{blocked}</span> / <span className="num">{done.length}</span>
              <Link to="/events" onClick={onClose} className="ml-3 text-accent-text underline underline-offset-2">
                查看攻击日志
              </Link>
            </span>
          )}
          <Button onClick={onClose}>关闭</Button>
          <Button variant="primary" icon={Play} loading={running} disabled={!site} onClick={run}>
            {running ? '演练中' : done.length ? '重新演练' : '开始演练'}
          </Button>
        </>
      }
    >
      {sites.data === undefined ? (
        sites.error ? <ErrorState message={sites.error} onRetry={sites.reload} /> : <SkeletonRows rows={6} />
      ) : !site ? (
        <p className="py-6 text-center text-ink-2">
          没有已启用的站点。请先
          <Link to="/sites" onClick={onClose} className="text-accent-text underline underline-offset-2">
            添加或启用站点
          </Link>
          。
        </p>
      ) : (
        <div className="space-y-4">
          <Field label="目标站点">
            <select className="input" value={site.id} disabled={running} onChange={(e) => setSiteId(e.target.value)}>
              {items.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}（:{s.listen_port}）
                </option>
              ))}
            </select>
          </Field>
          {site.mode !== 'protect' && (
            <p className="flex items-start gap-2 rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
              <TriangleAlert size={14} className="mt-1 shrink-0" aria-hidden />
              {MODE_NOTES[site.mode]}
            </p>
          )}
          <fieldset disabled={running}>
            <legend className="mb-1 text-[13px] font-medium text-ink-2">攻击类型</legend>
            <ul className="divide-y divide-line rounded-control border border-line">
              {VECTORS.map((v) => (
                <li key={v.id} className="px-3 py-2">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <label className="flex min-h-7 min-w-40 flex-1 cursor-pointer items-center gap-2.5 max-md:min-h-9">
                      <input type="checkbox" className="size-4 accent-(--accent-primary)" checked={picked.includes(v.id)} onChange={() => toggle(v.id)} />
                      <span className="font-medium">{v.label}</span>
                      <span className="text-xs text-ink-3">{v.hint}</span>
                    </label>
                    <div aria-live="polite">{rows[v.id] && <Outcome row={rows[v.id]} />}</div>
                  </div>
                  <Detail row={rows[v.id]} />
                </li>
              ))}
            </ul>
          </fieldset>
          {!running && site.mode === 'protect' && done.length > blocked && (
            <p className="flex items-start gap-2 rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
              <TriangleAlert size={14} className="mt-1 shrink-0" aria-hidden />
              <span>
                有 {done.length - blocked} 项请求未被拦截，已到达上游。请确认该站点启用了 Coraza，并在
                <Link to="/engines" onClick={onClose} className="mx-0.5 underline underline-offset-2">
                  引擎中心
                </Link>
                查看引擎状态。
              </span>
            </p>
          )}
          {error && (
            <p role="alert" className="text-[13px] text-danger-text">
              {error}
            </p>
          )}
        </div>
      )}
    </Dialog>
  )
}

function Outcome({ row }: { row: Row }) {
  if (row.status === 'waiting') return <span className="text-[13px] text-ink-3">等待中</span>
  if (row.status === 'running')
    return (
      <span className="inline-flex items-center gap-1.5 text-[13px] text-cyber-text">
        <Hourglass size={14} aria-hidden />
        发送中
      </span>
    )
  if (row.status === 'failed') return <Badge tone="warn" icon={TriangleAlert}>未完成</Badge>
  return row.result.blocked ? <Badge tone="accent" icon={CircleCheck}>已拦截</Badge> : <Badge tone="danger" icon={CircleX}>未拦截</Badge>
}

function Detail({ row }: { row: Row | undefined }) {
  if (row?.status === 'failed') return <p className="mt-1 pl-6.5 text-[13px] text-warn-text">{row.message}</p>
  if (row?.status !== 'done') return null
  const r = row.result
  return (
    <div className="mt-1 space-y-1 pl-6.5 text-xs text-ink-2">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        {r.engine && <EngineTag engine={r.engine} />}
        <span>
          规则 <span className="num text-ink">{r.rule_id || '—'}</span>
        </span>
        <span>
          状态码 <span className={cx('num', 'text-ink')}>{r.status_code || '—'}</span>
        </span>
        <span>
          耗时 <span className="num text-ink">{dec1(r.latency_ms)} ms</span>
        </span>
      </div>
      {r.payload && <code className="num block break-all text-ink-3">{r.payload}</code>}
    </div>
  )
}
