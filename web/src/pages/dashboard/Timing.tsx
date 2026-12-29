import { Timer } from 'lucide-react'
import { cx } from '../../components/ui'
import { int } from '../../lib/format'
import { elapsed, statusLabel, timingSamples } from '../../lib/timing'
import type { Overview } from '../../lib/types'

export function Timing({ d, rangeLabel }: { d: Overview; rangeLabel: string }) {
  const sample = timingSamples(d)
  const total = d.kpi.total_requests
  const unavailable = d.traffic_state === 'unavailable'
  const t = sample?.t
  return (
    <section className="card px-4 py-3 sm:px-5" aria-label="请求耗时与连接状态">
      <header className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-2">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
          <Timer size={16} className="text-ink-3" aria-hidden />请求耗时
        </h2>
        <span>{rangeLabel}</span>
        {sample ? (
          <span className={cx(sample.incomplete && 'text-warn-text')}>
            {sample.incomplete && '部分统计 · '}已覆盖 {int(sample.covered)} / {int(total)} 次请求
          </span>
        ) : <span>{unavailable ? '流量暂无数据' : !total ? '暂无请求' : '该时段暂无分项样本'}</span>}
        {!unavailable && total > 0 && (
          <span className="sm:ml-auto">含长连接的总体平均 <span className="num">{elapsed(d.kpi.avg_latency_ms, total)}</span></span>
        )}
      </header>
      {sample && t && (
        <div className="mt-3 grid gap-y-3 border-t border-line pt-3 sm:grid-cols-2 xl:grid-cols-[2fr_1.3fr_1fr]">
          <div className="min-w-0 max-xl:col-span-full max-xl:border-b max-xl:border-line max-xl:pb-3 xl:pr-5">
            <h3 className="text-[13px] font-medium">普通请求平均耗时 <span className="num text-xs text-ink-2">{int(t.normal)} 次</span></h3>
            <dl className="mt-2 grid grid-cols-3 gap-x-2">
              <Metric label="完整请求" value={elapsed(t.avg_ms, t.normal)} />
              <Metric label="WAF 检测" value={elapsed(t.waf_ms, t.waf_samples)} count={t.waf_samples} />
              <Metric label="回源至响应头" value={elapsed(t.origin_ms, t.origin_samples)} count={t.origin_samples} />
            </dl>
            <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-ink-2">
              <span>全程分位数估算</span>
              {([['P50', t.p50_ms], ['P95', t.p95_ms], ['P99', t.p99_ms]] as const).map(([key, ms]) => (
                <span key={key}>{key} <span className="num text-ink">{elapsed(ms, t.normal)}</span></span>
              ))}
            </div>
          </div>
          <div className="min-w-0 border-line sm:pr-5 xl:border-l xl:pl-5">
            <h3 className="text-[13px] font-medium">长连接 <span className="num text-xs text-ink-2">{int(sample.long)} 次</span></h3>
            <dl className="mt-2"><Metric label="平均持续时间" value={elapsed(t.avg_long_ms, sample.long)} /></dl>
            <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-ink-2">
              {([['WebSocket', t.websocket], ['SSE', t.sse], ['长轮询', t.long_poll]] as const).map(([label, count]) => (
                <span key={label}>{label} <span className="num text-ink">{int(count)}</span></span>
              ))}
            </div>
          </div>
          <div className="min-w-0 border-line max-sm:border-t max-sm:pt-3 sm:border-l sm:pl-5">
            <h3 className="text-[13px] font-medium">断开与超时</h3>
            <dl className="mt-2 space-y-2 text-[13px]">
              {([[499, t.client_closed], [504, t.gateway_timeout]] as const).map(([code, count]) => (
                <div key={code} className="flex flex-wrap items-center justify-between gap-x-2">
                  <dt className="text-ink-2">{code} {statusLabel(code)}</dt>
                  <dd className={cx('num font-semibold', count > 0 && (code === 499 ? 'text-warn-text' : 'text-danger-text'))}>{int(count)} 次</dd>
                </div>
              ))}
            </dl>
            <p className="mt-2 text-xs text-ink-2">含普通请求与长连接</p>
          </div>
        </div>
      )}
    </section>
  )
}

function Metric({ label, value, count }: { label: string; value: string; count?: number }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-ink-2">{label}</dt>
      <dd className="num mt-1 flex flex-wrap items-baseline gap-x-2 text-sm font-semibold sm:text-base">
        <span>{value}</span>
        {count != null && <span className="text-xs font-normal text-ink-2">{int(count)} 次</span>}
      </dd>
    </div>
  )
}
