import type { Overview, Range } from './types'

export const RANGES: { value: Range; label: string }[] = [
  { value: '1h', label: '近 1 小时' },
  { value: '6h', label: '近 6 小时' },
  { value: '24h', label: '近 24 小时' },
  { value: '7d', label: '近 7 天' },
]

const MIN = 60_000
const SPAN: Record<Range, { span: number; step: number }> = {
  '1h': { span: 60 * MIN, step: MIN },
  '6h': { span: 360 * MIN, step: 5 * MIN },
  '24h': { span: 1440 * MIN, step: 15 * MIN },
  '7d': { span: 10080 * MIN, step: 120 * MIN },
}

export const rangeStart = (range: Range) => new Date(Date.now() - SPAN[range].span)

export interface Bucket {
  t: number
  requests: number
  blocked: number
}

/** 后端只返回有流量的分钟桶；按范围合并并补零，避免折线跨越空档误导趋势 */
export function bucketize(timeline: NonNullable<Overview['timeline']>, range: Range): { points: Bucket[]; step: number } {
  const { span, step } = SPAN[range]
  const now = Date.now()
  const last = Math.floor(now / step) * step
  const first = Math.floor((now - span) / step) * step
  const points: Bucket[] = []
  for (let t = first; t <= last; t += step) points.push({ t, requests: 0, blocked: 0 })
  for (const p of timeline) {
    const b = points[Math.floor((Date.parse(p.timestamp) - first) / step)]
    if (!b) continue
    b.requests += p.requests
    b.blocked += p.blocked
  }
  return { points, step }
}

export const bucketLabel = (step: number) => (step >= 60 * MIN ? `${step / (60 * MIN)} 小时` : step === MIN ? '分钟' : `${step / MIN} 分钟`)
