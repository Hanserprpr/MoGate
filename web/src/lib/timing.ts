import type { Overview } from './types'

export function timingSamples(d: Overview) {
  const t = d.timing
  if (!t || d.traffic_state === 'unavailable') return null
  const long = t.websocket + t.sse + t.long_poll
  const covered = t.normal + long
  if (!(covered > 0)) return null
  return { t, long, covered, incomplete: d.traffic_state === 'partial' || covered < d.kpi.total_requests }
}

const digits = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 })

// Avoid confusing sub-millisecond engine time with an unmeasured phase.
export function elapsed(ms: number | undefined, samples: number): string {
  if (!samples || ms == null || !Number.isFinite(ms) || ms < 0) return '—'
  if (ms > 0 && ms < 0.01) return '<0.01 ms'
  return ms >= 1000 ? `${digits.format(ms / 1000)} s` : `${digits.format(ms)} ms`
}

export const statusLabel = (status: number) => status === 499 ? '客户端断开' : status === 504 ? '网关超时' : ''
