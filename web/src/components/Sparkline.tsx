import { useId } from 'react'

const W = 120
const H = 36

/** 迷你趋势线；数值全为零时画在底部，不制造起伏 */
export function Sparkline({ values, color }: { values: number[]; color: string }) {
  const id = useId()
  if (values.length < 2) return null
  const max = Math.max(...values, 1)
  const pts = values.map((v, i) => [(i / (values.length - 1)) * W, H - 2 - (v / max) * (H - 6)] as const)
  const line = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join('')
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="h-9 w-full" fill="none" aria-hidden>
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          <stop stopColor={`var(${color})`} stopOpacity="0.12" />
          <stop offset="1" stopColor={`var(${color})`} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={`${line}L${W} ${H}L0 ${H}z`} fill={`url(#${id})`} />
      <path d={line} stroke={`var(${color})`} strokeWidth="1.5" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  )
}

/** 合并为至多 n 段，避免窄空间内的折线过密 */
export function condense(values: number[], n = 32): number[] {
  if (values.length <= n) return values
  const size = values.length / n
  return Array.from({ length: n }, (_, i) => values.slice(Math.floor(i * size), Math.floor((i + 1) * size)).reduce((a, b) => a + b, 0))
}
