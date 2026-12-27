const nf = new Intl.NumberFormat('en-US')
const nf1 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 })
const nf2 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 })

export const int = (n: number | undefined | null) => nf.format(Math.round(n ?? 0))
export const dec1 = (n: number | undefined | null) => nf1.format(n ?? 0)
export const dec2 = (n: number | undefined | null) => nf2.format(n ?? 0)

/** 坐标轴等窄空间使用的紧凑数字 */
export function compact(n: number): string {
  if (Math.abs(n) >= 1e8) return `${nf1.format(n / 1e8)}亿`
  if (Math.abs(n) >= 1e4) return `${nf1.format(n / 1e4)}万`
  return nf1.format(n)
}

export function mb(n: number | undefined | null): string {
  const v = n ?? 0
  return v >= 1024 ? `${dec1(v / 1024)} GB` : `${v >= 100 ? int(v) : dec1(v)} MB`
}

const pad = (n: number) => String(n).padStart(2, '0')

function toDate(v: string | number | null | undefined): Date | null {
  if (!v) return null
  const d = new Date(v)
  // Go 的零值时间序列化为 0001-01-01
  return Number.isNaN(d.getTime()) || d.getFullYear() < 1971 ? null : d
}

export function dateTime(v: string | number | null | undefined): string {
  const d = toDate(v)
  if (!d) return '—'
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clock(v)}`
}

export function shortDateTime(v: string | number | null | undefined): string {
  const d = toDate(v)
  return d ? `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clock(v)}` : '—'
}

export function clock(v: string | number | null | undefined): string {
  const d = toDate(v)
  return d ? `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}` : '—'
}

export function duration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d) return h ? `${d} 天 ${h} 小时` : `${d} 天`
  if (h) return m ? `${h} 小时 ${m} 分` : `${h} 小时`
  if (m) return s % 60 ? `${m} 分 ${s % 60} 秒` : `${m} 分钟`
  return `${s} 秒`
}

export { toDate }
