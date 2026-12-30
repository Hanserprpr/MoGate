import type { AttackEventDetail } from './types'

/** 逐字符解码百分号编码，并记录每个解码字符对应的原文起止位置 */
function decodeWithMap(raw: string, plusAsSpace: boolean) {
  let text = ''
  const start: number[] = []
  const end: number[] = []
  const push = (s: string, from: number, to: number) => {
    for (let k = 0; k < s.length; k++) {
      text += s[k]
      start.push(from)
      end.push(to)
    }
  }
  let i = 0
  while (i < raw.length) {
    const m = raw[i] === '%' ? /^%([0-9a-f]{2})/i.exec(raw.slice(i, i + 3)) : null
    if (m) {
      const lead = parseInt(m[1], 16)
      const bytes = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : lead >= 0xc0 ? 2 : 1
      const seq = raw.slice(i, i + bytes * 3)
      try {
        push(decodeURIComponent(seq), i, i + seq.length)
        i += seq.length
        continue
      } catch {
        // 不是合法 UTF-8，按字面保留
      }
    }
    push(plusAsSpace && raw[i] === '+' ? ' ' : raw[i], i, i + 1)
    i++
  }
  return { text, start, end }
}

export interface Segment {
  text: string
  hit: boolean
}

const fold = (s: string) => {
  const l = s.toLowerCase()
  return l.length === s.length ? l : s
}

/** 在原始报文中定位命中载荷（载荷通常已被引擎解码，而报文仍是 URL 编码），切分为可高亮片段 */
export function highlight(raw: string, payload: string): { segments: Segment[]; found: boolean } {
  const needle = payload.trim()
  const none = { segments: [{ text: raw, hit: false }], found: false }
  if (!needle || !raw || needle === '[redacted]') return none

  const literal = {
    text: raw,
    start: Array.from({ length: raw.length }, (_, i) => i),
    end: Array.from({ length: raw.length }, (_, i) => i + 1),
  }
  const views = [() => literal, () => decodeWithMap(raw, false), () => decodeWithMap(raw, true)]
  const n = fold(needle)

  for (const view of views) {
    const v = view()
    const hay = fold(v.text)
    const ranges: [number, number][] = []
    for (let at = hay.indexOf(n); at !== -1 && ranges.length < 50; at = hay.indexOf(n, at + n.length)) {
      ranges.push([v.start[at], v.end[at + n.length - 1]])
    }
    if (!ranges.length) continue
    const segments: Segment[] = []
    let pos = 0
    for (const [a, b] of ranges) {
      if (a > pos) segments.push({ text: raw.slice(pos, a), hit: false })
      segments.push({ text: raw.slice(Math.max(a, pos), b), hit: true })
      pos = b
    }
    if (pos < raw.length) segments.push({ text: raw.slice(pos), hit: false })
    return { segments, found: true }
  }
  return none
}

const sh = (s: string) => `'${s.replaceAll("'", "'\\''")}'`

export function toCurl(e: AttackEventDetail): string {
  const scheme = e.host?.endsWith(':443') ? 'https' : 'http'
  const lines = [`curl --path-as-is -g -i -X ${sh(e.method || 'GET')} ${sh(`${scheme}://${e.host ?? ''}${e.uri ?? '/'}`)}`]
  for (const [k, v] of Object.entries(e.headers ?? {})) {
    // Host 由 URL 决定，长度由 curl 重新计算
    if (/^(host|content-length|connection|transfer-encoding)$/i.test(k)) continue
    lines.push(`-H ${sh(`${k}: ${v}`.replace(/[\r\n]+/g, ' '))}`)
  }
  if (e.request_body) lines.push(`--data-raw ${sh(e.request_body)}`)
  return lines.join(' \\\n  ')
}

/** 后端未保存原始报文时，用结构化字段还原 */
export function rawRequest(e: AttackEventDetail): string {
  if (e.raw_request) return e.raw_request.replaceAll('\r\n', '\n')
  const headers = Object.entries(e.headers ?? {}).map(([k, v]) => `${k}: ${v}`)
  return [`${e.method || 'GET'} ${e.uri || '/'} HTTP/1.1`, ...headers, '', e.request_body ?? ''].join('\n')
}
