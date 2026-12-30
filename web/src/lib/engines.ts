import type { Tone } from '../components/ui'
import type { EngineKey, EngineStatus } from './types'

export type EngineMap = Partial<Record<EngineKey, EngineStatus>>

interface StatusMeta {
  label: string
  tone: Tone
  /** 圆点颜色变量 */
  dot: string
  note: string
}

const META: Record<string, StatusMeta> = {
  unavailable: { label: '未上报', tone: 'neutral', dot: '--text-muted', note: '' },
  partial: { label: '部分未上报', tone: 'warn', dot: '--status-warning', note: '' },
  mixed: { label: '节点状态不一', tone: 'warn', dot: '--status-warning', note: '' },
  running: { label: '运行中', tone: 'accent', dot: '--accent-primary', note: '' },
  standby: { label: '等待告警', tone: 'cyber', dot: '--accent-cyber', note: '可以通过 Webhook 接收告警；还没有读取到 Agent 日志文件。' },
  degraded: { label: '连接异常', tone: 'danger', dot: '--status-danger', note: '引擎已启用，但当前无法正常工作，请检查配置和服务日志。' },
  disabled: { label: '未启用', tone: 'neutral', dot: '--text-muted', note: '' },
}
const ALIAS: Record<string, string> = { online: 'running', ok: 'running', healthy: 'running', active: 'running', connected: 'running' }

const ERRORS: [RegExp, string][] = [
  [/CrowdSec Fleet sync unavailable/, '未能同步主控决策，请检查 Fleet 连接。已有决策仍按原定时间到期。'],
  [/CrowdSec Hub LAPI unavailable/, '主控暂时无法同步 CrowdSec，请在主控检查 LAPI 服务和密钥。'],
  [/HTTP 40[13]/, 'LAPI 拒绝了 API Key，请检查密钥是否正确。'],
  [/HTTP (\d+)/, 'LAPI 返回 HTTP $1，请确认地址指向 CrowdSec LAPI。'],
  [/connection refused/, '无法连接 LAPI，请确认 CrowdSec 正在运行，地址和端口正确。'],
  [/no such host/, '无法解析 LAPI 的主机名，请检查地址。'],
  [/timeout|deadline exceeded/i, '连接 LAPI 超时，请检查网络和防火墙。'],
  [/invalid character|LAPI stream|LAPI decision/, 'LAPI 返回了无法识别的内容，请确认地址指向 CrowdSec LAPI。'],
]

function engineError(message: string): string {
  for (const [re, text] of ERRORS) {
    const m = re.exec(message)
    if (m) return text.replace('$1', m[1])
  }
  return message
}

/** 不认识的状态一律按异常展示原文，不猜测为正常 */
export function engineStatus(e: EngineStatus | undefined): StatusMeta {
  if (!e) return { label: '状态未知', tone: 'neutral', dot: '--text-muted', note: '' }
  const key = e.enabled ? (ALIAS[e.status] ?? e.status) : 'disabled'
  if (key === 'degraded') {
    // 刚启用、尚未得到首次同步结果时不算故障
    return e.last_error ? { ...META.degraded, note: engineError(e.last_error) } : { label: '正在连接', tone: 'cyber', dot: '--accent-cyber', note: '' }
  }
  return META[key] ?? { label: `异常：${e.status || '未知'}`, tone: 'danger', dot: '--status-danger', note: '' }
}

// Site chips and the dashboard follow their deployment scope. Keep the
// engine settings page's local diagnostics separate from node samples.
export function scopedEngines(source: EngineMap | undefined, scope: string): EngineMap | undefined {
  if (!source || scope === 'local') return source
  const result = { ...source }
  for (const key of ['crowdsec', 'openappsec', 'coraza'] as const) {
    const engine = source[key]
    if (!engine?.enabled) continue
    const nodes = engine.nodes ?? []
    if (scope && scope !== '*') {
      const node = nodes.find(n => n.id === scope)
      const status = node?.state === 'ready' && node.status ? node.status : 'unavailable'
      result[key] = { ...engine, status, last_error: status === 'degraded' ? '节点连接异常' : undefined }
    } else if (nodes.length) {
      const status = nodes.some(n => n.status === 'degraded') ? 'degraded'
        : nodes.some(n => n.state !== 'ready') ? 'partial'
        : nodes.some(n => n.status !== engine.status) ? 'mixed' : engine.status
      result[key] = { ...engine, status, last_error: status === 'degraded' ? '部分节点连接异常' : undefined }
    }
  }
  return result
}
