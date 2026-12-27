import { readStored, removeStored } from './storage'
import type { LoginResult, SemanticConfig, User } from './types'

const TOKEN_KEY = 'mogate.token'
const BASE = '/api/v1'
export const SESSION_UPDATED = 'mogate:session-updated'
let rotation: Promise<void> | undefined

export const auth = {
  get token() {
    return readStored(TOKEN_KEY)
  },
  set(token: string, user?: User) {
    localStorage.setItem(TOKEN_KEY, token)
    if (user) window.dispatchEvent(new CustomEvent(SESSION_UPDATED, { detail: user }))
  },
  async rotate(result: Promise<LoginResult>) {
    const previous = auth.token
    rotation = result.then((res) => {
      if (res?.token && previous === auth.token) auth.set(res.token, res.user)
    })
    try {
      await rotation
    } finally {
      rotation = undefined
    }
  },
  async logout() {
    await rotation?.catch(() => {})
    const token = auth.token
    await api.post('/auth/logout').catch(() => {})
    if (token === auth.token) auth.clear()
  },
  clear() {
    removeStored(TOKEN_KEY)
  },
}

/** 会话失效时派发，由路由守卫监听并跳转登录页 */
export const UNAUTHORIZED = 'mogate:unauthorized'

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

/** 后端固定英文错误的中文说明；校验类错误保留原文，便于定位字段 */
const MESSAGES: Record<string, string> = {
  'invalid credentials or expired token': '登录已过期，请重新登录',
  'not found': '对象不存在，可能已被删除',
  'internal server error': '服务内部错误，请查看 墨关 MoGate 日志',
  'invalid JSON request body': '请求格式有误',
  'domains required': '请至少填写一个域名',
  'invalid listen_port': '监听端口无效',
  'invalid HTTP(S) upstream': '上游地址无效，应为 http:// 或 https:// 开头',
  'invalid upstream port': '上游地址的端口无效',
  'name required': '请填写名称',
  'unknown site_id': '所选站点不存在，可能已被删除',
  'site is not listening': '该站点未在监听，请先启用站点',
  'event queue full': '事件队列已满，请稍后重试',
  'invalid webhook URL': 'Webhook 地址无效',
  'invalid alert_webhook_url': 'Webhook 地址无效',
  'webhook request failed': '无法连接 Webhook 地址，请检查地址和网络',
  'open-appsec is disabled': '请先启用 open-appsec 接入',
  'CrowdSec LAPI deletion failed': 'CrowdSec 未能删除这条决策，封禁仍然有效。请在 CrowdSec 主机上用 cscli decisions delete 解封',
  'alert_webhook_url required': '请填写 Webhook 地址',
  'invalid alert_min_interval_sec': '最小推送间隔无效，应为不小于 1 的整数',
  'invalid alert_burst_threshold': '攻击触发阈值应为 1 到 10000 的整数',
  'invalid alert_burst_window_sec': '统计窗口应为 1 到 86400 秒',
  'invalid alert_attack_types entry': '请检查攻击类型，每项应为 1 到 64 个可打印字符',
  'alert_attack_types allows at most 32 entries': '最多填写 32 种攻击类型',
  'invalid cluster configuration': '请检查 Redis 地址、数据库编号、节点 ID 和同步间隔',
  'invalid Redis TLS CA certificate bundle (expected PEM)': 'Redis CA 证书无效，请使用 PEM 格式',
  'Redis TLS client certificate and key must be provided together': 'Redis 客户端证书和私钥需要成对提供',
  'invalid Redis TLS client certificate or private key': 'Redis 客户端证书与私钥不匹配，或 PEM 格式有误',
  'provide a new Redis password or clear it when changing redis_addr': '更改 Redis 地址时，请同时更换或清除原密码',
  'provide a new Redis TLS key or clear it when changing redis_addr or tls_client_cert': '更改 Redis 地址或客户端证书时，请同时更换或清除原私钥',
  'invalid acme_http_port': '验证端口无效，应为 1 到 65535',
  'invalid waiting_room configuration': '等候室配置无效：人数与时长需大于 0，路径需以 / 开头',
  'invalid dynamic_encrypt.exclude_paths': '排除路径无效，每条都需以 / 开头',
  'sample_html must be UTF-8 and at most 2 MiB': '示例内容不能超过 2 MB',
  'upstream required': '请添加静态目录、代理路径或默认上游',
  'invalid lb_strategy': '负载均衡策略无效',
  'invalid health_check path, interval_sec or timeout_sec': '健康检查配置无效：路径需以 / 开头，间隔与超时需大于 0',
  'invalid crs_override body limits': '请检查站点 CRS 请求体上限，非文件上限不能超过总上限',
  'invalid crs_override paranoia_level or anomaly_threshold': '站点独立 CRS 配置无效，请检查偏执等级与评分阈值',
  'invalid bot_challenge mode, difficulty (12-22) or ttl_sec': '人机验证配置无效，请检查难度与通行有效期',
  'unsupported backup version': '备份文件的版本与当前系统不兼容，请使用同版本导出的文件',
  'replace requires a complete backup': '替换覆盖需要完整的备份文件，这份文件缺少部分内容，可改用合并导入',
  'invalid or duplicate record id': '备份文件中有重复或无效的记录编号',
  'supply api_key for the new CrowdSec LAPI': '备份中的 CrowdSec 地址与当前不同，且不含 API 密钥，请先在引擎页填写新地址的密钥',
  'rule_id requires a site-specific path exception': '使用规则 ID 条件时，必须限定站点和路径',
}
/** 带参数的后端错误 */
const PATTERNS: [RegExp, string][] = [
  [/duplicate domain "(.+)" on port (\d+)/, '域名 $1 在端口 $2 上已被其他站点使用'],
  [/port (\d+) cannot mix HTTP and HTTPS/, '端口 $1 不能同时用于 HTTP 和 HTTPS 站点'],
  [/invalid domain "(.+)"/, '域名 $1 无效'],
  [/invalid HTTP\(S\) upstream at index/, '上游节点地址无效，应为 http:// 或 https:// 开头，且不含账号和 # 片段'],
  [/invalid upstream port at index/, '上游节点的端口无效'],
  [/invalid upstream weight at index/, '上游节点的权重应为不小于 1 的整数'],
  [/invalid trusted_proxies\[\d+\] CIDR "(.*)"/, '可信代理「$1」不是有效的 CIDR'],
  [/invalid real_ip_header "(.*)"/, '请求头名称「$1」无效'],
  [/invalid geo country "(.*)"/, '不支持的地区代码 $1'],
  [/unknown CRS disabled group "(.*)"/, '不存在的 CRS 分类 $1'],
  [/invalid TLS certificate or key/, '证书与私钥不匹配，或格式有误'],
  [/acme_http_port (\d+) is already/, '验证端口 $1 已被 HTTPS 站点占用，请换用其他端口'],
  [/listen tcp.*:(\d+).*address already in use/, '端口 $1 已被其他程序占用'],
  [/listen tcp.*:(\d+).*permission denied/, '没有权限监听端口 $1，请使用 1024 以上的端口或提升运行权限'],
  [/webhook returned (\d+)/, 'Webhook 返回 HTTP $1，请检查地址和密钥'],
  [/error parsing regexp: (.+)/, '正则表达式有误：$1'],
]

function localize(message: string): string {
  if (MESSAGES[message]) return MESSAGES[message]
  for (const [re, text] of PATTERNS) {
    const m = re.exec(message)
    if (m) return text.replace(/\$(\d)/g, (_, i) => m[i])
  }
  return message
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = {}
  const token = auth.token
  if (token) headers.Authorization = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  let res: Response
  try {
    res = await fetch(BASE + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    })
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e
    throw new ApiError('无法连接到 墨关 MoGate 服务，请检查服务是否在运行', 0)
  }

  const text = await res.text()
  let payload: { code?: number; message?: string; data?: T } | null = null
  try {
    payload = text ? JSON.parse(text) : null
  } catch {
    // 非 JSON 响应（如网关错误页）按状态码处理
  }

  // 敏感操作的 401 可能只是密码或验证码错误，交给表单复核会话。
  const reauth = ['/auth/login', '/auth/password', '/auth/2fa/enable', '/auth/2fa/disable'].includes(path)
    || (method === 'POST' && path === '/system/backup/export')
  if (res.status === 401 && !reauth && token) {
    // 2FA 变更会先断开旧流。等新令牌写入后再判断并发请求的 401。
    await rotation?.catch(() => {})
    if (token === auth.token) {
      auth.clear()
      window.dispatchEvent(new Event(UNAUTHORIZED))
    }
  }
  if (!res.ok || (payload?.code ?? 0) !== 0) {
    const fallback = res.status >= 500 ? `服务暂时不可用（HTTP ${res.status}）` : `请求失败（HTTP ${res.status}）`
    const message = payload?.message ?? ''
    if (path === '/auth/login' && res.status === 429) {
      const retry = Number(res.headers.get('Retry-After'))
      const detail = retry > 0 ? `请在 ${retry} 秒后重试` : message || '请稍后重试'
      throw new ApiError(`登录失败次数过多，账号已暂时锁定。${detail}`, 429)
    }
    throw new ApiError(localize(message) || fallback, res.status)
  }
  if (!payload && text) throw new ApiError('服务返回了无法识别的内容', res.status)
  return payload?.data as T
}

export const api = {
  saveSemantic: (config: SemanticConfig) => request<SemanticConfig>('PUT', '/engines/semantic', config),
  get: <T>(path: string, signal?: AbortSignal) => request<T>('GET', path, undefined, signal),
  post: <T = unknown>(path: string, body?: unknown) => request<T>('POST', path, body),
  put: <T = unknown>(path: string, body: unknown) => request<T>('PUT', path, body),
  patch: <T = unknown>(path: string, body: unknown) => request<T>('PATCH', path, body),
  del: <T = unknown>(path: string) => request<T>('DELETE', path),
}

export function qs(params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') sp.set(k, String(v))
  const s = sp.toString()
  return s ? `?${s}` : ''
}

export const errorText = (e: unknown) => (e instanceof Error ? e.message : '操作失败，原因未知')
