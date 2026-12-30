import { validIpCidr } from './form'

export interface HeaderRule {
  name: string
  op?: 'set' | 'add' | 'remove'
  value?: string
}

export interface Condition {
  source: string
  op: 'eq' | 'ne' | 'prefix' | 'regex' | 'iregex' | 'nregex' | 'niregex'
  value: string
}

export interface Rewrite {
  set?: { name: string; value: string }[]
  nginx_return?: boolean
  pattern: string
  replacement: string
  code?: number
  rematch?: boolean
  ignore_case?: boolean
  drop_query?: boolean
  when?: Condition[]
}

export interface VariableMap {
  name: string
  source: string
  default?: string
  cases: { match: string; value: string; regex?: boolean; ignore_case?: boolean }[]
}

export interface AppGateway {
  protocol: 'fastcgi' | 'scgi' | 'uwsgi'
  address: string
  root?: string
  script?: string
  params?: { name: string; value: string }[]
}

export interface ProxyOptions {
  connect_timeout_sec?: number
  read_timeout_sec?: number
  send_timeout_sec?: number
  client_timeout_sec?: number
  retries?: number
  max_body_bytes?: number
  request_buffering?: 'on' | 'off'
  buffering?: 'on' | 'off'
  buffer_kb?: number
  limit_rate_kb?: number
  limit_after_kb?: number
}

export interface HTTPPolicy {
  access_log_off?: boolean
  intercept_errors?: 'on' | 'off'
  replace_error_pages?: boolean
  request_headers?: HeaderRule[]
  response_headers?: HeaderRule[]
  rewrites?: Rewrite[]
  error_pages?: { code: number; named?: string; status?: number; html?: string; root?: string; file?: string }[]
  cors?: { origins: string[]; methods?: string[]; headers?: string[]; expose?: string[]; credentials?: boolean; max_age?: number }
  auth?: { url: string; timeout_sec?: number; copy_headers?: string[] }
  proxy?: ProxyOptions
  compression?: { gzip?: boolean; brotli?: boolean; level?: number; min_bytes?: number; types?: string[] }
  cache?: { ttl: number; smart_ttl?: number; stale?: number; key?: string; max_mb?: number; object_kb?: number }
}

export interface WebConfig extends HTTPPolicy {
  panel_http?: { addresses: string[]; redirect_root?: boolean }
  panel_guard?: boolean
  default_proxy?: HTTPPolicy
  real_ip?: { header: string; trusted_proxies: string[] | null; recursive?: boolean }
  baota_compat?: boolean
  baota_redirect_first?: boolean
  redirect_497?: boolean
  http2?: boolean
  redirect_port?: number
  redirect_code?: number
  maps?: VariableMap[]
  client_ca_pem?: string
  origin_tls?: { ca_pem?: string; server_name?: string; cert_pem?: string; key_pem?: string; key_pem_set?: boolean }
  access_log?: { limit_client_fields?: boolean; format?: string; rotate_mb?: number; keep_days?: number; keep_files?: number; stdout?: boolean }
  modules?: string[]
}

export interface StreamConfig {
  protocol: 'tcp' | 'udp'
  target?: string
  sni?: { name: string; target: string }[]
  allowed_cidrs?: string[]
  idle_timeout_sec?: number
  connect_timeout_sec?: number
  max_sessions?: number
  limit_rate_kb?: number
}

export interface DirectiveReport {
  file?: string
  line?: number
  scope: string
  directive: string
  status: 'converted' | 'changed' | 'skipped' | 'unsupported'
  detail?: string
}

export interface RemoteRuntime {
  node_id: string
  node_name: string
  status: 'online' | 'offline' | 'error' | 'missing'
  last_seen_at?: string | null
  applied_revision: number
  desired_revision: number
  sync_requested: boolean
  last_error?: string
  state: 'pending' | 'ready' | 'stale' | 'unsupported' | 'offline' | 'missing' | 'error'
  sampled_at?: string
  message?: string
}

export interface SiteRuntime {
  local: boolean
  remote?: RemoteRuntime
  enabled?: boolean
  listeners?: { address: string; protocol: string; listening: boolean }[] | null
  origins?: { path: string; url: string; healthy: boolean | null; latency_ms?: number; last_error?: string }[] | null
  limited?: boolean
  cache?: { entries: number; bytes: number; hits: number; misses: number; stale: number }
  stream?: { active: number; accepted: number; denied: number; upload: number; download: number }
}

export interface AccessEntry {
  detail_cursor?: string
  event_id?: string
  country?: string
  time: string
  id: string
  ip: string
  host: string
  method: string
  uri: string
  protocol: string
  status: number
  received: number
  sent: number
  duration_ms: number
  origin?: string
  origin_ms?: number
  attempts?: number
  cache?: string
  blocked?: boolean
  user_agent?: string
  line?: string
}

export interface AccessPage {
  next_cursor?: string
  remote?: RemoteRuntime
  items: AccessEntry[] | null
  dropped: number
  write_errors: number
  limited: boolean
}

// Empty optional sections must stay absent on simple sites. An explicit
// {ttl: 0} or {} compression policy may disable an inherited setting.
export function policyInput(p?: HTTPPolicy): HTTPPolicy | undefined {
  if (!p) return
  const { request_headers, response_headers, rewrites, error_pages, proxy, cache, cors, auth, compression } = p
  const cleaned: HTTPPolicy = {
    access_log_off: p.access_log_off || undefined,
    intercept_errors: p.intercept_errors,
    replace_error_pages: p.replace_error_pages || undefined,
    request_headers: request_headers?.length ? request_headers : undefined,
    response_headers: response_headers?.length ? response_headers : undefined,
    rewrites: rewrites?.length ? rewrites : undefined,
    error_pages: error_pages?.length ? error_pages : undefined,
    proxy: proxy && (proxy.retries != null || Object.values(proxy).some(Boolean)) ? proxy : undefined,
    cache, cors, auth, compression,
  }
  return Object.values(cleaned).some(Boolean) ? cleaned : undefined
}

export function webInput(w?: WebConfig): WebConfig | undefined {
  if (!w) return
  const tls = w.origin_tls
  const cleaned: WebConfig = {
    ...policyInput(w),
    panel_http: w.panel_http,
    panel_guard: w.panel_guard || undefined,
    default_proxy: w.default_proxy ? policyInput(w.default_proxy) ?? {} : undefined,
    baota_compat: w.baota_compat || undefined,
    baota_redirect_first: w.baota_compat && w.baota_redirect_first || undefined,
    redirect_497: w.redirect_497 || undefined,
    http2: w.http2 || undefined,
    redirect_port: w.redirect_port || undefined,
    redirect_code: w.redirect_code || undefined,
    maps: w.maps?.length ? w.maps : undefined,
    modules: w.modules?.length ? w.modules : undefined,
    client_ca_pem: w.client_ca_pem?.trim() || undefined,
    origin_tls: tls && (tls.ca_pem || tls.server_name || tls.cert_pem || tls.key_pem) ? { ...tls, key_pem_set: undefined } : undefined,
    access_log: w.access_log,
    real_ip: w.real_ip,
  }
  return Object.values(cleaned).some(Boolean) ? cleaned : undefined
}

export function isStatusReturn(rule: Rewrite) {
  return rule.nginx_return && (rule.code === 403 || rule.code === 404)
}

export function cacheError(cache?: HTTPPolicy['cache']): string | undefined {
  if (!cache || (cache.ttl === 0 && cache.smart_ttl == null)) return
  if (cache.smart_ttl != null && cache.ttl !== 0) return '智能缓存与固定缓存有效期不能同时设置'
  const seconds = cache.smart_ttl ?? cache.ttl
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > 31536000) return '缓存时长应为 1 到 31536000 之间的整数秒'
}

export function policyError(p?: HTTPPolicy): string | false {
  if (!p) return false
  const error = cacheError(p.cache)
  if (error) return error
  if ([...p.request_headers ?? [], ...p.response_headers ?? []].some((h) => !h.name.trim())) return '请填写请求头和响应头名称'
  if (p.rewrites?.some((r) => isStatusReturn(r) && !r.when?.length)) return '返回 403 或 404 至少需要一个匹配条件'
  if (p.rewrites?.some((r) => (!r.pattern && !r.set?.length && !r.nginx_return) || (!r.replacement && !r.set?.length && !isStatusReturn(r)) || r.set?.some((a) => !a.name) || r.when?.some((c) => !c.source))) return '请补全重写表达式、目标和匹配条件'
  if (p.error_pages?.some((e) => !Number.isInteger(e.code) || e.code < 400 || e.code > 599 || !(e.named || e.html || (e.root && e.file)))) return '请填写 400 至 599 的错误码及对应的页面内容或文件'
  if (p.cors && (!p.cors.origins?.length || p.cors.credentials && p.cors.origins.includes('*'))) return '请填写允许来源，携带凭据时需逐项列出具体来源'
  if (p.auth && !/^https?:\/\//.test(p.auth.url)) return '请填写外部认证服务的 HTTP(S) 地址'
  return false
}

export function webError(w?: WebConfig): string | false {
  if (w?.real_ip && !w.real_ip.header.trim()) return '请填写真实 IP 请求头名称'
  if (w?.real_ip?.trusted_proxies?.some((ip) => !validIpCidr(ip, true))) return '可信代理请使用 CIDR 格式，例如 192.0.2.10/32'
  if (w?.maps?.some((m) => !m.name || !m.source)) return '请补全变量名和来源'
  return policyError(w) || policyError(w?.default_proxy)
}
