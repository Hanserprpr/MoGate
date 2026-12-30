import { Lock, LockOpen, ShieldAlert, ShieldCheck, Timer, type LucideIcon } from 'lucide-react'
import type { Tone } from '../components/ui'
import { inRange, validHttpUrl, validIpCidr } from './form'
import { toDate } from './format'
import type {
  AIBotPolicies,
  BotChallengeConfig,
  CertState,
  ClusterConfig,
  GatewayConfig,
  CRSOverride,
  DLPConfig,
  DynamicEncryptConfig,
  GeoRuleConfig,
  HealthCheckConfig,
  MaintenanceConfig,
  Settings,
  Site,
  Upstream,
  TrapConfig,
  VibeGuardConfig,
  WaitingRoomConfig,
} from './types'

export const DEFAULT_WAITING_ROOM: WaitingRoomConfig = {
  enabled: false,
  require_challenge: false,
  max_concurrent: 100,
  session_ttl_sec: 300,
  queue_timeout_sec: 120,
  path_pattern: '/',
  custom_title: '当前访问人数较多，正在为您排队',
  custom_subtitle: '墨关 MoGate 智能等候室保护中，请勿关闭页面',
}

export const DEFAULT_MAINTENANCE: MaintenanceConfig = {
  title: '站点正在升级维护中',
  subtitle: '我们正在进行例行系统维护与安全升级，请稍后再试。',
  estimated_time: '预计 30 分钟内恢复',
  allow_ips: ['127.0.0.1'],
}

export const DEFAULT_ENCRYPT: DynamicEncryptConfig = {
  enabled: false,
  encrypt_html: true,
  encrypt_js: false,
  anti_debug: false,
  exclude_paths: ['/api/', '/static/'],
}

export const waitingRoom = (s: Pick<Site, 'waiting_room' | 'bot_challenge'>): WaitingRoomConfig => ({
  ...DEFAULT_WAITING_ROOM,
  ...s.waiting_room,
  require_challenge: s.waiting_room?.require_challenge ?? s.bot_challenge?.enabled ?? false,
})

export const maintenanceConfig = (s: Pick<Site, 'maintenance'>): MaintenanceConfig => ({
  ...DEFAULT_MAINTENANCE,
  ...s.maintenance,
  allow_ips: s.maintenance?.allow_ips ?? (s.maintenance ? [] : DEFAULT_MAINTENANCE.allow_ips),
})

export const dynamicEncrypt = (s: Pick<Site, 'dynamic_encrypt'>): DynamicEncryptConfig => ({
  ...DEFAULT_ENCRYPT,
  ...s.dynamic_encrypt,
  exclude_paths: s.dynamic_encrypt?.exclude_paths ?? (s.dynamic_encrypt ? [] : DEFAULT_ENCRYPT.exclude_paths),
})

export const DEFAULT_HEALTH_CHECK: HealthCheckConfig = { enabled: false, path: '/', interval_sec: 15, timeout_sec: 3 }
export const DEFAULT_CRS: CRSOverride = {
  enabled: false, paranoia_level: 1, anomaly_threshold: 5, disabled_groups: [],
  body_limit_kib: 0, non_file_limit_kib: 0,
}
export const DEFAULT_GEO: GeoRuleConfig = { enabled: false, mode: 'blacklist', countries: [], action: 'block' }
export const DEFAULT_POW: BotChallengeConfig = { enabled: false, mode: 'pow', difficulty: 16, ttl_sec: 1800, always_on: false }
export const DEFAULT_AI_BOTS: AIBotPolicies = { search: 'allow', training: 'block', user: 'allow', other: 'challenge' }

export const DEFAULT_VIBE_GUARD: VibeGuardConfig = {
  enabled: false,
  block_debug_endpoints: true,
  block_source_maps: true,
  block_graphql_introspect: true,
  ai_bot_policy: 'challenge',
  ai_bot_policies: DEFAULT_AI_BOTS,
  verify_bot_ip: false,
  adaptive_ban: true,
  adaptive_threshold: 5,
  adaptive_window_sec: 300,
  adaptive_ban_sec: 900,
}

/** 与服务端 internal/model/trap.go 的内置清单一致 */
export const DEFAULT_TRAP_PATHS = [
  '/.aws/', '/.env', '/.git/', '/.ssh/', '/.svn/',
  '/wp-login.php', '/wp-config.php', '/wp-admin/', '/wp-content/', '/wp-includes/', '/xmlrpc.php',
  '/phpmyadmin/', '/pma/', '/myadmin/', '/adminer.php',
  '/boaform/', '/cgi-bin/', '/hnap1', '/manager/html', '/solr/', '/vendor/phpunit/', '/_ignition/',
]
export const MAX_TRAP_PATHS = 100

export const trapConfig = (s: Pick<Site, 'traps'>): TrapConfig => ({
  mode: s.traps?.mode ?? 'off',
  paths: s.traps?.paths ?? DEFAULT_TRAP_PATHS,
})

/** 与服务端校验一致，提前指出具体是哪一条 */
export function trapsError(text: string): string | false {
  const paths = splitPaths(text)
  if (!paths.length) return '请至少填写一条陷阱路径'
  if (paths.length > MAX_TRAP_PATHS) return `最多填写 ${MAX_TRAP_PATHS} 条，当前 ${paths.length} 条`
  const bad = paths.find((p) => !p.startsWith('/') || p.length > 200 || /[?#*%\\\s]/.test(p))
  if (bad) return `「${bad}」无效，请填写以 / 开头的路径，不含通配符和查询参数`
  const used = paths.find((p) => /^\/+(?:(?:robots\.txt|favicon\.ico|sitemap\.xml)?\/*$|\.well-known(?:\/|$)|__mogate)/i.test(p))
  return !!used && `「${used}」是正常访问会用到的地址，不能设为陷阱`
}

export const DEFAULT_DLP: DLPConfig = {
  strict_mode: false,
  max_body_kb: 2048,
  errors_only: false,
  exclude_paths: [],
  enabled: false,
  action: 'mask',
  detect_phone: true,
  detect_id_card: true,
  detect_bank_card: true,
  detect_email: false,
  detect_secrets: true,
  detect_stack_trace: true,
}

/** 旧版本只有单个 upstream，按单节点处理 */
export const upstreams = (s: Partial<Pick<Site, 'upstreams' | 'upstream'>>): Upstream[] =>
  s.upstreams?.length ? s.upstreams : s.upstream ? [{ url: s.upstream, weight: 1 }] : []

export const healthCheck = (s: Pick<Site, 'health_check'>): HealthCheckConfig => ({ ...DEFAULT_HEALTH_CHECK, ...s.health_check })

export const crsOverride = (s: Pick<Site, 'crs_override'>): CRSOverride => ({
  ...DEFAULT_CRS,
  ...s.crs_override,
  disabled_groups: s.crs_override?.disabled_groups ?? [],
})

/** 同时用于站点级与全局地区策略 */
export const geoRule = (g: Site['geo']): GeoRuleConfig => ({ ...DEFAULT_GEO, ...g, countries: g?.countries ?? [] })

// The API retains both legacy flags. Only their conjunction enabled the site-wide shield.
export const shieldEnabled = (p?: Partial<BotChallengeConfig> | null) => !!(p?.enabled && p.always_on)
export const shieldSettings = (enabled: boolean) => ({ enabled, always_on: enabled })

export const botChallenge = (s: Pick<Site, 'bot_challenge'>): BotChallengeConfig => ({
  ...DEFAULT_POW,
  ...s.bot_challenge,
  mode: s.bot_challenge?.mode === 'captcha' ? 'captcha' : 'pow',
})

export const dlpConfig = (s: Pick<Site, 'dlp'>): DLPConfig => ({
  ...DEFAULT_DLP,
  ...s.dlp,
  max_body_kb: s.dlp?.max_body_kb || DEFAULT_DLP.max_body_kb,
  exclude_paths: s.dlp?.exclude_paths ?? [],
})

export function vibeGuard(s: Pick<Site, 'vibe_guard'>): VibeGuardConfig {
  const v = s.vibe_guard
  const legacy = v?.ai_bot_policy === 'off' ? 'allow' : v?.ai_bot_policy
  const fallback: AIBotPolicies = legacy ? { search: legacy, training: legacy, user: legacy, other: legacy } : DEFAULT_AI_BOTS
  return { ...DEFAULT_VIBE_GUARD, ...v, ai_bot_policies: { ...fallback, ...v?.ai_bot_policies } }
}

/** 老版本站点缺省为本机，保留全网标记和暂时不在节点列表中的 ID。 */
export const deploymentNode = (s: Pick<Site, 'node_id'>) => s.node_id ?? ''

export const VIBE_LIMITS = [
  { key: 'adaptive_threshold', label: '窗口内触发次数', min: 2, max: 100 },
  { key: 'adaptive_window_sec', label: '统计窗口（秒）', min: 10, max: 3600 },
  { key: 'adaptive_ban_sec', label: '自动封禁（秒）', min: 30, max: 86400 },
] as const

export function vibeInput(v: VibeGuardConfig) {
  const result = { ...v }
  for (const { key, min, max } of VIBE_LIMITS) {
    if (!inRange(v[key], min, max)) result[key] = DEFAULT_VIBE_GUARD[key]
  }
  return result
}

export function vibePreset(v: VibeGuardConfig, dlp: DLPConfig) {
  return {
    vibe_guard: {
      ...vibeInput(v), enabled: true, block_debug_endpoints: true, block_source_maps: true,
      block_graphql_introspect: true, ai_bot_policy: 'challenge' as const,
      ai_bot_policies: { ...DEFAULT_AI_BOTS }, adaptive_ban: true,
    },
    dlp: { ...dlp, enabled: true, errors_only: true, action: 'mask' as const, detect_secrets: true, detect_stack_trace: true },
  }
}

export type NodeState = 'up' | 'down' | 'unknown'

/** 未开启健康检查时服务端固定返回 healthy: true，不能当作已确认健康 */
export const nodeState = (u: Upstream, check: boolean): NodeState => (u.healthy === false ? 'down' : check && !u.unreported && u.healthy ? 'up' : 'unknown')

export const NODE_STATE: Record<NodeState, { label: string; color: string }> = {
  up: { label: '健康', color: '--engine-coraza' },
  down: { label: '异常', color: '--status-danger' },
  unknown: { label: '未检查', color: '--text-muted' },
}

export type FullSettings = Required<Settings> & { cluster: ClusterConfig; trusted_proxies: string[]; admin_allow_ips: string[] }

export const fullSettings = (s: Settings): FullSettings => ({
  ...s,
  hide_engine_headers: s.hide_engine_headers ?? false,
  prometheus_enabled: s.prometheus_enabled ?? false,
  prometheus_token: '',
  prometheus_token_set: s.prometheus_token_set ?? false,
  digest_enabled: s.digest_enabled ?? false,
  digest_schedule: s.digest_schedule === 'weekly' ? 'weekly' : 'daily',
  digest_hour: s.digest_hour ?? 9,
  cluster: {
    enabled: s.cluster?.enabled ?? false,
    redis_addr: s.cluster?.redis_addr ?? '127.0.0.1:6379',
    redis_password_set: s.cluster?.redis_password_set ?? false,
    tls_enabled: s.cluster?.tls_enabled ?? false,
    tls_ca_cert: s.cluster?.tls_ca_cert ?? '',
    tls_client_cert: s.cluster?.tls_client_cert ?? '',
    tls_client_key: '',
    tls_client_key_set: s.cluster?.tls_client_key_set ?? false,
    tls_server_name: s.cluster?.tls_server_name ?? '',
    tls_insecure_skip_verify: s.cluster?.tls_insecure_skip_verify ?? false,
    redis_db: s.cluster?.redis_db ?? 0,
    node_id: s.cluster?.node_id ?? 'node-1',
    sync_interval_sec: s.cluster?.sync_interval_sec ?? 5,
  },
  block_page_title: s.block_page_title ?? '',
  block_page_subtitle: s.block_page_subtitle ?? '',
  block_page_html: s.block_page_html ?? '',
  alert_webhook_type: s.alert_webhook_type ?? 'generic',
  alert_webhook_url: s.alert_webhook_url ?? '',
  alert_enabled: s.alert_enabled ?? false,
  admin_allow_ips: s.admin_allow_ips ?? [],
  max_conns_per_ip: s.max_conns_per_ip ?? 128,
  slow_header_timeout_sec: s.slow_header_timeout_sec ?? 10,
  cert_expiry_alert_days: s.cert_expiry_alert_days ?? 14,
  event_aggregate_window_sec: s.event_aggregate_window_sec ?? 10,
  page_theme: s.page_theme || 'safeline',
  auto_tls_open: s.auto_tls_open ?? false,
  acme_email: s.acme_email ?? '',
  acme_staging: s.acme_staging ?? true,
  acme_http_port: s.acme_http_port ?? 80,
  alert_on_attack: s.alert_on_attack ?? true,
  alert_on_vibe_ban: s.alert_on_vibe_ban ?? false,
  alert_on_cert_expiry: s.alert_on_cert_expiry ?? true,
  alert_burst_threshold: s.alert_burst_threshold || 1,
  alert_burst_window_sec: s.alert_burst_window_sec || 60,
  alert_attack_types: s.alert_attack_types ?? [],
  alert_min_interval_sec: s.alert_min_interval_sec ?? 60,
  real_ip_mode: s.real_ip_mode ?? 'direct',
  real_ip_header: s.real_ip_header || 'X-Forwarded-For',
  trusted_proxies: s.trusted_proxies ?? ['127.0.0.1/32', '::1/128'],
})

interface CertMeta {
  label: string
  tone: Tone
  icon: LucideIcon
  hint: string
}

/** 站点的 HTTPS 状态；自动证书在首次 HTTPS 访问时才签发，此前显示为等待签发 */
export function certMeta(s: Pick<Site, 'tls_enabled' | 'auto_tls' | 'cert_status'>): CertMeta {
  if (!s.tls_enabled) return { label: 'HTTP', tone: 'neutral', icon: LockOpen, hint: '未启用 HTTPS' }
  const state: CertState = s.cert_status ?? (s.auto_tls ? 'none' : 'manual')
  if (state === 'unavailable') return { label: '证书未上报', tone: 'neutral', icon: Timer, hint: '尚未收到节点的有效证书状态' }
  if (state === 'partial') return { label: '证书数据不完整', tone: 'warn', icon: Timer, hint: '仅包含已上报节点，显示最近到期的证书' }
  if (state === 'error') return { label: '证书异常', tone: 'danger', icon: ShieldAlert, hint: '证书不可用，请在编辑站点中查看原因' }
  if (state === 'issuing') return { label: '签发中', tone: 'warn', icon: Timer, hint: '正在向证书机构申请' }
  if (!s.auto_tls) return { label: '手动证书', tone: 'cyber', icon: Lock, hint: '使用手动粘贴的证书' }
  if (state === 'active') return { label: 'ACME 自动证书', tone: 'accent', icon: ShieldCheck, hint: '自动申请并续期' }
  return { label: '等待签发', tone: 'warn', icon: Timer, hint: '首次通过 HTTPS 访问域名时自动申请' }
}

/** 证书剩余天数；没有有效期信息时为 null */
export function certDaysLeft(expires: string | undefined): number | null {
  const d = toDate(expires)
  return d ? Math.floor((d.getTime() - Date.now()) / 86_400_000) : null
}

/** 证书机构只为明确的域名签发，通配符、IP 与单段主机名都不支持 */
export const acmeEligible = (domain: string) => domain.includes('.') && !domain.includes('*') && !/^[\d.]+$/.test(domain)

export const splitPaths = (v: string) => [...new Set(v.split(/[\s,，;；]+/).filter(Boolean))]

export const splitIps = (v: string) => [...new Set(v.split(/[\s,，、;；]+/).filter(Boolean))]

export const allowIpsError = (ips: string) => {
  const bad = splitIps(ips).find((v) => !validIpCidr(v))
  return bad ? `「${bad}」不是有效的 IP 或 CIDR` : ''
}

function roomExclusionError(text = '') {
  if (new TextEncoder().encode(text).length > 8192) return '排除项最多 8192 字节'
  for (const [i, line] of text.split('\n').entries()) {
    if (!line.trim()) continue
    const path = /^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) (\/[A-Za-z0-9_./~-]+)$/.exec(line.trim())?.[1]
    if (!path || path.length > 512 || path.startsWith('/__mogate') || path.slice(1).split('/').some(s => !s || s === '.' || s === '..')) {
      return `第 ${i + 1} 行无效，请填写大写请求方法和精确路径，例如 POST /api/mcp`
    }
  }
  return ''
}

export const roomErrors = (w: WaitingRoomConfig) => ({
  exclude_routes: roomExclusionError(w.exclude_routes),
  max_concurrent: !inRange(w.max_concurrent, 1, 1_000_000) && '请填写 1 到 1000000 的整数',
  session_ttl_sec: !inRange(w.session_ttl_sec, 1, 86400) && '请填写 1 到 86400 的整数',
  queue_timeout_sec: !inRange(w.queue_timeout_sec, 1, 86400) && '请填写 1 到 86400 的整数',
  path_pattern: !/^(\/|\*$)/.test(w.path_pattern.trim()) && '请填写以 / 开头的路径，或用 * 表示全部',
})

export const upstreamErrors = (nodes: Upstream[]) => {
  const urls = nodes.map((n) => n.url.trim())
  return Object.fromEntries(
    nodes.flatMap((n, i) => [
      [`node_${i}`, !validHttpUrl(urls[i]) ? '请填写完整地址，例如 http://127.0.0.1:3000' : urls.indexOf(urls[i]) < i && '该地址已添加过，如需分配更多流量请调高权重'],
      [`weight_${i}`, !inRange(n.weight ?? 1, 1, 1000) && '权重应为 1 到 1000'],
    ]),
  )
}

export const healthErrors = (h: HealthCheckConfig) => ({
  hc_path: !/^\/(?!\/)[^\s#\\]*$/.test(h.path.trim()) && '请填写以 / 开头的路径',
  hc_interval: !inRange(h.interval_sec, 1, 86400) && '请填写 1 到 86400 的整数',
  hc_timeout: !inRange(h.timeout_sec, 1, 300) && '请填写 1 到 300 的整数',
})

export const crsErrors = (c: CRSOverride) => ({
  crs_threshold: !inRange(c.anomaly_threshold, 1, 1000) && '请填写 1 到 1000 的整数',
  crs_body: !inRange(c.body_limit_kib ?? 0, 0, 65536) && '请填写 0 到 65536 的整数',
  crs_non_file: !inRange(c.non_file_limit_kib ?? 0, 0, 65536)
    ? '请填写 0 到 65536 的整数'
    : (c.non_file_limit_kib ?? 0) > (c.body_limit_kib || 1024) && '非文件上限不能超过请求体总上限',
})

/** 白名单为空等于拒绝所有公网访问，黑名单为空则没有效果 */
export const geoErrors = (g: GeoRuleConfig) => ({ geo_countries: !g.countries.length && (g.mode === 'whitelist' ? '请至少选择一个允许访问的地区，否则所有公网访客都会被处置' : '请至少选择一个要限制的地区') })

// Preserve previously accepted API values outside the console's edit range.
export const powErrors = (p: BotChallengeConfig, savedTTL?: number) => ({ pow_ttl: p.ttl_sec !== savedTTL && !inRange(p.ttl_sec, 60, 604800) && '请填写 60 到 604800 的整数' })

export const pathsError = (paths: string) => {
  const bad = splitPaths(paths).find((p) => !p.startsWith('/'))
  return bad ? `「${bad}」需要以 / 开头` : ''
}

/** 列表保留原始输入到提交时再拆分，避免输入分隔符时光标跳动。 */
export function gatewayDraft(s?: Site | null) {
  const gate = s?.auth_gate
  const hotlink = s?.hotlink
  const headers = s?.security_headers
  const upload = s?.upload_guard
  return {
    force_https: s?.force_https ?? false,
    https_port: s?.https_port || 443,
    http3_enabled: !!s?.tls_enabled && !!s.http3_enabled,
    ws_grpc_inspect: s?.ws_grpc_inspect ?? false,
    auth_gate: {
      enabled: gate?.enabled ?? false,
      title: gate?.title ?? '受保护站点 · 请先验证身份',
      username: gate?.username ?? 'guest',
      password: '',
      password_set: gate?.password_set ?? false,
      ttl_sec: gate?.ttl_sec || 86400,
      exclude_paths: (gate?.exclude_paths ?? (gate ? [] : ['/health'])).join('\n'),
    },
    hotlink: {
      enabled: hotlink?.enabled ?? false,
      allowed_domains: (hotlink?.allowed_domains ?? []).join('\n'),
      allow_empty_referer: hotlink?.allow_empty_referer ?? true,
      extensions: (hotlink?.extensions ?? ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.mp4', '.pdf']).join(', '),
    },
    security_headers: {
      enabled: headers?.enabled ?? false,
      hsts: headers?.hsts ?? true,
      x_frame_options: headers?.x_frame_options ?? 'SAMEORIGIN',
      x_content_type_nosniff: headers?.x_content_type_nosniff ?? true,
      referrer_policy: headers?.referrer_policy ?? 'strict-origin-when-cross-origin',
      csp: headers?.csp ?? '',
    },
    upload_guard: {
      enabled: upload?.enabled ?? false,
      max_body_mb: upload?.max_body_mb || 10,
      blocked_extensions: (upload?.blocked_extensions ?? ['.php', '.phtml', '.jsp', '.asp', '.aspx', '.sh', '.exe', '.bat']).join(', '),
      allowed_extensions: (upload?.allowed_extensions ?? []).join(', '),
    },
  }
}

export type GatewayDraft = ReturnType<typeof gatewayDraft>

export function gatewayInput(g: GatewayDraft): GatewayConfig {
  const { auth_gate: a, hotlink: h, upload_guard: u } = g
  return {
    force_https: g.force_https,
    https_port: inRange(g.https_port, 1, 65535) ? g.https_port : 443,
    http3_enabled: g.http3_enabled,
    ws_grpc_inspect: g.ws_grpc_inspect,
    auth_gate: {
      enabled: a.enabled,
      username: a.username.trim(),
      title: a.title.trim(),
      ttl_sec: inRange(a.ttl_sec, 1, Number.MAX_SAFE_INTEGER) ? a.ttl_sec : 86400,
      exclude_paths: splitPaths(a.exclude_paths),
      ...(a.enabled && a.password ? { password: a.password } : {}),
    },
    hotlink: { ...h, allowed_domains: splitPaths(h.allowed_domains), extensions: splitPaths(h.extensions) },
    security_headers: { ...g.security_headers, csp: g.security_headers.csp.trim() },
    upload_guard: {
      ...u,
      max_body_mb: inRange(u.max_body_mb, 1, Number.MAX_SAFE_INTEGER) ? u.max_body_mb : 10,
      blocked_extensions: splitPaths(u.blocked_extensions),
      allowed_extensions: splitPaths(u.allowed_extensions),
    },
  }
}
