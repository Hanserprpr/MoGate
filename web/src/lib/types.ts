import type { AppGateway, Condition, DirectiveReport, HTTPPolicy, StreamConfig, WebConfig } from './web'
export type SiteMode = 'protect' | 'observe' | 'maintenance' | 'bypass'
export type EngineKey = 'coraza' | 'semantic' | 'crowdsec' | 'openappsec' | 'cc'
export type EngineFlags = Record<Exclude<EngineKey, 'semantic'>, boolean> & { semantic?: boolean }
export type Range = '1h' | '6h' | '24h' | '7d'

export type Role = 'admin' | 'operator' | 'auditor'

export interface User {
  must_change_password?: boolean
  username: string
  role?: Role
  totp_enabled?: boolean
  created_at?: string
}

export interface FleetSummary {
  total_nodes: number
  online_nodes: number
  offline_nodes: number
  error_nodes: number
  total_qps: number
  total_blocked_ps: number
  total_memory_mb: number
  policy_revision: number
  shared_dynamic_bans: number
  mode: string
  hub_url: string
  node_id: string
  node_name: string
}

export interface FleetNode {
  id: string
  name: string
  group: string
  status: 'online' | 'offline' | 'error'
  transport?: 'wss' | 'heartbeat'
  version: string
  engine_version: string
  ip: string
  os_arch: string
  applied_revision: number
  desired_revision: number
  sync_requested: boolean
  cpu_percent: number
  memory_rss_mb: number
  qps: number
  blocked_ps: number
  active_sites: number
  dlp_stats?: DLPStats
  last_error: string
  last_seen_at: string | null
  created_at: string
}

export interface Fleet {
  summary: FleetSummary
  items: FleetNode[]
  hub_cert_pin?: string
}

export interface FleetJoinToken {
  id: string
  name_hint: string
  group: string
  created_by: string
  expires_at: string
  used_at: string | null
  used_by_node: string
  created_at: string
}

export interface FleetJoinDefaults {
  hub_url: string
  tls_mode: 'hub_pin' | 'https' | 'custom_pin'
  custom_pin?: string
}

export interface FleetJoinCommand extends Pick<FleetJoinDefaults, 'hub_url' | 'tls_mode'> {
  id: string
  token: string
  expires_at: string
  hub_cert_pin: string
  command: string
}

export interface IPFeed {
  id: string
  name?: string
  url?: string
  enabled?: boolean
  interval_hours?: number
  entry_count?: number
  last_sync?: string | null
  last_error?: string
}

export interface LoginResult {
  requires_2fa?: boolean
  token?: string
  expires_at?: string
  user?: User
}

export type TrafficState = 'ready' | 'partial' | 'unavailable'

export interface RequestTiming {
  normal: number
  avg_ms: number
  p50_ms: number
  p95_ms: number
  p99_ms: number
  waf_samples: number
  waf_ms: number
  origin_samples: number
  origin_ms: number
  websocket: number
  sse: number
  long_poll: number
  avg_long_ms: number
  client_closed: number
  gateway_timeout: number
}

export interface Overview {
  traffic_state?: TrafficState
  timing?: RequestTiming | null
  excluded_ip_hits?: number
  kpi: {
    total_requests: number
    blocked_requests: number
    unique_attack_ips: number
    active_bans: number
    qps: number
    minute_qps?: number
    peak_minute_qps?: number
    minute_at?: string
    block_rate: number
    avg_latency_ms: number
  }
  timeline: { timestamp: string; requests: number; blocked: number }[] | null
  attack_types: { type: string; count: number }[] | null
  engine_breakdown: { engine: string; label: string; count: number }[] | null
  top_ips: { ip: string; country: string; city: string; count: number; last_seen: string; banned: boolean }[] | null
  top_paths: { site_id: string; site_name: string; path: string; count: number }[] | null
  geo_distribution: { code: string; name: string; count: number }[] | null
}

export interface MetricsTick {
  qps: number
  blocked_ps: number
  cpu_percent: number
  memory_rss_mb: number
  timestamp: string
}

export interface WaitingRoomConfig {
  enabled: boolean
  require_challenge: boolean
  exclude_routes?: string
  max_concurrent: number
  session_ttl_sec: number
  queue_timeout_sec: number
  path_pattern: string
  custom_title: string
  custom_subtitle: string
}

export interface MaintenanceConfig {
  title: string
  subtitle: string
  estimated_time: string
  /** 维护期间仍可访问站点的 IP 或 CIDR */
  allow_ips: string[]
}

export interface DynamicEncryptConfig {
  enabled: boolean
  encrypt_html: boolean
  encrypt_js: boolean
  anti_debug: boolean
  exclude_paths: string[]
}

export type CertState = 'partial' | 'unavailable' | 'none' | 'manual' | 'issuing' | 'active' | 'error'

export interface CertStatus {
  auto_tls: boolean
  cert_status: CertState
  cert_issuer: string
  cert_expires_at: string
  last_error: string
}

export interface WaitingRoomStats {
  site_id?: string
  enabled?: boolean
  state?: 'ready' | 'offline' | 'unsupported' | 'stale' | 'pending' | 'partial' | 'missing'
  sampled_at?: string
  reporting_nodes?: number
  total_nodes?: number
  max_concurrent?: number
  online_users?: number
  active_users: number
  queued_users: number
  avg_wait_sec?: number
}

export interface EncryptPreview {
  original_bytes: number
  encrypted_bytes: number
  key_fingerprint: string
  encrypted_html: string
}

export interface Upstream {
  unreported?: boolean
  backup?: boolean
  url: string
  weight?: number
  healthy?: boolean
  latency_ms?: number
  last_error?: string
}

export interface PathRoute {
  regex?: boolean
  ignore_case?: boolean
  priority?: boolean
  when?: Condition[]
  indexes?: string[]
  autoindex?: boolean
  try_files?: string[]
  app?: AppGateway
  status?: number
  status_body?: string
  status_content_type?: string
  redirect?: { code: number; location: string }
  policy?: HTTPPolicy
  path: string
  exact?: boolean
  root?: string
  alias?: boolean
  index?: string
  spa?: boolean
  cache_seconds?: number
  upstreams?: Upstream[]
  strip_prefix?: boolean
  auto_slash?: boolean
  auto_slash_code?: 301 | 308
}

export type LBStrategy = 'round_robin' | 'ip_hash' | 'least_conn' | 'sticky'

export interface HealthCheckConfig {
  enabled: boolean
  path: string
  interval_sec: number
  timeout_sec: number
}

export interface CRSOverride {
  body_limit_kib?: number
  non_file_limit_kib?: number
  enabled: boolean
  paranoia_level: number
  anomaly_threshold: number
  disabled_groups: string[]
}

export type GeoAction = 'block' | 'challenge' | 'observe'

export interface GeoRuleConfig {
  enabled: boolean
  mode: 'blacklist' | 'whitelist'
  countries: string[]
  action: GeoAction
}

export interface GeoLookup {
  ip: string
  country: string
  country_name: string
}

export interface BotChallengeConfig {
  enabled: boolean
  mode: 'pow' | 'captcha'
  difficulty: number
  ttl_sec: number
  always_on: boolean
}

export type AIBotAction = 'allow' | 'challenge' | 'block'
export type AIBotPolicies = Record<'search' | 'training' | 'user' | 'other', AIBotAction>

export interface VibeGuardConfig {
  enabled: boolean
  block_debug_endpoints: boolean
  block_source_maps: boolean
  block_graphql_introspect: boolean
  ai_bot_policy: 'off' | 'block' | 'challenge'
  ai_bot_policies: AIBotPolicies
  verify_bot_ip: boolean
  adaptive_ban: boolean
  adaptive_threshold: number
  adaptive_window_sec: number
  adaptive_ban_sec: number
}

export type TrapMode = 'off' | 'observe' | 'block'
export interface TrapConfig {
  mode: TrapMode
  paths: string[]
}

export interface DLPConfig {
  strict_mode: boolean
  max_body_kb: number
  errors_only: boolean
  exclude_paths: string[]
  enabled: boolean
  action: 'mask' | 'block'
  detect_phone: boolean
  detect_id_card: boolean
  detect_bank_card: boolean
  detect_email: boolean
  detect_secrets: boolean
  detect_stack_trace: boolean
}

export interface DLPStats {
  inspected: number
  masked: number
  blocked: number
  truncated: number
  skipped_encoding: number
  strict_blocked: number
}

export interface DLPPreview {
  matched_types: string[] | null
  masked_text: string
  hit_count: number
}

export interface GatewayConfig {
  force_https: boolean
  https_port: number
  http3_enabled: boolean
  ws_grpc_inspect: boolean
  auth_gate: { enabled: boolean; title: string; username: string; password?: string; ttl_sec: number; exclude_paths: string[] }
  hotlink: { enabled: boolean; allowed_domains: string[]; allow_empty_referer: boolean; extensions: string[] }
  security_headers: {
    enabled: boolean
    hsts: boolean
    x_frame_options: 'SAMEORIGIN' | 'DENY' | ''
    x_content_type_nosniff: boolean
    referrer_policy: string
    csp: string
  }
  upload_guard: { enabled: boolean; max_body_mb: number; blocked_extensions: string[]; allowed_extensions: string[] }
}

/** 列表字段在 Go 侧为空时可能序列化为 null */
type Nullable<T, K extends keyof T> = Partial<Omit<T, K>> & { [P in K]?: T[P] | null }

/** 可选字段由旧版本服务端缺省，统一经 lib/site.ts 补齐默认值后使用 */
export interface NginxImportCandidate {
  report?: DirectiveReport[]
  id: string
  source_file: string
  supported: boolean
  recommended: boolean
  redirect_merged: boolean
  cert_imported: boolean
  warnings?: string[]
  conflicts?: string[]
  site: Site
}

export interface NginxImportPlan {
  report?: DirectiveReport[]
  scanned_files: string[]
  warnings?: string[]
  candidates: NginxImportCandidate[]
}

export interface SemanticEditor {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH'
  path: string
  source: 'query' | 'form' | 'json' | 'multipart' | 'xml'
  field: string
  language: 'sql' | 'template'
}

export interface BotMonitorConfig {
  mode: 'off' | 'observe'
  prefixes: string[]
  exclude_paths: string[]
  key_type: 'ip' | 'cookie' | 'header'
  key_name: string
  resource_param: string
  window_sec: number
  requests: number
  resources: number
  sequence: number
  concurrent: number
}

export interface Site {
  bot_monitor?: BotMonitorConfig
  smart_ban?: boolean
  traffic_state?: TrafficState
  listen_addresses?: string[]
  import_review?: string[]
  semantic_editors?: SemanticEditor[] | null
  web?: WebConfig
  stream?: StreamConfig
  id: string
  node_id?: string
  name: string
  domains: string[] | null
  listen_port: number
  upstream: string
  tls_enabled: boolean
  cert_pem: string
  key_pem: string
  key_pem_set?: boolean
  mode: SiteMode
  engines: EngineFlags
  enabled: boolean
  requests_24h: number
  blocked_24h: number
  created_at: string
  updated_at: string
  auto_tls?: boolean
  cert_expiring_soon?: boolean
  cert_status?: CertState
  cert_issuer?: string
  cert_expires_at?: string
  waiting_room?: Partial<WaitingRoomConfig> | null
  dynamic_encrypt?: (Partial<Omit<DynamicEncryptConfig, 'exclude_paths'>> & { exclude_paths?: string[] | null }) | null
  waiting_room_stats?: WaitingRoomStats | null
  upstreams?: Upstream[] | null
  routes?: PathRoute[]
  lb_strategy?: LBStrategy
  health_check?: Partial<HealthCheckConfig> | null
  crs_override?: Nullable<CRSOverride, 'disabled_groups'> | null
  geo?: Nullable<GeoRuleConfig, 'countries'> | null
  bot_challenge?: Partial<BotChallengeConfig> | null
  vibe_guard?: Partial<VibeGuardConfig> | null
  traps?: Nullable<TrapConfig, 'paths'> | null
  dlp?: Nullable<DLPConfig, 'exclude_paths'> | null
  force_https?: boolean
  https_port?: number
  http3_enabled?: boolean
  ws_grpc_inspect?: boolean
  auth_gate?: (Nullable<Omit<GatewayConfig['auth_gate'], 'password'>, 'exclude_paths'> & { password_set?: boolean }) | null
  hotlink?: Nullable<GatewayConfig['hotlink'], 'allowed_domains' | 'extensions'> | null
  security_headers?: Partial<GatewayConfig['security_headers']> | null
  upload_guard?: Nullable<GatewayConfig['upload_guard'], 'blocked_extensions' | 'allowed_extensions'> | null
  maintenance?: Nullable<MaintenanceConfig, 'allow_ips'> | null
}

export type SiteInput = GatewayConfig & Pick<
  Site,
  'name' | 'node_id' | 'domains' | 'listen_addresses' | 'import_review' | 'listen_port' | 'upstream' | 'tls_enabled' | 'cert_pem' | 'key_pem' | 'mode' | 'engines' | 'enabled' | 'auto_tls'
> & {
  web?: WebConfig
  clear_web?: boolean
  semantic_editors?: SemanticEditor[]
  waiting_room: WaitingRoomConfig
  dynamic_encrypt: DynamicEncryptConfig
  upstreams: Upstream[]
  routes: PathRoute[]
  lb_strategy: LBStrategy
  health_check: HealthCheckConfig
  crs_override: CRSOverride
  geo: GeoRuleConfig
  bot_challenge: BotChallengeConfig
  vibe_guard: VibeGuardConfig
  traps: TrapConfig
  dlp: DLPConfig
  maintenance: MaintenanceConfig
}

export interface AttackEvent {
  node_id?: string
  node_name?: string
  repeat_count?: number
  ja3_hash?: string
  ja4?: string
  bot_fingerprint?: string
  id: string
  timestamp: string
  site_id: string
  site_name: string
  client_ip: string
  country: string
  method: string
  host: string
  uri: string
  engine: string
  attack_type: string
  rule_id: string
  rule_msg: string
  ml_score: number
  action: string
  status_code: number
  latency_ms: number
}

export interface AttackEventDetail extends AttackEvent {
  user_agent: string
  matched_payload: string
  headers: Record<string, string> | null
  request_body: string
  raw_request: string
}

export interface EventPage {
  watermark?: number
  items: AttackEvent[] | null
  total: number
  page: number
  page_size: number
}

export interface IPRule {
  id: string
  ip_cidr: string
  list_type: 'blacklist' | 'whitelist'
  duration_seconds: number
  reason: string
  source: string
  /** 空值表示全局生效 */
  site_id?: string
  created_at: string
  expires_at: string | null
}

export interface CorazaGroup {
  id: string
  name: string
  crs_file: string
  enabled: boolean
  rule_count: number
  hits_24h: number
}

export interface CorazaGroups {
  paranoia_level: number
  anomaly_threshold: number
  groups: CorazaGroup[] | null
}

export interface RuleCondition {
  field: string
  operator: string
  key: string
  value: string
}

export interface CustomRule {
  excluded_bindings?: { site_id: string; domain: string }[]
  id: string
  name: string
  enabled: boolean
  priority: number
  site_id: string
  logic: 'AND' | 'OR'
  conditions: RuleCondition[] | null
  action: 'block' | 'allow' | 'observe' | 'challenge'
  status_code: number
  generated_seclang: string
}

export interface CCRule {
  key_type?: 'ip' | 'header' | 'cookie' | 'query'
  key_name?: string
  id: string
  name: string
  enabled: boolean
  site_id: string
  path_pattern: string
  window_seconds: number
  max_requests: number
  action: 'block' | 'challenge'
  ban_seconds: number
}

export interface SemanticConfig {
  enabled: boolean
  mode: 'block' | 'observe'
  sqli: boolean
  xss: boolean
  cmdi: boolean
  verify_coraza_fp: boolean
  threshold: number
}

export interface CrowdSecConfig {
  enabled: boolean
  lapi_url: string
  api_key: string
  poll_interval_sec: number
  log_feedback_enabled: boolean
  log_file_path: string
}

export interface OpenAppSecConfig {
  enabled: boolean
  mode: 'detect' | 'prevent'
  confidence_threshold: number
  agent_url: string
  log_ingest_path: string
  /** 只读：是否已保存官方 Agent Token，明文不回显 */
  token_configured?: boolean
  model_tier?: 'basic' | 'advanced'
}

export interface Decision {
  id: string
  value: string
  type: string
  origin: string
  scenario: string
  duration: string
  created_at: string
}

export interface DrillResult {
  vector: string
  payload: string
  status_code: number
  blocked: boolean
  engine: string
  rule_id: string
  latency_ms: number
}

export interface Health {
  cpu_percent: number
  mem_total_mb: number
  mem_used_mb: number
  process_rss_mb: number
  goroutines: number
  uptime_seconds: number
  sqlite_size_mb: number
  version: string
}

export type RealIPMode = 'direct' | 'xff' | 'header'

export type WebhookType = 'feishu' | 'wecom' | 'dingtalk' | 'telegram' | 'generic'

export type PageTheme = 'safeline' | 'linear'

export interface ClusterConfig {
  enabled: boolean
  redis_addr: string
  redis_password_set: boolean
  tls_enabled: boolean
  tls_ca_cert: string
  tls_client_cert: string
  tls_client_key?: string
  tls_client_key_set?: boolean
  tls_server_name: string
  tls_insecure_skip_verify: boolean
  redis_db: number
  node_id: string
  sync_interval_sec: number
}

export interface ClusterStatus {
  enabled?: boolean
  connected?: boolean
  plaintext_remote?: boolean
  node_id?: string
  active_nodes?: number
  last_error?: string
}

export interface Settings {
  hide_engine_headers?: boolean
  prometheus_enabled?: boolean
  prometheus_token?: string
  prometheus_token_set?: boolean
  digest_enabled?: boolean
  digest_schedule?: 'daily' | 'weekly'
  digest_hour?: number
  cluster?: Partial<ClusterConfig> | null
  admin_allow_ips?: string[] | null
  max_conns_per_ip?: number
  slow_header_timeout_sec?: number
  cert_expiry_alert_days?: number
  event_aggregate_window_sec?: number
  page_theme?: PageTheme
  block_page_title: string
  block_page_subtitle: string
  block_page_html: string
  log_retention_days: number
  alert_webhook_url: string
  alert_webhook_type: WebhookType
  alert_enabled: boolean
  auto_tls_open?: boolean
  acme_email?: string
  acme_staging?: boolean
  acme_http_port?: number
  alert_on_attack?: boolean
  alert_on_vibe_ban: boolean
  alert_on_cert_expiry: boolean
  alert_burst_threshold: number
  alert_burst_window_sec: number
  alert_attack_types: string[]
  alert_min_interval_sec?: number
  real_ip_mode?: RealIPMode
  real_ip_header?: string
  trusted_proxies?: string[] | null
}

export interface BackupBundle {
  version?: string | number
  exported_at?: string
  sites?: { name?: string; domains?: string[] | null }[] | null
  ip_rules?: unknown[] | null
  coraza_groups?: unknown
  custom_rules?: unknown[] | null
  cc_rules?: unknown[] | null
  geo_rule?: Nullable<GeoRuleConfig, 'countries'> | null
  engines?: unknown
  settings?: unknown
}

export interface ImportResult {
  imported_sites: number
  imported_rules: number
  message: string
}

export interface AuditEntry {
  id: string
  timestamp: string
  username: string
  client_ip: string
  action: string
  target: string
  detail: string
  status: string
}

export interface AuditPage {
  items: AuditEntry[] | null
  total: number
  page: number
  page_size: number
}

export interface EngineStatus {
  fleet_managed?: boolean
  nodes?: { id: string; name: string; state: string; status?: string; feedback_lost?: number; rule_count?: number; last_sync?: string }[]
  id: string
  name: string
  enabled: boolean
  /** running | degraded | standby | disabled */
  status: string
  version: string
  memory_mb: number
  avg_latency_ms: number
  hits_24h: number
  config: unknown
  rule_count?: number
  group_count?: number
  enabled_group_count?: number
  last_sync?: string
  last_error?: string
  feedback_lost?: number
}

export interface RulePreset {
  id: string
  name?: string
  description?: string
  enabled?: boolean
  site_id?: string
  paths?: string[] | null
  excluded_rules?: string[] | null
}

export interface VirtualPatch {
  id: string
  cve?: string
  name?: string
  severity?: 'critical' | 'high' | 'medium'
  enabled?: boolean
  builtin?: boolean
  source_url?: string
  seclang?: string
  hits_24h?: number
  updated_at?: string
}

export interface APIEndpoint {
  method?: string
  path_template?: string
  requests?: number
  blocked?: number
  last_status?: number
  in_schema?: boolean
  shadow?: boolean
}

export interface APISchema {
  enabled?: boolean
  strict_mode?: boolean
  action?: 'observe' | 'block'
  raw_spec?: string
  routes?: { method: string; path: string }[] | null
}
