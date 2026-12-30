import {
  Ban,
  FileUp,
  Link2Off,
  KeyRound,
  Cable,
  Network,
  Radar,
  BrainCircuit,
  Bot,
  EarthLock,
  Eye,
  Gauge,
  ListFilter,
  ScanEye,
  Workflow,
  SlidersHorizontal,
  ShieldCheck,
  ShieldPlus,
  ShieldQuestion,
  Users,
  CircleCheck,
  type LucideIcon,
} from 'lucide-react'
import type { EngineKey, SiteMode } from './types'
import { isLoopback } from './form'

interface EngineMeta {
  label: string
  short: string
  icon: LucideIcon
  /** CSS 变量名，只用于图标与图形，不用于文字 */
  color: string
}

export const ENGINES: Record<string, EngineMeta> = {
  hotlink: { label: '防盗链', short: '防盗链', icon: Link2Off, color: '--engine-geo' },
  upload: { label: '上传防护', short: '上传防护', icon: FileUp, color: '--engine-dlp' },
  wsgrpc: { label: 'WS/gRPC 防护', short: 'WS/gRPC', icon: Cable, color: '--accent-cyber' },
  authgate: { label: '认证门', short: '认证门', icon: KeyRound, color: '--engine-pow' },
  apishield: { label: 'API 防护', short: 'API 防护', icon: Network, color: '--accent-cyber' },
  coraza: { label: 'Coraza WAF', short: 'Coraza', icon: ShieldCheck, color: '--engine-coraza' },
  semantic: { label: '墨关语义引擎', short: '墨关语义', icon: Workflow, color: '--engine-semantic' },
  crowdsec: { label: 'CrowdSec', short: 'CrowdSec', icon: Users, color: '--engine-crowdsec' },
  openappsec: { label: 'open-appsec ML', short: 'open-appsec', icon: BrainCircuit, color: '--engine-openappsec' },
  cc: { label: 'CC 防护', short: 'CC', icon: Gauge, color: '--engine-cc' },
  ipfilter: { label: 'IP 黑白名单', short: 'IP 名单', icon: ListFilter, color: '--engine-ipfilter' },
  custom: { label: '自定义规则', short: '自定义', icon: SlidersHorizontal, color: '--engine-custom' },
  geo: { label: '地区封禁', short: '地区封禁', icon: EarthLock, color: '--engine-geo' },
  challenge: { label: '人机验证', short: '人机验证', icon: Bot, color: '--engine-pow' },
  smartban: { label: '智能封禁', short: '智能封禁', icon: ShieldPlus, color: '--engine-vibeguard' },
  botmonitor: { label: '行为反爬', short: '反爬观察', icon: ScanEye, color: '--engine-cc' },
  trap: { label: '陷阱路径', short: '陷阱路径', icon: Radar, color: '--engine-cc' },
  vibeguard: { label: 'Vibe 加固', short: 'Vibe 加固', icon: ShieldPlus, color: '--engine-vibeguard' },
  dlp: { label: '数据防泄漏', short: '防泄漏', icon: ScanEye, color: '--engine-dlp' },
}
const ENGINE_ALIAS: Record<string, string> = { geoip: 'geo', pow: 'challenge', bot_challenge: 'challenge' }

export const engineMeta = (key: string): EngineMeta =>
  ENGINES[ENGINE_ALIAS[key] ?? key] ?? { label: key || '未知引擎', short: key || '未知', icon: ShieldQuestion, color: '--engine-ipfilter' }

export const ENGINE_KEYS: EngineKey[] = ['coraza', 'semantic', 'crowdsec', 'openappsec', 'cc']

const ATTACK_LABELS: Record<string, string> = {
  hotlink: '防盗链',
  upload: '上传防护',
  wsgrpc: 'WS/gRPC 防护',
  authgate: '认证门',
  shadowapi: '影子 API',
  virtualpatch: '虚拟补丁',
  sqli: 'SQL 注入',
  xss: '跨站脚本',
  rce: '命令执行',
  lfi: '文件包含',
  cc: 'CC 攻击',
  scanner: '扫描器',
  trap: '陷阱路径',
  traplink: '陷阱路径（不计分）',
  scraping: '疑似批量采集',
  protocol: '协议异常',
  custom: '自定义规则',
  crowdsec: '情报封禁',
  ml: 'ML 异常',
  ip: 'IP 黑名单',
  geoip: '地区访问',
  geo: '地区访问',
  dataleak: '数据泄漏',
  dlp: '数据泄漏',
  bot: '人机验证',
  pow: '人机验证',
  aibot: 'AI 爬虫',
  exposure: '敏感文件探测',
  traversal: '路径穿越',
  evasion: '编码绕过',
  rfi: '远程文件包含',
  php: 'PHP 注入',
  nodejs: 'Node.js 注入',
  java: 'Java 攻击',
  ssti: '模板注入',
  nosqli: 'NoSQL 注入',
  cmdi: '命令注入',
  ldapi: 'LDAP 注入',
  ssrf: '服务端请求伪造',
  xxe: 'XML 外部实体',
  cve: '已知漏洞利用',
  maliciousupload: '恶意上传',
  wsattack: 'WebSocket 攻击',
  grpcprotocol: 'gRPC 协议异常',
  payloadattack: '载荷攻击',
  waf: '其他 WAF 规则',
}

export const ATTACK_TYPES = ['SQLi', 'XSS', 'RCE', 'LFI', 'CC', 'Scanner', 'Exposure', 'Trap', 'TrapLink', 'Scraping', 'GeoIP', 'DataLeak', 'Bot', 'Custom', 'CrowdSec', 'IP', 'ML', 'ShadowAPI', 'VirtualPatch', 'hotlink', 'upload', 'wsgrpc', 'authgate']

const ATTACK_COLOR_ALIAS: Record<string, string> = { hotlink: 'geoip', upload: 'dlp', wsgrpc: 'protocol', authgate: 'pow', shadowapi: 'scanner', scraping: 'scanner', trap: 'scanner', traplink: 'scanner', virtualpatch: 'custom', geo: 'geoip', bot: 'pow', dataleak: 'dlp',
  aibot: 'pow', exposure: 'scanner', traversal: 'lfi', evasion: 'protocol', rfi: 'lfi', php: 'rce', nodejs: 'rce', java: 'rce', ssti: 'rce', nosqli: 'sqli', cmdi: 'rce', ldapi: 'sqli', ssrf: 'rce', xxe: 'lfi', cve: 'custom', maliciousupload: 'dlp', wsattack: 'protocol', grpcprotocol: 'protocol', payloadattack: 'protocol', waf: 'other' }
/** 攻击类型的语义色变量名 */
export function attackColor(t: string): string {
  const key = (t ?? '').toLowerCase()
  return ATTACK_LABELS[key] ? `--attack-${ATTACK_COLOR_ALIAS[key] ?? key}` : '--attack-other'
}
export const attackLabel = (t: string) => ATTACK_LABELS[(t ?? '').toLowerCase()] ?? (t || '未分类')

type Tone = 'accent' | 'danger' | 'warn' | 'cyber' | 'neutral'

interface ActionMeta {
  label: string
  tone: Tone
  icon: LucideIcon
}

const ACTIONS: Record<string, ActionMeta> = {
  blocked: { label: '已拦截', tone: 'danger', icon: Ban },
  observed: { label: '仅记录', tone: 'warn', icon: Eye },
  challenged: { label: '人机验证', tone: 'cyber', icon: ShieldQuestion },
  allowed: { label: '已放行', tone: 'accent', icon: CircleCheck },
}

export const ACTION_KEYS = ['blocked', 'observed']
export const actionMeta = (a: string): ActionMeta =>
  ACTIONS[a] ?? { label: a || '未知', tone: 'neutral', icon: ShieldQuestion }

export const MODES: { value: SiteMode; label: string; hint: string }[] = [
  { value: 'protect', label: '拦截', hint: '检测并拦截攻击' },
  { value: 'observe', label: '观察', hint: '只记录，不拦截' },
  { value: 'maintenance', label: '维护', hint: '向访客返回 503 维护页，白名单 IP 仍可正常访问' },
  { value: 'bypass', label: '直通', hint: '不检测，直接转发' },
]

/** 审计动作的中文名；动作前缀决定图标与颜色 */
const AUDIT_LABELS: Record<string, string> = {
  'fleet.token.create': '生成节点接入令牌',
  'fleet.token.delete': '吊销节点接入令牌',
  'fleet.node.join': '纳管节点接入',
  'fleet.node.update': '修改节点信息',
  'fleet.node.sync': '触发节点策略同步',
  'fleet.node.delete': '移除纳管节点',
  'auth.login': '登录',
  'auth.logout': '退出登录',
  'auth.stream_ticket': '签发实时流票据',
  'auth.password': '修改密码',
  'event.ban': '一键封禁',
  'event.whitelist': '一键加白',
  'site.create': '新建站点',
  'site.update': '编辑站点',
  'site.batch': '批量管理站点',
  'site.mode': '切换模式或引擎',
  'site.delete': '删除站点',
  'site.waiting_room.clear': '清空等候室',
  'site.encrypt.preview': '试用动态加密',
  'site.dlp.preview': '试用脱敏测试',
  'rule.ip.create': '添加 IP 规则',
  'rule.ip.delete': '删除 IP 规则',
  'rule.geo.update': '修改地区封禁',
  'rule.coraza.update': '启停 CRS 分类',
  'rule.custom.create': '新建自定义规则',
  'rule.custom.update': '编辑自定义规则',
  'rule.custom.delete': '删除自定义规则',
  'rule.cc.create': '新建 CC 规则',
  'rule.cc.update': '编辑 CC 规则',
  'rule.cc.delete': '删除 CC 规则',
  'engine.coraza.update': '修改检测强度',
  'engine.semantic.update': '配置墨关语义引擎',
  'engine.crowdsec.update': '配置 CrowdSec',
  'engine.crowdsec.decision.delete': '解除情报封禁',
  'engine.openappsec.update': '配置 open-appsec',
  'engine.openappsec.ingest': '写入 ML 事件',
  'engine.test': '防护自检',
  'settings.update': '修改系统设置',
  'settings.test_alert': '发送测试告警',
  'backup.import': '导入备份',
  'backup.export': '导出脱敏配置备份',
  'backup.export_secrets': '导出含密钥配置备份',
}
export const AUDIT_ACTIONS = Object.keys(AUDIT_LABELS)
export const auditLabel = (a: string) => AUDIT_LABELS[a] ?? a
export const auditTone = (a: string): Tone =>
  /delete|ban|clear/.test(a) ? 'danger' : /^(backup|settings|engine|auth\.password)/.test(a) ? 'warn' : /create|whitelist/.test(a) ? 'accent' : a === 'auth.login' ? 'neutral' : 'cyber'

/** CRS 偏执等级 1 到 4 */
export const CRS_LEVELS = [
  { name: '基础', text: '误报最少，适合大多数站点。' },
  { name: '加强', text: '检测更多变形攻击，个别业务请求可能需要加白。' },
  { name: '严格', text: '能发现更隐蔽的攻击，误报会明显增多。' },
  { name: '极严', text: '对特殊字符极为敏感，需要持续调整规则，不建议直接用于生产。' },
]

/** 与正式名称一致的地区叫法，优先于浏览器内置译名 */
const REGION_NAMES: Record<string, string> = { CN: '中国大陆', HK: '中国香港', MO: '中国澳门', TW: '台湾', LAN: '内网', LOCAL: '内网', ZZ: '未知地区' }
const regions = new Intl.DisplayNames(['zh-CN'], { type: 'region' })
export function countryName(code: string): string {
  if (!code) return '未知地区'
  if (REGION_NAMES[code]) return REGION_NAMES[code]
  if (!/^[A-Z]{2}$/.test(code)) return code
  try {
    return regions.of(code) ?? code
  } catch {
    return code
  }
}

const PRIVATE_IP = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|::1$|f[cd]|fe80)/i
/** 来源地区；后端未给出国家时，内网地址仍可识别 */
export const ipRegion = (ip: string, country: string) =>
  isLoopback(ip) ? '本机回环' : !country && PRIVATE_IP.test(ip) ? '内网' : countryName(country)

export const BAN_OPTIONS = [
  { seconds: 3600, label: '1 小时' },
  { seconds: 86400, label: '24 小时' },
  { seconds: 0, label: '永久' },
]
