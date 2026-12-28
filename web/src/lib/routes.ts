import { collect, inRange, type Errors } from './form'
import { upstreamErrors } from './site'
import type { PathRoute, Site, Upstream } from './types'
import { policyError, policyInput } from './web'

export const MAX_ROUTES = 256
export const MAX_CACHE_SECONDS = 31_536_000

export const routeKind = (r: PathRoute) => r.root != null ? r.alias ? '目录别名' : '静态托管'
  : r.app ? r.app.protocol.toUpperCase() : r.redirect ? '跳转 ' + r.redirect.code : r.status != null ? '状态码' : '反向代理'

export function routeLabel(r: PathRoute) {
  const mode = r.regex ? r.ignore_case ? '~* ' : '~ ' : r.exact ? '= ' : r.priority ? '^~ ' : ''
  const target = r.app?.address ?? r.redirect?.location ?? r.status ?? r.root ?? r.upstreams?.map((n) => n.url + (n.backup ? ' (备)' : '')).join(', ')
  return mode + r.path + (r.when?.length ? ' (有条件)' : '') + ' → ' + target
}

export const hasStatic = (routes?: PathRoute[]) => !!routes?.some((r) => r.root != null)
// Match the API's two permission scopes. Static-only sites lock bindings,
// while advanced routes also lock TLS and health checks.
export const hasAdvancedRoutes = (site?: Site | null) => !!(site?.semantic_editors?.length || site?.web || site?.listen_addresses?.some((a) => a !== '0.0.0.0') || site?.stream || site?.routes?.some(
  (r) => r.app || r.redirect || r.status || r.regex || r.ignore_case || r.priority || r.when?.length || r.policy,
))
export const managedSite = (site?: Site | null) => hasStatic(site?.routes) || hasAdvancedRoutes(site)

export const cleanNodes = (nodes: Upstream[]) =>
  nodes.map(({ url, weight, backup }) => ({ url: url.trim(), weight: weight ?? 1, backup: backup || undefined }))

export function canAutoSlash(r: PathRoute) {
  const path = r.path.trim()
  return !!(r.app || r.upstreams) && !r.regex && !r.exact && !r.ignore_case
    && path.length > 1 && path.startsWith('/') && path.endsWith('/')
}

export function routeInput(r: PathRoute): PathRoute {
  const autoSlash = canAutoSlash(r) && r.auto_slash
  return {
    ...r, path: r.regex ? r.path : r.path.trim(), root: r.root?.trim(), index: r.index?.trim(),
    upstreams: r.upstreams && cleanNodes(r.upstreams), policy: policyInput(r.policy),
    auto_slash: autoSlash || undefined,
    auto_slash_code: autoSlash ? r.auto_slash_code : undefined,
  }
}

export function routeErrors(routes: PathRoute[], hasDefault: boolean, hasRewrite = false): Errors {
  const checks: Record<string, string | false> = {}
  if (!hasDefault && !hasRewrite && !routes.length) checks.routes = '请添加路径规则或默认上游'
  if (routes.length > MAX_ROUTES) checks.routes = '最多设置 256 条路径规则'
  const seen = new Set<string>()
  routes.forEach((route, i) => {
    const r = routeInput(route)
    const field = 'route_' + i + '_'
    const key = JSON.stringify([!!r.exact, !!r.regex, !!r.ignore_case, r.ignore_case && !r.regex ? r.path.toLowerCase() : r.path, r.when ?? []])
    if (r.regex ? !r.path : r.path.startsWith('@') ? !/^@[A-Za-z_][\w-]{0,62}$/.test(r.path)
      : !r.path.startsWith('/') || /[?#\\\r\n\0]|\/\/|\/\.{1,2}(?:\/|$)/.test(r.path)) {
      checks[field + 'path'] = r.regex ? '请填写 RE2 正则表达式' : '请填写以 / 开头的规范路径或 @名称'
    } else if (!r.regex && r.path.startsWith('@') && r.when?.length) {
      checks[field + 'path'] = '命名路径不支持附加条件，请移除路径策略中的匹配条件'
    } else if (seen.has(key)) {
      checks[field + 'path'] = '已有相同匹配方式、路径和条件的规则'
    } else if (!r.exact && !r.regex && !r.when?.length && r.path === '/' && hasDefault) {
      checks[field + 'path'] = '前缀 / 已匹配所有请求，请删除默认上游或更换前缀'
    }
    seen.add(key)
    checks[field + 'policy'] = r.when?.some((c) => !c.source) ? '请补全路径匹配条件' : policyError(r.policy)
    if (r.root != null) {
      if (!r.root.startsWith('/') || !r.root.replaceAll('/', '') || /[$\\\r\n\0]|\/\./.test(r.root)) {
        checks[field + 'root'] = '请填写绝对目录，不能使用根目录 / 或隐藏目录'
      }
      if (r.index && (/[/$\\\r\n\0]/.test(r.index) || r.index.startsWith('.'))) checks[field + 'index'] = '请填写单个非隐藏文件名'
      const fallback = r.try_files?.at(-1)
      if (fallback?.startsWith('@') && !routes.some((v) => !v.regex && v.path.trim() === fallback)) {
        checks[field + 'policy'] = '文件查找规则指向未定义的命名路径 ' + fallback
      }
      if (!inRange(r.cache_seconds ?? 0, 0, MAX_CACHE_SECONDS)) checks[field + 'cache'] = '请填写 0 到 31536000 的整数'
    } else if (r.app) {
      if (!r.app.address.trim()) checks[field + 'address'] = '请填写主机和端口或 Unix 套接字'
      if (r.app.protocol === 'fastcgi' && !r.app.root?.startsWith('/')) checks[field + 'root'] = 'PHP-FPM 需要脚本根目录'
    } else if (r.redirect) {
      if (!r.redirect.location.trim()) checks[field + 'location'] = '请填写跳转目标'
    } else if (r.status != null) {
      if (!inRange(r.status, 400, 599)) checks[field + 'status'] = '仅支持 400 到 599 的整数'
    } else {
      const nodes = r.upstreams ?? []
      if (!nodes.length) checks[field + 'nodes'] = '请添加代理节点'
      for (const [name, error] of Object.entries(upstreamErrors(nodes))) checks[field + name] = error
    }
  })
  return collect(checks)
}
