import { collect, inRange, type Errors } from './form'
import { upstreamErrors } from './site'
import type { PathRoute, Upstream } from './types'

export const MAX_ROUTES = 256
export const MAX_CACHE_SECONDS = 31_536_000

export const routeLabel = (route: PathRoute) =>
  `${route.exact ? '= ' : ''}${route.path} → ${route.root || route.upstreams?.map((n) => n.url).join(', ')}`

export const hasStatic = (routes?: PathRoute[]) => !!routes?.some((r) => r.root != null)

export const cleanNodes = (nodes: Upstream[]) => nodes.map(({ url, weight }) => ({ url: url.trim(), weight: weight ?? 1 }))

export function routeInput(r: PathRoute): PathRoute {
  const base = { path: r.path.trim(), exact: r.exact }
  return r.root != null
    ? { ...base, root: r.root.trim(), index: r.index?.trim(), alias: r.alias, spa: r.spa, cache_seconds: r.cache_seconds }
    : { ...base, upstreams: cleanNodes(r.upstreams ?? []), strip_prefix: r.strip_prefix }
}

export function routeErrors(routes: PathRoute[], hasDefault: boolean): Errors {
  const checks: Record<string, string | false> = {}
  if (!hasDefault && !routes.length) checks.routes = '请添加静态目录、代理路径或默认上游'
  if (routes.length > MAX_ROUTES) checks.routes = `最多设置 ${MAX_ROUTES} 条路径规则`
  const seen = new Set<string>()
  routes.forEach((route, i) => {
    const r = routeInput(route)
    const field = `route_${i}_`
    const key = `${!!r.exact}:${r.path}`
    if (!r.path.startsWith('/') || /[?#\\\r\n\0]|\/\/|\/\.{1,2}(?:\/|$)/.test(r.path)) {
      checks[field + 'path'] = '请填写以 / 开头的路径，不含查询参数或相对路径'
    } else if (seen.has(key)) {
      checks[field + 'path'] = '已有相同匹配方式和路径的规则'
    } else if (!r.exact && r.path === '/' && hasDefault) {
      checks[field + 'path'] = '前缀 / 已匹配所有请求，请删除默认上游或更换前缀'
    }
    seen.add(key)
    if (r.root != null) {
      if (!r.root.startsWith('/') || !r.root.replaceAll('/', '') || /[$\\\r\n\0]|\/\./.test(r.root)) {
        checks[field + 'root'] = '请填写绝对目录，不能使用根目录 / 或隐藏目录'
      }
      if (r.index && (/[/$\\\r\n\0]/.test(r.index) || r.index.startsWith('.'))) checks[field + 'index'] = '请填写单个非隐藏文件名'
      if (!inRange(r.cache_seconds ?? 0, 0, MAX_CACHE_SECONDS)) checks[field + 'cache'] = '请填写 0 到 31536000 的整数'
    } else {
      const nodes = r.upstreams ?? []
      if (!nodes.length) checks[field + 'nodes'] = '请添加代理节点'
      for (const [name, error] of Object.entries(upstreamErrors(nodes))) checks[field + name] = error
    }
  })
  return collect(checks)
}
