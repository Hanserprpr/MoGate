import { useAccess } from '../lib/access'
import { routeErrors } from '../lib/routes'
import { collect, inRange, type Errors } from '../lib/form'
import { MODES } from '../lib/meta'
import {
  acmeEligible, DEFAULT_CRS, DEFAULT_HEALTH_CHECK, DEFAULT_MAINTENANCE, DEFAULT_POW,
  dlpConfig, dynamicEncrypt, gatewayDraft, gatewayInput, geoRule, trapConfig, upstreamErrors, vibeGuard, waitingRoom,
} from '../lib/site'
import type { GatewayConfig, SiteInput, SiteMode } from '../lib/types'
import { Field, FieldGroup, NumberInput, Segmented, Switch } from './ui'

const NEW_SITE: Omit<SiteInput, keyof GatewayConfig> = {
  name: '',
  domains: [],
  listen_port: 80,
  upstream: '',
  routes: [],
  tls_enabled: false,
  cert_pem: '',
  key_pem: '',
  mode: 'protect',
  engines: { coraza: true, semantic: true, crowdsec: true, openappsec: false, cc: true },
  enabled: true,
  auto_tls: false,
  waiting_room: waitingRoom({}),
  dynamic_encrypt: dynamicEncrypt({}),
  upstreams: [{ url: '', weight: 1 }],
  lb_strategy: 'round_robin',
  health_check: DEFAULT_HEALTH_CHECK,
  crs_override: DEFAULT_CRS,
  geo: geoRule(null),
  bot_challenge: DEFAULT_POW,
  vibe_guard: vibeGuard({}),
  traps: trapConfig({}),
  dlp: dlpConfig({}),
  maintenance: DEFAULT_MAINTENANCE,
}

export const splitDomains = (v: string) => [...new Set(v.split(/[\s,，、;；]+/).filter(Boolean))]
const DOMAIN = /^(\*|(\*\.)?[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*)$/i

export type MinimalSiteDraft = Pick<SiteInput, 'name' | 'listen_port' | 'upstream' | 'mode'> & {
  domains: string
  kind: 'proxy' | 'static' | 'mixed'
  root: string
  spa: boolean
  apiPath: string
}

export const EMPTY_SITE_DRAFT: MinimalSiteDraft = {
  kind: 'proxy', root: '', spa: false, apiPath: '/api/',
  name: '', domains: '', upstream: '', listen_port: NEW_SITE.listen_port, mode: NEW_SITE.mode,
}

export function siteIdentityErrors(f: Pick<MinimalSiteDraft, 'name' | 'domains' | 'listen_port'> & { auto_tls?: boolean }) {
  const domains = splitDomains(f.domains)
  const invalid = domains.find((d) => !DOMAIN.test(d))
  const unissuable = f.auto_tls && domains.find((d) => !acmeEligible(d))
  return collect({
    name: !f.name.trim() && '请填写站点名称',
    domains: !domains.length ? '请至少填写一个域名，匹配任意域名可填 *' : invalid
        ? `「${invalid}」不是有效域名，请去掉协议、端口和路径`
        : unissuable && `「${unissuable}」无法自动申请证书，请填写完整域名，不能使用通配符或 IP`,
    listen_port: !inRange(f.listen_port, 1, 65535) && '端口应为 1 到 65535 的整数',
  })
}

export function minimalSiteErrors(f: MinimalSiteDraft): Errors {
  const { routes, upstreams } = minimalSiteInput(f)
  return collect({ ...siteIdentityErrors(f), ...upstreamErrors(upstreams), ...routeErrors(routes, upstreams.length > 0) })
}

export function minimalSiteInput(f: MinimalSiteDraft): SiteInput {
  const upstream = f.kind === 'proxy' ? f.upstream.trim() : ''
  const routes: SiteInput['routes'] = []
  if (f.kind !== 'proxy') routes.push({ path: '/', root: f.root.trim(), spa: f.spa })
  if (f.kind === 'mixed') routes.push({ path: f.apiPath.trim(), upstreams: [{ url: f.upstream.trim(), weight: 1 }] })
  return {
    ...NEW_SITE,
    ...gatewayInput(gatewayDraft(null)),
    name: f.name.trim(),
    domains: splitDomains(f.domains),
    listen_port: f.listen_port,
    mode: f.mode,
    upstream,
    upstreams: f.kind === 'proxy' ? [{ url: upstream, weight: 1 }] : [],
    routes,
  }
}

interface Props {
  value: MinimalSiteDraft
  onChange: (value: MinimalSiteDraft) => void
  errors: Errors
}

export function MinimalSiteFields({ value: f, onChange, errors }: Props) {
  const { admin } = useAccess()
  return (
    <div className="module-stack">
      <FieldGroup title="基本信息">
        <Field label="站点名称" required error={errors.name}>
          <input className="input" maxLength={80} placeholder="我的网站" value={f.name} onChange={(e) => onChange({ ...f, name: e.target.value })} />
        </Field>
        <div className="grid grid-cols-[minmax(0,1fr)_6rem] gap-3 sm:grid-cols-[1fr_8rem]">
          <Field label="域名" required error={errors.domains}>
            <input className="input num" spellCheck={false} placeholder="www.example.com" value={f.domains} onChange={(e) => onChange({ ...f, domains: e.target.value })} />
          </Field>
          <Field label="监听端口" required error={errors.listen_port}>
            <NumberInput min={1} max={65535} value={f.listen_port} onValue={(listen_port) => onChange({ ...f, listen_port })} />
          </Field>
        </div>
      </FieldGroup>
      <FieldGroup title="服务配置">
        {admin && (
          <Segmented<MinimalSiteDraft['kind']> full label="站点类型" value={f.kind} onChange={(kind) => onChange({ ...f, kind })}
            options={[{ value: 'proxy', label: '反向代理' }, { value: 'static', label: '静态网站' }, { value: 'mixed', label: '静态 + API' }]} />
        )}
        {f.kind !== 'proxy' && (
          <>
            <Field label="静态目录" required error={errors.route_0_root} hint="填写部署节点上可读取的公开目录。默认首页为 index.html。">
              <input className="input num" spellCheck={false} placeholder="/srv/www/dist" value={f.root} onChange={(e) => onChange({ ...f, root: e.target.value })} />
            </Field>
            <Switch showLabel label="单页应用（SPA）路由回退到首页" checked={f.spa} onChange={(spa) => onChange({ ...f, spa })} />
          </>
        )}
        {f.kind === 'mixed' && (
          <Field label="API 路径前缀" required error={errors.route_1_path} hint="匹配到的请求保留完整路径并转发给上游。">
            <input className="input num" spellCheck={false} placeholder="/api/" value={f.apiPath} onChange={(e) => onChange({ ...f, apiPath: e.target.value })} />
          </Field>
        )}
        {f.kind !== 'static' && (
          <Field label="上游地址" required error={errors.node_0 || errors.route_1_node_0}>
            <input className="input num" type="url" spellCheck={false} placeholder="http://127.0.0.1:3000" value={f.upstream} onChange={(e) => onChange({ ...f, upstream: e.target.value })} />
          </Field>
        )}
      </FieldGroup>
      <FieldGroup title="防护模式">
        <div>
          <Segmented<SiteMode> full label="防护模式" value={f.mode} options={MODES} onChange={(mode) => onChange({ ...f, mode })} />
          <p className="mt-1 text-xs text-ink-2">{MODES.find((m) => m.value === f.mode)?.hint}</p>
        </div>
      </FieldGroup>
    </div>
  )
}
