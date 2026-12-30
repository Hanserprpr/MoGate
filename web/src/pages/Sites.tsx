import { Select } from '../components/Select'
import { GroupedSites } from '../components/GroupedSites'
import type { SitePart } from '../components/SitePicker'
import { DeploymentField } from '../components/DeploymentField'
import { RuntimeDialog } from '../components/SiteRuntime'
import { SemanticEditorFields } from '../components/SemanticEditorFields'
import { StreamForm, StreamPanel } from '../components/StreamPanel'
import { AppFields, GatewayTLSFields, PolicyFields, WebFields } from '../components/WebFields'
import { Conditions, Disclosure, OrderButtons, RedirectCode, Tokens, reorder } from '../components/WebControls'
import { webError, webInput } from '../lib/web'
import { Activity, ArrowRight, Bot, CircleAlert, EarthLock, ExternalLink, FileLock2, FolderTree, Globe, HeartPulse, Hourglass, LayoutGrid, Lock, Pencil, Plus, ScanEye, Server, ShieldCheck, Table2, Trash2, Upload, Wrench, type LucideIcon } from 'lucide-react'
import { ArrowUpRight, ChevronDown, Search, X } from 'lucide-react'
import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import '../styles/sites-next.css'
import { Link, useSearchParams } from 'react-router-dom'
import { Dialog } from '../components/Dialog'
import { EMPTY_SITE_DRAFT, MinimalSiteFields, minimalSiteErrors, minimalSiteInput, siteIdentityErrors, splitDomains, type MinimalSiteDraft } from '../components/MinimalSiteFields'
import { ImportReview } from '../components/ImportReview'
import { NginxImportModal } from '../components/NginxImportModal'
import { canAutoSlash, cleanNodes, hasAdvancedRoutes, hasStatic, managedSite, MAX_CACHE_SECONDS, MAX_ROUTES, routeErrors, routeInput, routeKind, routeLabel } from '../lib/routes'
import { readStored } from '../lib/storage'
import { toast } from '../lib/toast'
import { roomStats } from '../lib/roomStats'
import { MAX_SEMANTIC_EDITORS, semanticEditorErrors } from '../lib/semanticEditors'
import { confirmAction, confirmDiscard } from '../components/Feedback'
import { FormDialog } from '../components/FormDialog'
import { useFleet } from '../components/Layout'
import { CrsFields, DlpFields, GatewayFields, GeoFields, PowFields, ProtocolFields, TrapFields, VibeGuardFields } from '../components/ProtectionFields'
import { EncryptFlags, MaintenanceFields, WaitingRoomFields } from '../components/SiteFeatures'
import { Async, Badge, Bar, Button, cx, Empty, Field, FieldGroup, IconButton, NumberInput, Segmented, Skeleton, Switch, Tabs, tone } from '../components/ui'
import { useAccess, WriteOnly } from '../lib/access'
import { api, qs } from '../lib/api'
import { engineStatus, scopedEngines, type EngineMap } from '../lib/engines'
import { collect, inRange, validIpCidr, type Errors } from '../lib/form'
import { dateTime, dec1, dec2, int } from '../lib/format'
import { useAction, useForm, useQuery } from '../lib/hooks'
import { countryName, ENGINE_KEYS, engineMeta, MODES } from '../lib/meta'
import {
  allowIpsError,
  botChallenge,
  certDaysLeft,
  certMeta,
  crsErrors,
  crsOverride,
  DEFAULT_CRS,
  DEFAULT_HEALTH_CHECK,
  DEFAULT_MAINTENANCE,
  deploymentNode,
  dlpConfig,
  dynamicEncrypt,
  fullSettings,
  gatewayDraft,
  gatewayInput,
  type GatewayDraft,
  geoErrors,
  geoRule,
  healthCheck,
  healthErrors,
  maintenanceConfig,
  NODE_STATE,
  nodeState,
  pathsError,
  powErrors,
  roomErrors,
  shieldEnabled,
  shieldSettings,
  splitIps,
  splitPaths,
  trapConfig,
  trapsError,
  upstreamErrors,
  upstreams,
  VIBE_LIMITS,
  vibeGuard,
  vibeInput,
  vibePreset,
  waitingRoom,
} from '../lib/site'
import type { CertStatus, EngineFlags, GatewayConfig, PathRoute, Settings, Site, SiteInput, SiteMode, Upstream } from '../lib/types'

const VIEW_KEY = 'mogate.sites.view'
type View = 'grid' | 'table'
type NewSiteDraft = MinimalSiteDraft & { node_id: string }

const MODE_TONE: Record<SiteMode, string> = {
  protect: 'bg-accent-soft text-accent-text',
  observe: 'bg-warn-soft text-warn-text',
  maintenance: 'bg-maint-soft text-maint-text',
  bypass: 'bg-(--bg-selected) text-ink shadow-xs',
}
const MODE_COLOR: Record<SiteMode, string> = { protect: '--accent-primary', observe: '--status-warning', maintenance: '--status-maintenance', bypass: '--text-muted' }
const modeLabel = (m: (typeof MODES)[number]) =>
  m.value === 'maintenance' ? (
    <span className="inline-flex items-center gap-1">
      <Wrench size={12} aria-hidden />
      {m.label}
    </span>
  ) : (
    m.label
  )

interface CardProps {
  checkbox: ReactNode
  site: Site
  nodeLabel?: string
  trafficNode: string
  engines: EngineMap | undefined
  /** 所选范围内最高的 24h 请求数，用于流量条归一 */
  peak: number
  onUpdate: (s: Site) => void
  onRuntime: () => void
  onEdit: () => void
  onDelete: () => void
}

function matchesSite(site: Site, term: string) {
  if (!term) return true
  const contains = (value: string) => value?.toLowerCase().includes(term)
  const matchesOrigin = (node: Upstream) => contains(node.url)
  return contains(site.name) || String(site.listen_port).includes(term) || (!!site.web?.panel_http && '80'.includes(term))
    || site.domains?.some(contains) || site.listen_addresses?.some(contains)
    || upstreams(site).some(matchesOrigin)
    || site.routes?.some(route => contains(route.path) || route.upstreams?.some(matchesOrigin))
}

export default function Sites() {
  const nodes = useFleet().data?.items ?? []
  const [nodeId, setNodeId] = useState('')
  const trafficNode = nodeId === '*' ? '' : nodeId
  const q = useQuery<{ items: Site[] | null }>('/sites' + qs({ traffic_node_id: trafficNode }), {
    interval: 30_000, resetOnChange: true, retryOnTimeoutMs: 5_000,
  })
  const sites = q.data?.items ?? []
  const names = new Map(nodes.map((n) => [n.id, n.name || n.id]))
  // 节点列表暂不可用时，仍可按已有部署 ID 筛选站点。
  for (const id of [...sites.map(deploymentNode), nodeId]) {
    if (id && id !== 'local' && !names.has(id)) names.set(id, id === '*' ? '全网节点' : id)
  }
  const showNodes = !!nodeId || names.size > 0
  const nodeLabel = (id: string) => !id || id === 'local' ? '本机' : id === '*' ? '全网节点' : names.get(id) || id
  const { admin, readOnly } = useAccess()
  const [kind, setKind] = useState<'web' | 'stream'>('web')
  const [runtime, setRuntime] = useState<Site | null>(null)
  const [streamForm, setStreamForm] = useState<Site | 'new' | null>(null)
  const scoped = nodeId ? sites.filter((s) => deploymentNode(s) === '*' || (deploymentNode(s) || 'local') === nodeId) : sites
  const websites = scoped.filter((s) => !s.stream)
  const searchBox = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [composing, setComposing] = useState<string | null>(null)
  const [mode, setMode] = useState<SiteMode | ''>('')
  const term = query.trim().toLowerCase()
  const matches = websites.filter(s => matchesSite(s, term))
  const visible = mode ? matches.filter(s => s.mode === mode) : matches
  const clearFilters = () => {
    setQuery('')
    setComposing(null)
    setMode('')
  }
  const streams = scoped.filter((s) => s.stream)
  const engines = useQuery<EngineMap>('/engines', { interval: 15_000 }).data
  const { run } = useAction()
  const [view, setView] = useState<View>(() => (readStored(VIEW_KEY) === 'grid' ? 'grid' : 'table'))
  const [editing, setEditing] = useState<Site | NewSiteDraft | 'new' | null>(null)
  const [params, setParams] = useSearchParams()
  const [part, setPart] = useState<SitePart>()
  const [importingNginx, setImportingNginx] = useState(false)
  const createActions = (
    <WriteOnly>
      <div role="group" aria-label="站点接入" className="flex flex-wrap items-center gap-2">
        <Button icon={Upload} onClick={() => setImportingNginx(true)}>从 Nginx 导入</Button>
        {kind === 'web' ? <Button variant="primary" icon={Plus} onClick={() => setEditing('new')}>添加站点</Button>
          : admin && <Button variant="primary" icon={Plus} onClick={() => setStreamForm('new')}>添加四层转发</Button>}
      </div>
    </WriteOnly>
  )
  // 从策略页跳转过来时直接打开对应站点，随后清掉参数，避免刷新后再次弹出
  const editId = params.get('edit')
  useEffect(() => {
    if (!editId || !q.data) return
    const target = q.data.items?.find((s) => s.id === editId && !s.stream)
    if (!target) toast.error('没有找到要编辑的站点，可能已被删除')
    else if (!readOnly) {
      const wanted = params.get('part')
      setPart(wanted === 'traps' || wanted === 'dlp' ? wanted : undefined)
      setEditing(target)
    }
    setParams({}, { replace: true })
  }, [editId, q.data, readOnly, params, setParams])
  const closeEditor = () => {
    setEditing(null)
    setPart(undefined)
  }
  const { reload } = q
  useEffect(() => {
    if (q.data && !q.error) return
    const resume = () => {
      if (document.visibilityState === 'visible') void reload()
    }
    document.addEventListener('visibilitychange', resume)
    return () => document.removeEventListener('visibilitychange', resume)
  }, [q.data, q.error, reload])
  const created = () => {
    clearFilters()
    if (nodeId) setNodeId('')
    if (!trafficNode) void reload()
  }
  useEffect(() => {
    window.addEventListener('mogate:emergency-changed', reload)
    return () => window.removeEventListener('mogate:emergency-changed', reload)
  }, [reload])

  const changeView = (v: View) => {
    localStorage.setItem(VIEW_KEY, v)
    setView(v)
  }
  const remove = async (s: Site) => {
    const ok = await confirmAction({
      title: `删除${s.stream ? "四层转发" : "站点"}「${s.name}」？`,
      body: s.stream ? `端口 ${s.listen_port} 的转发将停止，当前连接会断开。此操作无法撤销。` : `端口 ${s.web?.panel_http ? '80 和 443' : s.listen_port} 上的 ${(s.domains ?? []).join('、')} 将停止服务，访问会失败。历史攻击日志会保留。此操作无法撤销。`,
      action: s.stream ? '删除转发' : '删除站点',
      danger: true,
    })
    if (ok && (await run('delete', () => api.del(`/sites/${s.id}`), `已删除站点「${s.name}」`))) void q.reload()
  }
  const peak = visible.reduce((max, s) => s.traffic_state === 'unavailable' ? max : Math.max(max, s.requests_24h), 1)
  const props = (s: Site, checkbox: ReactNode): CardProps => ({
    checkbox,
    site: s,
    trafficNode,
    nodeLabel: showNodes ? nodeLabel(deploymentNode(s)) : undefined,
    engines: scopedEngines(engines, s.node_id === '*' ? trafficNode : (s.node_id || 'local')),
    peak,
    onUpdate: (next) => {
      // A mutation returns the fleet total. Never show that as a single node's sample.
      const scopedRoom = trafficNode && next.node_id === '*' && next.waiting_room?.enabled
      if (scopedRoom) next = { ...next, waiting_room_stats: null }
      q.setData((d) => ({ items: (d.items ?? []).map((x) => (x.id === next.id ? next : x)) }))
      if (scopedRoom) void reload()
      if (mode && next.mode !== mode && document.activeElement === document.body) searchBox.current?.focus()
    },
    onRuntime: () => setRuntime(s),
    onEdit: () => setEditing(s),
    onDelete: () => remove(s),
  })

  return (
    <div className="sites-next space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="mr-auto">
          <Segmented<'web' | 'stream'> label="服务类型" value={kind} onChange={setKind}
            options={[{ value: 'web', label: q.data ? `网站 (${websites.length})` : '网站' }, { value: 'stream', label: q.data ? `四层转发 (${streams.length})` : '四层转发' }]} />
        </div>
        {showNodes && (
          <label className="flex min-w-0 items-center gap-2 text-[13px] whitespace-nowrap text-ink-2">
            节点筛选
            <Select aria-label="节点筛选" className="min-w-0 w-auto! max-w-52 text-[13px]" value={nodeId} onValue={setNodeId}>
              <option value="">全部节点</option>
              <option value="local">仅本机</option>
              {Array.from(names, ([id, name]) => <option key={id} value={id}>{name}</option>)}
            </Select>
          </label>
        )}
        {createActions}
      </div>
      {kind === 'web' && q.data && websites.length > 0 && <div className="site-tools card">
        <div className="site-filters" role="group" aria-label="按防护模式筛选">
          {[{ value: '' as const, label: '全部' }, ...MODES].map(option => (
            <button key={option.value} type="button" aria-pressed={mode === option.value} onClick={() => setMode(option.value)}>
              {option.label}<span className="num">{option.value ? matches.filter(s => s.mode === option.value).length : matches.length}</span>
            </button>
          ))}
        </div>
        <div className="relative flex min-w-0 flex-1 items-center">
          <Search aria-hidden size={16} className="pointer-events-none absolute left-3 text-ink-3" />
          <input ref={searchBox} className="input min-w-0 pr-11! pl-9!" value={composing ?? query} spellCheck={false}
            placeholder="搜索名称、域名、端口或上游" aria-label="搜索站点名称、域名、端口、路径或上游"
            onCompositionStart={e => setComposing(e.currentTarget.value)}
            onCompositionEnd={e => { setComposing(null); setQuery(e.currentTarget.value) }}
            onChange={e => composing === null ? setQuery(e.target.value) : setComposing(e.target.value)} />
          {query && <IconButton icon={X} label="清空搜索" className="absolute right-0" onClick={() => { setQuery(''); searchBox.current?.focus() }} />}
        </div>
        <Segmented<View>
          label="视图"
          value={view}
          onChange={changeView}
          options={[
            { value: 'grid', label: <ViewLabel icon={LayoutGrid} text="卡片" /> },
            { value: 'table', label: <ViewLabel icon={Table2} text="表格" /> },
          ]}
        />
      </div>}

      <Async q={q} skeleton={
        <div role="status" className="space-y-3">
          <p className="text-[13px] text-ink-2">正在读取防护站点…</p>
          <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-96" />)}</div>
        </div>
      }>
        {() =>
          kind === 'stream' ? (
            <StreamPanel sites={streams} nodeLabel={nodeLabel} runtime={setRuntime} edit={setStreamForm} remove={remove} />
          ) : !websites.length && nodeId ? (
            <div className="card">
              <Empty icon={Server} title="该节点暂无站点" action={<Button onClick={() => { setNodeId(''); clearFilters() }}>查看全部站点</Button>} />
            </div>
          ) : !websites.length ? (
            <div className="card">
              <Empty icon={Globe} title="还没有防护站点" action={<div className="flex flex-wrap justify-center gap-2">{createActions}</div>}>
                填写域名和监听端口，选择托管静态文件、代理后端服务，或按请求路径分流。
              </Empty>
            </div>
          ) : !visible.length ? (
            <div className="card" role="status">
              <Empty icon={Search} title="没有符合条件的站点"
                action={<Button onClick={() => { clearFilters(); searchBox.current?.focus() }}>清除筛选</Button>}>
                请检查搜索内容或切换防护模式筛选。
              </Empty>
            </div>
          ) : (
            <GroupedSites key={JSON.stringify([nodeId, mode, term])} sites={visible} grid={view === 'grid'} nodeLabel={nodeLabel} reload={reload} stale={!!q.error}>
              {(members, checkbox) => view === 'grid' ? (
                <div className={cx('grid gap-4', members.length === 1 && 'h-full', members.length > 1 && 'lg:grid-cols-2', members.length > 2 && '2xl:grid-cols-3')}>
                  {members.map((s) => (
                    <SiteCard key={s.id} {...props(s, checkbox(s))} />
                  ))}
                </div>
              ) : (
                members.map((s) => <SiteRow key={s.id} grouped={members.length > 1} {...props(s, checkbox(s))} />)
              )}
            </GroupedSites>
          )
        }
      </Async>

      {runtime && <RuntimeDialog initialNode={trafficNode} site={runtime} onClose={() => setRuntime(null)} />}
      {streamForm && <StreamForm site={streamForm} onClose={() => setStreamForm(null)} onSaved={streamForm === 'new' ? created : reload} />}
      {importingNginx && <NginxImportModal nodes={nodes} onClose={() => setImportingNginx(false)} onImported={(added) => {
        if (added?.length) setKind(added.every((s) => s.stream) ? 'stream' : 'web')
        if (added?.length) created()
        else void reload()
      }} />}
      {editing === 'new' ? (
        <MinimalCreate onAdvanced={setEditing} onClose={() => setEditing(null)} onSaved={created} />
      ) : editing && (
        <SiteForm initialSite={editing} part={part} onClose={closeEditor} onSaved={'id' in editing ? reload : created} />
      )}
    </div>
  )
}

const ViewLabel = ({ icon: Icon, text }: { icon: typeof Table2; text: string }) => (
  <span className="inline-flex items-center gap-1.5">
    <Icon size={14} aria-hidden />
    {text}
  </span>
)

function useSiteActions({ site, onUpdate }: CardProps) {
  const { pending, run } = useAction()
  const { readOnly, admin } = useAccess()
  const apply = (key: string, fn: () => Promise<Site>, msg: string) =>
    // 统计数字只在列表接口中计算，保留当前显示值
    run(key, async () => {
      const next = await fn()
      onUpdate({ ...next, traffic_state: site.traffic_state, requests_24h: site.requests_24h, blocked_24h: site.blocked_24h, waiting_room_stats: next.waiting_room_stats ?? site.waiting_room_stats })
    }, msg)
  return {
    disabled: readOnly || !!pending,
    staticLocked: !admin && managedSite(site),
    setMode: async (mode: SiteMode) => {
      const next = MODES.find(m => m.value === mode)!
      const ok = await confirmAction({
        title: `切换至${next.label}模式？`,
        body: `${site.name}（端口 ${site.listen_port}）${site.enabled ? '将立即生效' : '将在站点启用后生效'}。${next.hint}。`,
        action: '确认切换',
        danger: mode === 'maintenance' || mode === 'bypass',
      })
      if (ok) await apply('mode', () => api.patch<Site>(`/sites/${site.id}/mode`, { mode }), `「${site.name}」已切换为${next.label}模式`)
    },
    setEngine: (key: keyof EngineFlags, on: boolean) =>
      apply(
        key,
        () => api.patch<Site>(`/sites/${site.id}/mode`, { mode: site.mode, engines: { ...site.engines, semantic: site.engines.semantic ?? true, [key]: on } }),
        `「${site.name}」已${on ? '启用' : '停用'} ${engineMeta(key).short}`,
      ),
    setRoom: (enabled: boolean) =>
      apply('room', () => api.put<Site>(`/sites/${site.id}`, { waiting_room: { ...waitingRoom(site), enabled } }), `「${site.name}」已${enabled ? '启用' : '停用'}等候室`),
    setEncrypt: (enabled: boolean) =>
      apply('encrypt', () => api.put<Site>(`/sites/${site.id}`, { dynamic_encrypt: { ...dynamicEncrypt(site), enabled } }), `「${site.name}」已${enabled ? '启用' : '停用'}动态加密`),
    setPow: (enabled: boolean) =>
      apply('pow', () => api.put<Site>(`/sites/${site.id}`, { bot_challenge: shieldSettings(enabled) }), `「${site.name}」已${enabled ? '启用' : '停用'}全站五秒盾`),
    setDlp: (enabled: boolean) =>
      apply('dlp', () => api.put<Site>(`/sites/${site.id}`, { dlp: { ...dlpConfig(site), enabled } }), `「${site.name}」已${enabled ? '启用' : '停用'}数据防泄漏`),
    setEnabled: (enabled: boolean) => apply('enabled', () => api.put<Site>(`/sites/${site.id}`, { enabled }), `站点「${site.name}」已${enabled ? '启用' : '停用'}`),
  }
}

function SiteCard(p: CardProps) {
  const { site: s, onEdit, onDelete } = p
  const act = useSiteActions(p)
  const days = certDaysLeft(s.cert_expires_at)
  const rate = s.requests_24h ? s.blocked_24h / s.requests_24h : 0
  return (
    <article className="site-card card flex min-w-0 scroll-mt-40 flex-col" style={tone(s.enabled ? MODE_COLOR[s.mode] : '--text-muted')} aria-label={s.name}>
      <header className="flex items-center gap-2 px-3 py-3.5 sm:px-5">
        {p.checkbox || <span className="tile relative mr-1">
          <Globe size={17} aria-hidden />
          <span className={cx('lamp absolute right-0 bottom-0 size-2! ring-2 ring-surface', s.enabled && s.mode === 'protect' && 'animate-pulse-dot')} aria-hidden />
        </span>}
        <h3 className="mr-auto min-w-0 truncate text-[15px] font-semibold" title={s.name}>
          {s.name}
        </h3>
        <Switch checked={s.enabled} disabled={act.disabled || act.staticLocked || !!s.import_review?.length} onChange={act.setEnabled} label={`启用站点 ${s.name}`} />
        <WriteOnly>
          <IconButton label={`编辑 ${s.name}`} icon={Pencil} onClick={onEdit} />
          {!act.staticLocked && <IconButton label={`删除 ${s.name}`} icon={Trash2} danger onClick={onDelete} />}
        </WriteOnly>
      </header>
      <div className={cx('flex flex-1 flex-col divide-y divide-line border-t border-line *:px-5 *:py-4', !s.enabled && 'grayscale')}>
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {p.nodeLabel && <Badge icon={Server}><span className="max-w-40 truncate" title={p.nodeLabel}>{p.nodeLabel}</span></Badge>}
            {!!s.import_review?.length ? <Badge tone="warn">待核对草稿</Badge> : !s.enabled && <Badge>已停用</Badge>}
            {!!s.listen_addresses?.length && <span className="num text-xs text-ink-2 [overflow-wrap:anywhere]">{s.listen_addresses.join('、')}</span>}
            <CertBadge site={s} />
            <Domains domains={s.domains?.filter((d) => d !== s.name) ?? []} />
          </div>
          {s.tls_enabled && (s.cert_issuer || days !== null) && (
            <p className="-mt-1 text-xs text-ink-2">
              {s.cert_issuer && <span className="mr-2">由 {s.cert_issuer} 签发</span>}
              {days !== null && (
                <span className={cx((s.cert_expiring_soon ?? days < 14) && 'text-warn-text')} title={dateTime(s.cert_expires_at)}>
                  {days < 0 ? '证书已过期' : `${days} 天后到期`}
                </span>
              )}
            </p>
          )}
          <ModeControl site={s} pending={act.disabled} onChange={act.setMode} full />
          {s.enabled && s.mode === 'maintenance' && <MaintenanceNotice site={s} />}
        </div>
        <Flow site={s} />
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-auto text-[13px] font-medium">运行状态</span>
            {!!s.web?.access_log && <Badge>访问日志</Badge>}
            {!!(s.web?.cache?.smart_ttl || s.routes?.some((r) => r.policy?.cache?.smart_ttl)) && <Badge>智能缓存</Badge>}
            {!!(s.web?.cache?.ttl || s.routes?.some((r) => r.policy?.cache?.ttl)) && <Badge>固定缓存</Badge>}
            <SiteLogs {...p} />
            <Button small variant="ghost" icon={Activity} aria-label={`运行详情 ${s.name}`} onClick={p.onRuntime}>运行详情</Button>
          </div>
          {s.traffic_state === 'partial' && <p className="text-xs text-warn-text">仅统计已上报的流量</p>}
          {s.traffic_state === 'unavailable' ? (
            <p className="py-2 text-[13px] text-ink-2">近 24 小时暂无数据，请在运行详情中查看节点状态。</p>
          ) : <dl className="grid grid-cols-2 gap-4 text-[13px]">
            <Counter label="24h 请求" value={s.requests_24h} ratio={s.requests_24h / p.peak} color="--accent-cyber" to={null} />
            <Counter
              label="24h 拦截"
              value={s.blocked_24h}
              ratio={rate}
              color="--status-danger"
              note={`${dec2(rate * 100)}%`}
              to={'/events' + qs({ site_id: s.id, node_id: p.trafficNode, range: '24h', action: 'blocked' })}
            />
          </dl>}
        </div>
        <div className="flex-1 space-y-2">
          <PolicyBadges site={s} />
          <Capabilities site={s} engines={p.engines} pending={act.disabled} act={act} />
        </div>
      </div>
    </article>
  )
}

function SiteLogs({ site, trafficNode }: CardProps) {
  return (
    <Link to={'/events' + qs({ site_id: site.id, node_id: trafficNode, range: '24h' })}
      className="inline-flex min-h-8 items-center gap-1 rounded-control px-2 text-[13px] whitespace-nowrap text-ink-2 hover:bg-accent-soft hover:text-accent-text max-md:min-h-11"
      aria-label={`查看 ${site.name} 的攻击日志`}>
      日志<ArrowUpRight size={14} aria-hidden />
    </Link>
  )
}

function SiteRow(p: CardProps & { grouped: boolean }) {
  const { site: s, onEdit, onDelete } = p
  // The group header carries the primary domain. Keep aliases and show the
  // primary domain again if a filter leaves just one listener.
  const domains = p.grouped ? s.domains?.slice(1) : s.domains
  const act = useSiteActions(p)
  const [expanded, setExpanded] = useState(false)
  const panelId = useId()
  const selectedEngines = ENGINE_KEYS.filter((key) => engineSelected(s, key))
  const extra = [shieldEnabled(s.bot_challenge), dlpConfig(s).enabled, waitingRoom(s).enabled, dynamicEncrypt(s).enabled]
  const configured = selectedEngines.length + extra.filter(Boolean).length
  const total = ENGINE_KEYS.length + extra.length
  const idle = selectedEngines.filter((key) => p.engines?.[key] && p.engines[key].status !== 'running')
  const measured = s.traffic_state !== 'unavailable'
  const rate = s.requests_24h ? s.blocked_24h / s.requests_24h : 0
  return (
    <>
      <tr className="site-row scroll-mt-40" data-expanded={expanded}>
        <td className="site-host">
          <div className="flex items-start gap-2">
            {p.checkbox}
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold [overflow-wrap:anywhere]">{s.name}</span>
                <CertBadge site={s} />
                {p.nodeLabel && <Badge icon={Server}><span className="max-w-40 truncate" title={p.nodeLabel}>{p.nodeLabel}</span></Badge>}
                {!!s.import_review?.length ? <Badge tone="warn">待核对草稿</Badge> : !s.enabled && <Badge>已停用</Badge>}
              </div>
              {domains?.length && (domains.length > 1 || domains[0] !== s.name) ?
                <div className="flex flex-wrap gap-1"><Domains domains={domains} /></div> : null}
              {!!s.listen_addresses?.length && <span className="num block text-xs text-ink-2 [overflow-wrap:anywhere]">{s.listen_addresses.join('、')}</span>}
              <NodeSummary site={s} />
              <PolicyBadges site={s} />
            </div>
          </div>
        </td>
        <td>
          <span className="site-mobile-label">24h 请求</span>
          {measured ? <div className="space-y-2">
            <span className="num block">{int(s.requests_24h)}</span>
            <Bar ratio={s.requests_24h / p.peak} color="--accent-primary" />
          </div> : '暂无数据'}
          {s.traffic_state === 'partial' && <span className="block text-xs text-warn-text">部分统计</span>}
        </td>
        <td>
          <span className="site-mobile-label">24h 拦截</span>
          {measured ? <Link className="num block hover:text-accent-text"
            to={'/events' + qs({ site_id: s.id, node_id: p.trafficNode, range: '24h', action: 'blocked' })}>
            {int(s.blocked_24h)}
            <span className="block text-xs text-ink-2">拦截率 {dec2(rate * 100)}%</span>
          </Link> : '暂无数据'}
        </td>
        <td className="site-mode-cell">
          <ModeControl site={s} pending={act.disabled} onChange={act.setMode} full />
          {s.enabled && s.mode === 'maintenance' && <p className="mt-1 text-xs text-maint-text">维护中 · 返回 503</p>}
        </td>
        <td className="site-capabilities">
          <button type="button" aria-expanded={expanded} aria-controls={panelId}
            aria-label={`${s.name} 防护能力，已选 ${configured} 项，共 ${total} 项${idle.length ? `，${idle.length} 项未运行` : ''}`}
            title={idle.length ? idle.map((key) => engineMeta(key).label + ' · ' + engineStatus(p.engines?.[key]).label).join('、') : '查看和调整站点防护能力'}
            onClick={() => setExpanded(!expanded)}>
            <span className="num">{configured}<span className="text-ink-2">/{total}</span></span>
            <ChevronDown size={14} aria-hidden />
            {!!idle.length && <span className="text-xs text-warn-text">{idle.length} 项未运行</span>}
          </button>
        </td>
        <td className="site-operations">
          <div className="flex flex-wrap items-center justify-end gap-y-1">
            <Switch checked={s.enabled} disabled={act.disabled || act.staticLocked || !!s.import_review?.length} onChange={act.setEnabled} label={`启用站点 ${s.name}`} />
            <SiteLogs {...p} />
            <IconButton label={`运行详情 ${s.name}`} icon={Activity} onClick={p.onRuntime} />
            <WriteOnly>
              <IconButton label={`编辑 ${s.name}`} icon={Pencil} onClick={onEdit} />
              {!act.staticLocked && <IconButton label={`删除 ${s.name}`} icon={Trash2} danger onClick={onDelete} />}
            </WriteOnly>
          </div>
        </td>
      </tr>
      <tr className="site-quick" id={panelId}>
        <td colSpan={6}>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-ink-2">防护能力</span>
            <Capabilities site={s} engines={p.engines} pending={act.disabled} act={act} compact />
          </div>
        </td>
      </tr>
    </>
  )
}

function CertBadge({ site }: { site: Site }) {
  const c = certMeta(site)
  return (
    <span title={c.hint} className="inline-flex flex-wrap gap-1.5">
      <Badge tone={c.tone} icon={c.icon}>
        {c.label}
      </Badge>
      {site.cert_expiring_soon === true && <Badge tone="warn">证书临期</Badge>}
    </span>
  )
}

function Domains({ domains }: { domains: string[] }) {
  const shown = domains.slice(0, 3)
  const rest = domains.slice(3)
  return (
    <>
      {shown.map((d) => (
        <span key={d} className="num max-w-full truncate rounded-md bg-subtle px-[7px] py-0.5 text-[11.5px] leading-4 text-ink-2" title={d}>
          {d === '*' ? '* 任意域名' : d}
        </span>
      ))}
      {rest.length > 0 && (
        <details className="text-xs text-ink-2">
          <summary className="py-0.5">另有 {rest.length} 个</summary>
          <span className="num [overflow-wrap:anywhere]">{rest.join('、')}</span>
        </details>
      )}
    </>
  )
}

const LB_LABEL = { round_robin: '加权轮询', ip_hash: '来源 IP 固定', least_conn: '加权最少连接', sticky: 'Cookie 会话保持' }

function NodeDot({ node, check }: { node: Upstream; check: boolean }) {
  const m = NODE_STATE[nodeState(node, check)]
  return <span className="size-1.5 shrink-0 rounded-full bg-(--tone)" style={tone(m.color)} role="img" aria-label={m.label} />
}

const nodeTitle = (n: Upstream, check: boolean) =>
  `${n.url}\n${check ? (n.unreported ? '探测数据不完整' : NODE_STATE[nodeState(n, check)].label) : '未开启健康检查'}${n.last_error ? `：${n.last_error}` : ''}`

function routeSummary(s: Site) {
  if (!s.routes?.length) return ''
  if (s.routes.some((r) => r.app || r.redirect || r.status)) return '路径分流 · ' + s.routes.length + ' 条规则'
  const isStatic = hasStatic(s.routes)
  const isProxy = !!upstreams(s).length || s.routes.some((r) => r.upstreams?.length)
  return `${isStatic ? isProxy ? '混合站点' : '静态托管' : '代理分流'} · ${s.routes.length} 条规则`
}

function Flow({ site: s }: { site: Site }) {
  const nodes = upstreams(s)
  const check = healthCheck(s).enabled
  const allNodes = nodes.concat(s.routes?.flatMap((r) => r.upstreams ?? []) ?? [])
  const down = allNodes.filter((n) => nodeState(n, check) === 'down').length
  return (
    <div className="text-[13px]">
      <div className="flex items-center gap-2">
        <span className="num shrink-0 rounded-md bg-subtle px-2 py-0.5 font-medium">{s.web?.panel_http ? ':80 / :443' : `:${s.listen_port}`}</span>
        <ArrowRight size={14} className="shrink-0 text-ink-3" role="img" aria-label="转发到" />
        <span className="flex min-w-0 items-center gap-1.5">
          <Server size={14} className="shrink-0 text-ink-2" aria-hidden />
          <span className="whitespace-nowrap">{routeSummary(s) || `${nodes.length} 个节点`}</span>
          {nodes.length > 1 && <span className="truncate text-xs text-ink-2">{LB_LABEL[s.lb_strategy ?? 'round_robin']}</span>}
          {allNodes.some((n) => n.unreported) && <span className="text-xs text-warn-text">探测数据不完整</span>}
          {down > 0 && <span className="text-xs whitespace-nowrap text-danger-text">{down} 个异常</span>}
        </span>
      </div>
      <ul tabIndex={((s.routes?.length ?? 0) + nodes.length) > 3 ? 0 : undefined} aria-label="路径与节点" className="mt-2.5 max-h-24 space-y-1.5 overflow-y-auto">
        {s.routes?.map((r, i) => (
          <li key={i} className="flex items-center gap-2" title={routeLabel(r)}>
            <Badge>{routeKind(r)}</Badge>
            <span className="num min-w-0 truncate">{routeLabel(r)}</span>
            {check && r.upstreams?.map((n, j) => (
              <span key={j} className="inline-flex" title={nodeTitle(n, check)}><NodeDot node={n} check={check} /></span>
            ))}
          </li>
        ))}
        {nodes.map((n) => (
          <li key={n.url} className="flex items-center gap-2" title={nodeTitle(n, check)}>
            {n.backup ? <Badge>备用</Badge> : !!s.routes?.length && <Badge>默认</Badge>}
            <NodeDot node={n} check={check} />
            <span className="num min-w-0 flex-1 truncate">{n.url}</span>
            {nodes.length > 1 && <span className="shrink-0 text-xs text-ink-3">权重 {n.weight ?? 1}</span>}
            {check && nodeState(n, check) === 'up' && <span className="num shrink-0 text-xs text-ink-2">{dec1(n.latency_ms)} ms</span>}
          </li>
        ))}
      </ul>
    </div>
  )
}

/** 表格视图中的监听与路由摘要 */
function NodeSummary({ site: s }: { site: Site }) {
  const nodes = upstreams(s)
  const check = healthCheck(s).enabled
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-xs text-ink-2" title={[...(s.routes ?? []).map(routeLabel), ...nodes.map((n) => nodeTitle(n, check))].join('\n')}>
      <span className="num [overflow-wrap:anywhere]">
        {s.web?.panel_http ? ':80 / :443' : `:${s.listen_port}`} → {routeSummary(s) || nodes[0]?.url}
      </span>
      {nodes.map((n) => (
        <NodeDot key={n.url} node={n} check={check} />
      ))}
      {nodes.length > 1 && <span className="text-xs whitespace-nowrap text-ink-2">{nodes.length} 个节点</span>}
    </span>
  )
}

/** 覆盖了全局策略的站点级配置，仅在生效时出现 */
function PolicyBadges({ site, className }: { site: Site; className?: string }) {
  const crs = crsOverride(site)
  const geo = geoRule(site.geo)
  const capabilities = [
    site.auth_gate?.enabled && '认证门',
    site.http3_enabled && 'HTTP/3',
    site.upload_guard?.enabled && '上传防护',
    site.hotlink?.enabled && '防盗链',
  ].filter((label): label is string => !!label)
  if (!crs.enabled && !geo.enabled && !capabilities.length) return null
  return (
    <div className={cx('flex flex-wrap gap-1.5', className)}>
      {capabilities.map((label) => <Badge key={label}>{label}</Badge>)}
      {crs.enabled && (
        <span title={`偏执等级 ${crs.paranoia_level}，评分阈值 ${crs.anomaly_threshold}，额外关闭 ${crs.disabled_groups.length} 个分类`}>
          <Badge tone="accent" icon={ShieldCheck}>
            独立 CRS，{crs.paranoia_level} 级
          </Badge>
        </span>
      )}
      {geo.enabled && (
        <span title={geo.countries.map(countryName).join('、')}>
          <Badge tone="cyber" icon={EarthLock}>
            地区封禁，{geo.mode === 'whitelist' ? '仅放行' : '限制'} {geo.countries.length} 个地区
          </Badge>
        </span>
      )}
    </div>
  )
}

interface CounterProps {
  label: string
  value: number
  ratio: number
  color: string
  note?: string
  to: string | null
}

function Counter({ label, value, ratio, color, note, to }: CounterProps) {
  return (
    <div>
      <dt className="text-ink-2">{label}</dt>
      <dd>
        <span className="mb-1.5 flex flex-wrap items-baseline justify-between gap-x-2">
          <span className="num text-xl leading-snug font-semibold [overflow-wrap:anywhere]">
            {to && value > 0 ? (
              <Link to={to} className="underline decoration-line-strong underline-offset-4 hover:decoration-current" title="查看拦截日志">
                {int(value)}
              </Link>
            ) : (
              int(value)
            )}
          </span>
          {note && <span className="num text-xs text-ink-2">{note}</span>}
        </span>
        <Bar ratio={ratio} color={color} />
      </dd>
    </div>
  )
}

function ModeControl({ site, pending, onChange, full }: { site: Site; pending: boolean; onChange: (m: SiteMode) => void; full?: boolean }) {
  return (
    <Segmented<SiteMode>
      label={`${site.name} 的防护模式`}
      value={site.mode}
      full={full}
      disabled={pending}
      options={MODES.map((m) => ({ value: m.value, label: modeLabel(m), title: m.hint }))}
      tone={(m) => MODE_TONE[m]}
      onChange={onChange}
    />
  )
}

function MaintenanceNotice({ site }: { site: Site }) {
  const m = maintenanceConfig(site)
  return (
    <p className="flex items-center gap-2 rounded-control bg-maint-soft px-3 py-1.5 text-[13px] text-maint-text">
      <Wrench size={14} className="shrink-0" aria-hidden />
      <span className="font-medium whitespace-nowrap">维护中 · 返回 503</span>
      <span className="ml-auto truncate text-xs" title={m.allow_ips.join('\n')}>
        {m.allow_ips.length ? `${m.allow_ips.length} 条白名单放行` : '未设置白名单'}
      </span>
    </p>
  )
}

interface ChipProps {
  icon: LucideIcon
  color: string
  label: string
  on: boolean
  pending: boolean
  /** 状态说明，附加在标签之后 */
  note?: ReactNode
  title: string
  compact?: boolean
  onToggle: (on: boolean) => void
}

function Chip({ icon: Icon, color, label, on, pending, note, title, compact, onToggle }: ChipProps) {
  return (
    <button
      type="button"
      aria-pressed={on}
      aria-label={compact ? label : undefined}
      disabled={pending}
      title={title}
      onClick={() => onToggle(!on)}
      style={tone(color)}
      className={cx(
        'inline-flex min-h-8 items-center gap-1 rounded-md border px-2 text-xs whitespace-nowrap transition-colors duration-150 disabled:cursor-not-allowed max-md:min-h-11',
        on
          ? 'border-transparent bg-(--tone)/10 text-ink hover:bg-(--tone)/18'
          : 'border-line text-ink-3 hover:bg-hover hover:text-ink',
      )}
    >
      <Icon size={14} className={cx('shrink-0', on && 'text-(--tone)')} aria-hidden />
      {compact ? <span className="site-short-label">{label}{on ? note : ' · 关'}</span> : (
        <>
          <span className="truncate">{label}</span>
          <span className="ml-auto">{on ? (note ?? <span className="lamp mx-[3px] size-1.5!" aria-hidden />) : '关'}</span>
        </>
      )}
    </button>
  )
}

interface ChipsProps {
  site: Pick<Site, 'engines'>
  engines: EngineMap | undefined
  pending: boolean
  compact?: boolean
  keys?: (keyof EngineFlags)[]
  onToggle: (key: keyof EngineFlags, on: boolean) => void
}

const engineSelected = (site: Pick<Site, 'engines'>, key: keyof EngineFlags) =>
  site.engines?.[key] ?? (key === 'semantic')

function EngineChips({ site, engines, pending, compact, keys = ENGINE_KEYS, onToggle }: ChipsProps) {
  return keys.map((key) => {
    const m = engineMeta(key)
    const on = engineSelected(site, key)
    const status = engines && engineStatus(engines[key])
    // 站点已勾选但引擎在全局并未工作时，直接标明
    const idle = on && status && engines[key]?.status !== 'running' ? status : null
    return (
      <Chip
        key={key}
        icon={m.icon}
        color={m.color}
        label={m.short}
        on={on}
        pending={pending}
        compact={compact}
        note={idle && <span className="text-warn-text">{idle.label}</span>}
        title={`${m.label}：${on ? '已启用' : '已停用'}${status ? `，引擎${status.label}` : ''}`}
        onToggle={(v) => onToggle(key, v)}
      />
    )
  })
}

/** 站点防护能力，点击即时启停 */
function Capabilities({ site: s, engines, pending, act, compact }: { site: Site; engines: EngineMap | undefined; pending: boolean; act: ReturnType<typeof useSiteActions>; compact?: boolean }) {
  const room = waitingRoom(s)
  const enc = dynamicEncrypt(s)
  const pow = botChallenge(s)
  const dlp = dlpConfig(s)
  const { data, online, label, partial } = roomStats(s)
  const capacity = data?.max_concurrent || room.max_concurrent
  const queueNote = !data ? label : partial ? `排队小计 ${int(data.queued_users)}`
    : data.queued_users > 0 ? `排队 ${int(data.queued_users)}` : `通行 ${int(data.active_users)}/${int(capacity)}`
  const shared = { engines, pending, compact, site: s, onToggle: act.setEngine }
  return (
    <div role="group" aria-label="防护能力" className={compact ? 'flex flex-wrap gap-1' : 'grid grid-cols-[repeat(auto-fit,minmax(8.25rem,1fr))] gap-1.5'}>
      <EngineChips {...shared} keys={['coraza', 'semantic', 'crowdsec', 'cc']} />
      <Chip
        icon={Bot}
        color="--engine-pow"
        label="全站五秒盾"
        on={shieldEnabled(pow)}
        pending={pending}
        compact={compact}
        title={shieldEnabled(pow) ? `全站五秒盾已开启，${pow.mode === 'captcha' ? 'SVG 图形验证码' : `PoW 难度 ${pow.difficulty}`}` : '全站五秒盾已关闭，等候室入场验证和规则验证仍按各自配置生效。'}
        onToggle={act.setPow}
      />
      <Chip
        icon={ScanEye}
        color="--engine-dlp"
        label="防泄漏"
        on={dlp.enabled}
        pending={pending}
        compact={compact}
        note={<span className="text-ink-2">{dlp.action === 'mask' ? '脱敏' : '阻断'}</span>}
        title={`数据防泄漏 (DLP)：${dlp.enabled ? (dlp.action === 'mask' ? '脱敏后返回' : '阻断响应') : '已停用'}`}
        onToggle={act.setDlp}
      />
      <Chip
        icon={Hourglass}
        color="--engine-waiting"
        label="等候室"
        on={room.enabled}
        pending={pending}
        compact={compact}
        note={<span className={cx('num', !data || partial || data.queued_users > 0 ? 'text-warn-text' : 'text-ink-2')}>{queueNote}</span>}
        title={data ? `等候室${partial ? '（仅含已上报节点）' : ''}：前台在线 ${online == null ? '未上报' : int(online)}，有效通行 ${int(data.active_users)} / ${int(capacity)}，正在排队 ${int(data.queued_users)}` : `等候室：${label}`}
        onToggle={act.setRoom}
      />
      <Chip icon={FileLock2} color="--engine-encrypt" label="动态加密" on={enc.enabled} pending={pending} compact={compact} title={`页面动态加密：${enc.enabled ? '已启用' : '已停用'}`} onToggle={act.setEncrypt} />
      <EngineChips {...shared} keys={['openappsec']} />
    </div>
  )
}

type SiteDraft = Omit<SiteInput, keyof GatewayConfig | 'domains' | 'auto_tls' | 'upstream'> & { gateway: GatewayDraft; domains: string; auto_tls: boolean; exclude: string; dlpPaths: string; trapPaths: string; allow_ips: string }

const pemBlock = (v: string, type: string) => new RegExp(`-----BEGIN [A-Z ]*${type}-----[\\s\\S]+-----END [A-Z ]*${type}-----`).test(v)

function validateSite(f: SiteDraft, keySaved = false, savedTTL?: number): Errors {
  const { auth_gate: gate, upload_guard: upload, force_https, https_port } = f.gateway
  const manual = f.tls_enabled && !f.auto_tls
  return collect({
    ...siteIdentityErrors(f),
    ...semanticEditorErrors(f.semantic_editors),
    listen_addresses: (f.listen_addresses?.length ?? 0) > 32 ? '最多填写 32 个监听地址' :
      f.listen_addresses?.some((a) => a.includes('/') || !validIpCidr(a)) && '请填写不带端口和网段前缀的 IPv4 或 IPv6 地址',
    web: webError(f.web),
    gateway_tls: f.web?.panel_http && (!f.web.baota_compat || !f.tls_enabled || f.listen_port !== 443 || f.web.redirect_port || force_https || f.web.client_ca_pem)
      ? '已合并 HTTP 80，请保留宝塔兼容和 HTTPS 443，关闭额外跳转和访客证书验证'
      : f.web?.redirect_port && (!force_https || !f.tls_enabled || f.web.redirect_port === f.listen_port || !inRange(f.web.redirect_port, 1, 65535))
      ? '额外监听需开启 HTTPS 和强制跳转，端口须与站点主端口不同'
      : !!f.web?.client_ca_pem && !f.tls_enabled && '请开启 HTTPS，或清空访客证书验证中的 CA',
    https_port: force_https && !inRange(https_port, 1, 65535) && '端口应为 1 到 65535 的整数',
    gate_username: gate.enabled && !gate.username.trim() && '请填写认证用户名',
    gate_password: gate.enabled && (!gate.password_set && !gate.password ? '首次启用需设置密码' : new TextEncoder().encode(gate.password).length > 72 && '密码最多 72 字节'),
    gate_ttl: gate.enabled && !inRange(gate.ttl_sec, 1, Number.MAX_SAFE_INTEGER) && '有效期应为正整数',
    gate_paths: gate.enabled && pathsError(gate.exclude_paths),
    upload_size: upload.enabled && !inRange(upload.max_body_mb, 1, Number.MAX_SAFE_INTEGER) && '上传上限应为正整数',
    ...upstreamErrors(f.upstreams),
    ...routeErrors(f.routes, f.upstreams.length > 0, !!f.web?.rewrites?.length),
    ...(f.health_check.enabled && healthErrors(f.health_check)),
    cert_pem: manual && !pemBlock(f.cert_pem, 'CERTIFICATE') && '请粘贴 PEM 证书，需包含 BEGIN CERTIFICATE 与 END CERTIFICATE',
    key_pem: manual && !(keySaved && !f.key_pem) && !pemBlock(f.key_pem, 'PRIVATE KEY') && '请粘贴 PEM 私钥，需包含 BEGIN PRIVATE KEY 与 END PRIVATE KEY',
    ...(f.crs_override.enabled && crsErrors(f.crs_override)),
    ...(f.vibe_guard.enabled && f.vibe_guard.adaptive_ban && Object.fromEntries(
      VIBE_LIMITS.map(({ key, min, max }) => [key, !inRange(f.vibe_guard[key], min, max) && `请填写 ${min} 到 ${max} 的整数`]),
    )),
    trap_paths: f.traps.mode !== 'off' && trapsError(f.trapPaths),
    dlp_paths: f.dlp.enabled && pathsError(f.dlpPaths),
    ...(f.geo.enabled && geoErrors(f.geo)),
    ...powErrors(f.bot_challenge, savedTTL),
    ...(f.waiting_room.enabled && roomErrors(f.waiting_room)),
    exclude: f.dynamic_encrypt.enabled && pathsError(f.exclude),
    allow_ips: allowIpsError(f.allow_ips),
  })
}

type FormTab = 'basic' | 'web' | 'tls' | 'security' | 'advanced'
const FORM_TABS: { value: FormTab; label: string; fields: RegExp }[] = [
  { value: 'basic', label: '基础与路由', fields: /^(name$|domains$|listen_port$|listen_addresses$|node_|weight_|hc_|route)/ },
  { value: 'web', label: '网关策略', fields: /^web$/ },
  { value: 'tls', label: '证书与模式', fields: /(_pem|^allow_ips|^https_port|^gateway_tls)$/ },
  { value: 'security', label: '核心安全', fields: /^(crs|geo|adaptive|semantic|trap)_/ },
  { value: 'advanced', label: '高级防护', fields: /^(dlp_|gate_|upload_|pow_|max_concurrent$|session_ttl_sec$|queue_timeout_sec$|path_pattern$|exclude$)/ },
]
const PART_TAB: Record<SitePart, FormTab> = { traps: 'security', dlp: 'advanced' }
const hasError = (t: (typeof FORM_TABS)[number], errors: Errors) => Object.keys(errors).some((k) => t.fields.test(k))

/** 停用的功能可能留有未填完的参数，改用默认值提交以免被服务端拒绝 */
const settled = <T extends { enabled: boolean }>(value: T, errors: Parameters<typeof collect>[0], fallback: T): T =>
  value.enabled || !Object.keys(collect(errors)).length ? value : { ...fallback, enabled: false }

function MinimalCreate({ onAdvanced, onClose, onSaved }: { onAdvanced: (draft: NewSiteDraft) => void; onClose: () => void; onSaved: () => void }) {
  const { f, set, errors, dirty, pending, submit, ref } = useForm<NewSiteDraft>({ ...EMPTY_SITE_DRAFT, node_id: '' }, minimalSiteErrors)
  const close = async () => {
    if (!pending && (!dirty || (await confirmDiscard()))) onClose()
  }
  return (
    <Dialog
      title="添加站点"
      placement="right"
      width="36rem"
      subtitle="选择服务类型和部署节点，创建后将按所选模式接收流量。"
      onClose={close}
      footer={
        <>
          {!!Object.keys(errors).length && <span role="status" className="mr-auto text-[13px] text-danger-text">{Object.keys(errors).length} 处待修改</span>}
          <Button onClick={close} disabled={pending}>取消</Button>
          <Button variant="primary" type="submit" form="minimal-site-create" loading={pending}>创建站点</Button>
        </>
      }
    >
      <form id="minimal-site-create" ref={ref} noValidate onSubmit={async (event) => {
        event.preventDefault()
        if (await submit((draft) => api.post('/sites', { ...minimalSiteInput(draft), node_id: deploymentNode(draft) }), '站点已创建')) {
          onSaved()
          onClose()
        }
      }}>
        <fieldset disabled={pending} className="module-stack">
          <MinimalSiteFields value={f} onChange={set} errors={errors} />
          <FieldGroup title="部署配置">
            <DeploymentField value={f.node_id} onChange={(node_id) => set({ node_id })} />
          </FieldGroup>
          <button type="button" className="inline-flex min-h-11 w-full items-center justify-between gap-2 rounded-control border border-line-strong px-3 text-left text-[13px] text-accent-text hover:bg-accent-soft" onClick={() => onAdvanced(f)}>
            配置路径分流、多上游、证书和高级防护
            <ArrowRight size={14} className="shrink-0" aria-hidden />
          </button>
        </fieldset>
      </form>
    </Dialog>
  )
}

function SiteForm({ initialSite, part, onClose, onSaved }: { initialSite: Site | NewSiteDraft; part?: SitePart; onClose: () => void; onSaved: () => void }) {
  const site = 'id' in initialSite ? initialSite : null
  const engines = useQuery<EngineMap>('/engines', { interval: 15_000 }).data
  const { admin } = useAccess()
  const staticLocked = !admin && managedSite(site)
  const advancedLocked = !admin && hasAdvancedRoutes(site)
  const settings = useQuery<Settings>(admin ? '/system/settings' : null)
  const [tab, setTab] = useState<FormTab>(part ? PART_TAB[part] : 'basic')
  useLayoutEffect(() => {
    // 只滚动弹窗正文。scrollIntoView 会连带移动弹窗本身，把标题和标签栏推出屏幕。
    const target = part && document.getElementById(`site-part-${part}`)
    const body = target && target.closest('.overflow-y-auto')
    if (body) body.scrollTop += target.getBoundingClientRect().top - body.getBoundingClientRect().top - 16
  }, [part])
  const [initial] = useState<SiteDraft>(() => {
    const s = 'id' in initialSite ? initialSite : minimalSiteInput(initialSite)
    const { name, listen_port, tls_enabled, cert_pem, key_pem, mode, enabled } = s
    const dynamic_encrypt = dynamicEncrypt(s)
    const maintenance = maintenanceConfig(s)
    const dlp = dlpConfig(s)
    const traps = trapConfig(s)
    return {
      gateway: gatewayDraft(site),
      web: site?.web,
      semantic_editors: admin ? site?.semantic_editors ?? [] : undefined,
      import_review: site?.import_review,
      listen_addresses: site?.listen_addresses,
      node_id: deploymentNode(initialSite),
      name,
      listen_port,
      tls_enabled,
      cert_pem,
      key_pem,
      mode,
      enabled,
      auto_tls: s.auto_tls ?? false,
      engines: { ...s.engines, semantic: s.engines.semantic ?? true },
      domains: (s.domains ?? []).join('\n'),
      waiting_room: waitingRoom(s),
      dynamic_encrypt,
      exclude: dynamic_encrypt.exclude_paths.join('\n'),
      upstreams: cleanNodes(upstreams(s)),
      routes: s.routes ?? [],
      lb_strategy: s.lb_strategy ?? 'round_robin',
      health_check: healthCheck(s),
      crs_override: crsOverride(s),
      geo: geoRule(s.geo),
      bot_challenge: botChallenge(s),
      vibe_guard: vibeGuard(s),
      traps,
      trapPaths: traps.paths.join('\n'),
      dlp,
      dlpPaths: dlp.exclude_paths.join('\n'),
      maintenance,
      allow_ips: maintenance.allow_ips.join('\n'),
    }
  })
  return (
    <FormDialog<SiteDraft>
      title={site ? `编辑站点「${site.name}」` : '添加站点'}
      placement="right"
      width="44rem"
      tabs={(errors) => (
        <Tabs<FormTab> separate wrap label="站点配置" idPrefix="site-form" value={tab} onChange={setTab} tabs={FORM_TABS.filter((t) => admin || t.value !== 'web').map((t) => ({ value: t.value, label: t.label, invalid: hasError(t, errors) }))} />
      )}
      onInvalid={(errors) => setTab((cur) => (hasError(FORM_TABS.find((t) => t.value === cur)!, errors) ? cur : (FORM_TABS.find((t) => hasError(t, errors))?.value ?? cur)))}
      initial={initial}
      validate={(f) => validateSite(f, site?.key_pem_set, site?.bot_challenge?.ttl_sec)}
      submitLabel={site ? '保存站点' : '创建站点'}
      success={site ? '站点已保存' : '站点已创建'}
      onClose={onClose}
      onSaved={onSaved}
      save={(f) => {
        const { exclude, dlpPaths, trapPaths, allow_ips, gateway, ...rest } = f
        const nodes = cleanNodes(f.upstreams)
        const web = admin ? webInput(f.web) : undefined
        const body: SiteInput = {
          ...rest,
          ...gatewayInput(gateway),
          web, clear_web: admin && site?.web && !web ? true : undefined,
          // 未编辑时省略此字段，移除最后一项时显式发送空数组。
          semantic_editors: admin && f.semantic_editors !== initial.semantic_editors ? f.semantic_editors : undefined,
          name: f.name.trim(),
          upstream: nodes[0]?.url ?? '',
          routes: staticLocked ? f.routes : f.routes.map(routeInput),
          upstreams: nodes,
          health_check: settled({ ...f.health_check, path: f.health_check.path.trim() }, healthErrors(f.health_check), DEFAULT_HEALTH_CHECK),
          crs_override: settled(f.crs_override, crsErrors(f.crs_override), DEFAULT_CRS),
          vibe_guard: vibeInput(f.vibe_guard),
          // 关闭时可能留有未改完的清单，沿用原值以免被服务端拒绝
          traps: { mode: f.traps.mode, paths: trapsError(trapPaths) ? f.traps.paths : splitPaths(trapPaths) },
          dlp: { ...f.dlp, exclude_paths: pathsError(dlpPaths) ? f.dlp.exclude_paths : splitPaths(dlpPaths) },
          domains: splitDomains(f.domains),
          // 总开关关闭后，再次提交 auto_tls: true 会被拒绝；未改动时不提交，其余修改仍可保存
          auto_tls: f.auto_tls && site?.auto_tls ? undefined : f.auto_tls,
          waiting_room: { ...f.waiting_room, path_pattern: f.waiting_room.path_pattern.trim() },
          dynamic_encrypt: { ...f.dynamic_encrypt, exclude_paths: splitPaths(exclude) },
          maintenance: {
            title: f.maintenance.title.trim() || DEFAULT_MAINTENANCE.title,
            subtitle: f.maintenance.subtitle.trim() || DEFAULT_MAINTENANCE.subtitle,
            estimated_time: f.maintenance.estimated_time.trim() || DEFAULT_MAINTENANCE.estimated_time,
            allow_ips: splitIps(allow_ips),
          },
        }
        return site ? api.put(`/sites/${site.id}`, body) : api.post('/sites', body)
      }}
    >
      {(f, set, err) => (
        <>
          <FormPanel value="basic" current={tab}>
            <ImportReview notes={site?.import_review} reviewed={!f.import_review?.length}
              onChange={admin ? (ok) => set({ import_review: ok ? [] : site?.import_review, enabled: ok && f.enabled }) : undefined} />
            <FieldGroup title="基本信息">
              <Field label="站点名称" required error={err.name}>
                <input className="input" value={f.name} maxLength={80} onChange={(e) => set({ name: e.target.value })} />
              </Field>
              {staticLocked && <p className="text-[13px] text-ink-2">仅超级管理员可修改绑定、路由{advancedLocked ? '、主动健康检查、证书与协议' : ''}和启用状态。</p>}
              <fieldset disabled={staticLocked} className="min-w-0 space-y-3">
                <DeploymentField value={deploymentNode(f)} onChange={(node_id) => set({ node_id })} />
                {(admin || !!f.listen_addresses?.length) && <Tokens label="监听 IP 地址" value={f.listen_addresses} error={err.listen_addresses}
                  hint="多个 IPv4 或 IPv6 地址用空格分隔，不填端口。留空会监听所有网卡。"
                  placeholder="192.0.2.10 2001:db8::10" onChange={(listen_addresses) => set({ listen_addresses })} />}
                <div className="grid gap-3 sm:grid-cols-[1fr_9rem]">
                  <Field label="域名" required error={err.domains} hint="每行一个。支持 *.example.com，填 * 匹配任意域名。">
                    <textarea className="input num min-h-20" rows={3} spellCheck={false} placeholder="www.example.com" value={f.domains} onChange={(e) => set({ domains: e.target.value })} />
                  </Field>
                  <Field label="监听端口" required error={err.listen_port}>
                    <NumberInput min={1} max={65535} value={f.listen_port} onValue={(listen_port) => set({ listen_port })} />
                  </Field>
                </div>
              </fieldset>
            </FieldGroup>
            <fieldset disabled={staticLocked} className="min-w-0">
              <UpstreamSection f={f} set={set} err={err} site={site} />
            </fieldset>
            {(f.upstreams.length > 0 || f.routes.some((r) => r.upstreams?.length) || f.health_check.enabled) && (
              <Section
                icon={HeartPulse}
                color="--engine-coraza"
                title="主动健康检查"
                hint="定时探测每个节点，异常节点自动停止转发，恢复后重新加入。"
                action={<Switch label="启用主动健康检查" disabled={advancedLocked} checked={f.health_check.enabled} onChange={(enabled) => set({ health_check: { ...f.health_check, enabled } })} />}
              >
                {f.health_check.enabled && (
                  <div className="grid gap-4 sm:grid-cols-[1fr_8rem_8rem]">
                    <Field label="探测路径" required error={err.hc_path} hint="返回 2xx 或 3xx 视为健康">
                      <input className="input num" disabled={advancedLocked} spellCheck={false} value={f.health_check.path} onChange={(e) => set({ health_check: { ...f.health_check, path: e.target.value } })} />
                    </Field>
                    <Field label="间隔（秒）" required error={err.hc_interval}>
                      <NumberInput min={1} disabled={advancedLocked} value={f.health_check.interval_sec} onValue={(interval_sec) => set({ health_check: { ...f.health_check, interval_sec } })} />
                    </Field>
                    <Field label="超时（秒）" required error={err.hc_timeout}>
                      <NumberInput min={1} disabled={advancedLocked} value={f.health_check.timeout_sec} onValue={(timeout_sec) => set({ health_check: { ...f.health_check, timeout_sec } })} />
                    </Field>
                  </div>
                )}
              </Section>
            )}
            <Switch showLabel label="启用站点" disabled={staticLocked || !!f.import_review?.length} checked={f.enabled} onChange={(enabled) => set({ enabled })} />
          </FormPanel>

          {admin && (
            <FormPanel value="web" current={tab}>
              <WebFields value={f.web ?? {}} patch={(change) => set({ web: { ...f.web, ...change } })} error={err.web} />
            </FormPanel>
          )}
          <FormPanel value="tls" current={tab}>
            <fieldset className="min-w-0 space-y-5" disabled={advancedLocked}>
              <TlsSection settings={settings} f={f} set={set} err={err} site={site} />
              <ProtocolFields tls={f.tls_enabled} value={f.gateway} errors={err} onChange={(patch) => set({ gateway: { ...f.gateway, ...patch } })} />
              {admin && <GatewayTLSFields value={f.web ?? {}} patch={(change) => set({ web: { ...f.web, ...change } })}
                panelRedirect={!f.tls_enabled && f.listen_port === 80 && f.routes.some((r) =>
                  r.path === '/' && r.priority && !r.regex && !r.exact && !r.when?.length &&
                  r.redirect?.code === 301 && r.redirect.location === 'https://$host$request_uri')}
                tls={f.tls_enabled} forceHTTPS={f.gateway.force_https} inspect={f.gateway.ws_grpc_inspect} error={err.gateway_tls} />}
            </fieldset>
            <div className="space-y-2">
              <p className="text-[13px] font-medium text-ink-2">防护模式</p>
              <Segmented<SiteMode>
                full
                label="防护模式"
                value={f.mode}
                options={MODES.map((m) => ({ value: m.value, label: modeLabel(m), title: m.hint }))}
                tone={(m) => MODE_TONE[m]}
                onChange={(mode) => set({ mode })}
              />
              <p className="text-xs text-ink-3">{MODES.find((m) => m.value === f.mode)!.hint}</p>
            </div>
            <Section
              icon={Wrench}
              color="--status-maintenance"
              active={f.mode === 'maintenance'}
              title="维护模式页面配置"
              hint="切换到维护模式后，访客会看到这个页面（HTTP 503）。可以提前填好。"
              action={f.mode === 'maintenance' ? <span className="rounded-md bg-maint-soft px-[7px] py-0.5 text-[11.5px] leading-4 font-medium whitespace-nowrap text-maint-text">保存后生效</span> : <Badge>未启用</Badge>}
            >
              <MaintenanceFields pageTheme={settings.data?.page_theme} siteName={f.name} value={f.maintenance} allowIps={f.allow_ips} errors={err} onChange={(patch) => set({ maintenance: { ...f.maintenance, ...patch } })} onAllowIps={(allow_ips) => set({ allow_ips })} />
            </Section>
          </FormPanel>

          <FormPanel value="security" current={tab}>
            <div className="space-y-2">
              <p className="text-[13px] font-medium text-ink-2">检测引擎</p>
              <div role="group" aria-label="检测引擎" className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
                <EngineChips site={f} engines={scopedEngines(engines, f.node_id || 'local')} pending={false} onToggle={(k, on) => set({ engines: { ...f.engines, [k]: on } })} />
              </div>
            </div>
            {admin && (
              <Section
                icon={engineMeta('semantic').icon}
                color="--engine-semantic"
                title="可信编辑字段"
                active={!!f.semantic_editors?.length}
                hint="仅为受信任的 SQL 或模板编辑器配置。方法、路径、来源和字段须精确匹配，其他规则和引擎仍会检查。"
                action={<Badge>{f.semantic_editors?.length ? `${f.semantic_editors.length} / ${MAX_SEMANTIC_EDITORS}` : '未配置'}</Badge>}
              >
                {!f.engines.semantic && <p className="text-[13px] text-warn-text">本站点未启用墨关语义引擎，以下设置暂不生效。</p>}
                <SemanticEditorFields value={f.semantic_editors ?? []} errors={err} onChange={(semantic_editors) => set({ semantic_editors })} />
              </Section>
            )}
            <Section
              icon={engineMeta('vibeguard').icon}
              color="--engine-vibeguard"
              title="Vibe-Coded 项目加固"
              active={f.vibe_guard.enabled}
              hint="限制调试入口、源码泄漏和自动化试探。推荐配置还会将高级防护中的 DLP 调整为仅脱敏异常响应，保存站点后生效。"
              action={<Switch label="启用 Vibe-Coded 项目加固" checked={f.vibe_guard.enabled} onChange={(enabled) => set({ vibe_guard: { ...f.vibe_guard, enabled } })} />}
            >
              <Button variant="primary" icon={ShieldCheck} onClick={() => set(vibePreset(f.vibe_guard, f.dlp))}>
                一键开启 Vibe 推荐加固
              </Button>
              {site?.smart_ban && <p className="text-sm text-warn-text">智能封禁已接管自动封禁。下方的自动熔断设置仅在停用智能封禁后生效。</p>}
              {f.vibe_guard.enabled && <VibeGuardFields value={f.vibe_guard} errors={err} onChange={(patch) => set({ vibe_guard: { ...f.vibe_guard, ...patch } })} />}
            </Section>
            <Section
              id="site-part-traps"
              icon={engineMeta('trap').icon}
              color={engineMeta('trap').color}
              title="陷阱路径"
              active={f.traps.mode !== 'off'}
              hint="列出本站点不存在、只有扫描器才会访问的路径，尽早识别并封禁扫描来源。"
            >
              <TrapFields
                mode={f.traps.mode}
                paths={f.trapPaths}
                error={err.trap_paths}
                protect={f.mode === 'protect'}
                bans={site?.smart_ban ? 'smart' : f.vibe_guard.enabled && f.vibe_guard.adaptive_ban ? 'vibe' : null}
                onMode={(mode) => set({ traps: { ...f.traps, mode } })}
                onPaths={(trapPaths) => set({ trapPaths })}
              />
              {site && f.traps.mode === 'block' && <PolicyLink tab="smart-ban" site={site}>{site.smart_ban ? '查看智能封禁' : '启用智能封禁'}</PolicyLink>}
            </Section>
            <Section
              icon={ShieldCheck}
              color="--engine-coraza"
              title="站点独立 OWASP CRS"
              hint="为本站点单独设置检测强度，不影响其他站点。停用时沿用全局配置。"
              action={<Switch label="启用站点独立 CRS" checked={f.crs_override.enabled} onChange={(enabled) => set({ crs_override: { ...f.crs_override, enabled } })} />}
            >
              {f.crs_override.enabled && (
                <>
                  {!f.engines.coraza && <p className="text-[13px] text-warn-text">本站点未启用 Coraza，以下设置暂不生效。</p>}
                  <CrsFields value={f.crs_override} errors={err} onChange={(patch) => set({ crs_override: { ...f.crs_override, ...patch } })} />
                </>
              )}
            </Section>
            <Section
              icon={EarthLock}
              color="--engine-geo"
              title="站点级地区策略"
              hint="启用后本站点只按这里的设置判断，不再使用全局地区封禁。"
              action={<Switch label="启用站点级地区策略" checked={f.geo.enabled} onChange={(enabled) => set({ geo: { ...f.geo, enabled } })} />}
            >
              {f.geo.enabled && <GeoFields value={f.geo} errors={err} onChange={(patch) => set({ geo: { ...f.geo, ...patch } })} />}
            </Section>
          </FormPanel>

          <FormPanel value="advanced" current={tab}>
            <GatewayFields value={f.gateway} errors={err} onChange={(patch) => set({ gateway: { ...f.gateway, ...patch } })} />
            <Section
              icon={Bot}
              color="--engine-pow"
              title="人机验证"
              hint="全站五秒盾、等候室入场验证和规则验证共用以下参数。"
            >
              <PowFields value={f.bot_challenge} errors={err} onChange={(patch) => set({ bot_challenge: { ...f.bot_challenge, ...patch } })} />
            </Section>

            <Section
              icon={Hourglass}
              color="--engine-waiting"
              title="等候室限流"
              hint="有效通行会话占满名额后，新访客开始排队。静态资源不单独占用名额。"
              action={<Switch label="启用等候室" checked={f.waiting_room.enabled} onChange={(enabled) => set({ waiting_room: { ...f.waiting_room, enabled } })} />}
            >
              {f.waiting_room.enabled && <WaitingRoomFields value={f.waiting_room} shield={shieldEnabled(f.bot_challenge)} errors={err} onChange={(patch) => set({ waiting_room: { ...f.waiting_room, ...patch } })} />}
            </Section>

            <Section
              icon={FileLock2}
              color="--engine-encrypt"
              title="页面动态加密"
              hint="页面内容每次以不同密文下发，由浏览器解密显示，增加爬虫和自动化工具的分析难度。"
              action={<Switch label="启用页面动态加密" checked={f.dynamic_encrypt.enabled} onChange={(enabled) => set({ dynamic_encrypt: { ...f.dynamic_encrypt, enabled } })} />}
            >
              {f.dynamic_encrypt.enabled && (
                <>
                  <EncryptFlags value={f.dynamic_encrypt} onChange={(key, on) => set({ dynamic_encrypt: { ...f.dynamic_encrypt, [key]: on } })} />
                  <Field label="排除路径" error={err.exclude} hint="每行一个，以 / 开头。匹配该前缀的响应不加密。">
                    <textarea className="input num" rows={3} spellCheck={false} placeholder="/api/" value={f.exclude} onChange={(e) => set({ exclude: e.target.value })} />
                  </Field>
                </>
              )}
            </Section>

            <Section
              id="site-part-dlp"
              icon={ScanEye}
              color="--engine-dlp"
              title="敏感信息防泄漏 (DLP)"
              hint="检查站点返回的内容，避免个人信息、密钥和报错细节外泄。"
              action={<Switch label="启用敏感信息防泄漏" checked={f.dlp.enabled} onChange={(enabled) => set({ dlp: { ...f.dlp, enabled } })} />}
            >
              {f.dlp.enabled && (
                <DlpFields
                  value={f.dlp}
                  onChange={(patch) => set({ dlp: { ...f.dlp, ...patch } })}
                  paths={f.dlpPaths}
                  onPaths={(dlpPaths) => set({ dlpPaths })}
                  pathsError={err.dlp_paths}
                />
              )}
              {site && <PolicyLink tab="dlp" site={site}>测试脱敏效果</PolicyLink>}
            </Section>
          </FormPanel>
        </>
      )}
    </FormDialog>
  )
}

/** 在新标签页打开策略页，保留弹窗中未保存的修改 */
const PolicyLink = ({ tab, site, children }: { tab: string; site: Site; children: ReactNode }) => (
  <Link to={`/policies?tab=${tab}&site_id=${encodeURIComponent(site.id)}`} target="_blank" className="inline-flex items-center gap-1 text-[13px] text-accent-text hover:underline max-md:min-h-11">
    {children}<ArrowUpRight size={14} aria-hidden /><span className="sr-only">（在新标签页打开）</span>
  </Link>
)

/** 面板始终挂载，切换标签不会丢失输入 */
function FormPanel({ value, current, children }: { value: FormTab; current: FormTab; children: ReactNode }) {
  return (
    <div role="tabpanel" id={`site-form-panel-${value}`} aria-labelledby={`site-form-tab-${value}`} hidden={value !== current} className="space-y-5 sm:space-y-6">
      {children}
    </div>
  )
}

interface DraftProps {
  f: SiteDraft
  set: (patch: Partial<SiteDraft>) => void
  err: Errors
  site: Site | null
}

function PoolFields({ nodes, live, check, prefix = '', err, onChange }: {
  nodes: Upstream[]
  live?: Upstream[]
  check: boolean
  prefix?: string
  err: Errors
  onChange: (nodes: Upstream[]) => void
}) {
  const total = nodes.reduce((n, x) => n + (x.backup ? 0 : x.weight || 0), 0)
  const patch = (i: number, p: Partial<Upstream>) => onChange(nodes.map((n, j) => (j === i ? { ...n, ...p } : n)))
  return (
    <ul className="space-y-3">
      {nodes.map((n, i) => {
        const status = live?.find((u) => u.url === n.url.trim())
        const m = status && NODE_STATE[nodeState(status, check)]
        return (
          <li key={i}>
            <div className="flex items-start gap-2">
              <Field label={nodes.length > 1 ? `节点 ${i + 1} 地址` : '节点地址'} required error={err[`${prefix}node_${i}`]} className="min-w-0 flex-1">
                <input className="input num" type="url" spellCheck={false} placeholder="http://127.0.0.1:3000" value={n.url} onChange={(e) => patch(i, { url: e.target.value })} />
              </Field>
              {nodes.length > 1 && (
                <Field label="权重" error={err[`${prefix}weight_${i}`]} className="w-20 shrink-0">
                  <NumberInput min={1} max={1000} value={n.weight ?? 1} onValue={(weight) => patch(i, { weight })} />
                </Field>
              )}
              {(nodes.length > 1 || !prefix) && (
                <span className="shrink-0 pt-6">
                  <IconButton label={`删除节点 ${i + 1}`} icon={Trash2} danger onClick={() => onChange(nodes.filter((_, j) => j !== i))} />
                </span>
              )}
            </div>
            {(m || nodes.length > 1 || n.backup) && (
              <p className="mt-1 flex flex-wrap items-center gap-x-3 text-xs text-ink-2">
                {m && check && (
                  <span className="inline-flex items-center gap-1.5">
                    <NodeDot node={status} check={check} />
                    {m.label}
                    {!status.unreported && status.healthy && <span className="num">{dec1(status.latency_ms)} ms</span>}
                  </span>
                )}
                {(nodes.length > 1 || n.backup) && <Switch showLabel label="备用节点" checked={!!n.backup} onChange={(backup) => patch(i, { backup })} />}
                {n.backup ? <span>主节点不可用时接管</span> : nodes.length > 1 && total > 0 && !!n.weight && <span>主节点权重占比 {Math.round((n.weight / total) * 100)}%</span>}
                {check && status?.last_error && <span className="[overflow-wrap:anywhere] text-danger-text">{status.last_error}</span>}
              </p>
            )}
          </li>
        )
      })}
    </ul>
  )
}

function UpstreamSection({ f, set, err, site }: DraftProps) {
  const { admin } = useAccess()
  const live = useQuery<{ items: Site[] | null }>(site ? '/sites' : null, { interval: 10_000 }).data?.items?.find((s) => s.id === site?.id)
  const check = !!live && healthCheck(live).enabled
  const { upstreams: nodes, routes } = f
  const add = (route: PathRoute) => {
    // A blank default node is just the initial placeholder in the new-site form.
    const clearPlaceholder = !site && nodes.length === 1 && !nodes[0].url.trim()
    set({ routes: [...routes, route], upstreams: clearPlaceholder ? [] : nodes })
  }
  const allPaths = routes.some((r) => !r.exact && !r.regex && !r.when?.length && r.path.trim() === '/')
  const canAdd = routes.length < MAX_ROUTES
  const multiple = nodes.length > 1 || routes.some((r) => (r.upstreams?.length ?? 0) > 1)
  return (
    <>
      <Section
        icon={FolderTree}
        color="--engine-coraza"
        title="路径分流"
        hint="先查精确路径和最长前缀。优先前缀跳过正则，其余按顺序检查正则。都未匹配时使用默认上游或返回 404。"
        action={<Badge>{routes.length} 条</Badge>}
      >
        {err.routes && <p role="alert" className="text-[13px] text-danger-text">{err.routes}</p>}
        {routes.map((r, i) => {
          const field = `route_${i}_`
          const patch = (p: Partial<PathRoute>) => set({ routes: routes.map((v, j) => i === j ? { ...v, ...p } : v) })
          const pool = r.upstreams ?? []
          const status = live?.routes?.find((v) => v.path === r.path && !!v.exact === !!r.exact && !!v.regex === !!r.regex
            && !!v.ignore_case === !!r.ignore_case && JSON.stringify(v.when ?? []) === JSON.stringify(r.when ?? []))
          const mode = r.regex ? 'regex' : r.exact ? 'exact' : r.priority ? 'priority' : 'prefix'
          const named = !r.regex && r.path.startsWith('@')
          const noStrip = r.regex || named || r.ignore_case
          const canIgnore = !named && !r.alias && !r.strip_prefix
          return (
            <fieldset key={i} className="min-w-0 space-y-3 rounded-control border border-line bg-surface p-3" aria-label={`路径规则 ${i + 1}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="mr-auto"><Badge tone={r.root != null ? 'accent' : 'cyber'}>{routeKind(r)}</Badge></span>
                <OrderButtons index={i} count={routes.length} label={'路径规则 ' + (i + 1)} move={(to) => set({ routes: reorder(routes, i, to) })} />
                <IconButton danger icon={Trash2} label={`删除路径规则 ${i + 1}`} onClick={() => set({ routes: routes.filter((_, j) => j !== i) })} />
              </div>
              <div className="grid gap-3 sm:grid-cols-[9rem_1fr]">
                <Field label="匹配方式">
                  <Select value={mode} onValue={(choice) => patch({
                    exact: choice === 'exact', priority: choice === 'priority', regex: choice === 'regex',
                  })}>
                    <option value="prefix">{named ? '命名路径' : '前缀匹配'}</option>
                    <option value="exact" disabled={named}>精确匹配</option>
                    {admin && <option value="priority" disabled={named}>优先前缀 ^~</option>}
                    {admin && <option value="regex" disabled={r.alias || r.strip_prefix}>正则匹配 ~</option>}
                  </Select>
                </Field>
                <Field label={r.regex ? '正则表达式（RE2）' : '请求路径'} required error={err[field + 'path']}
                  hint={named ? '命名路径只供 try_files 回退使用。' : undefined}>
                  <input className="input num" spellCheck={false} placeholder={r.regex ? '^/api/(.*)$' : r.root != null ? '/assets/' : '/api/'} value={r.path} onChange={(e) => {
                      const path = e.target.value
                      patch(!r.regex && path.startsWith('@')
                        ? { path, exact: false, priority: false, strip_prefix: false, alias: false, ignore_case: false }
                        : { path })
                    }} />
                </Field>
              </div>
              {admin && canIgnore && <Switch showLabel label="忽略路径大小写" checked={!!r.ignore_case} onChange={(ignore_case) => patch({ ignore_case })} />}
              {canAutoSlash(r) && (
                <Field label="自动补齐末尾斜杠" hint={r.auto_slash && routes.some((v) => v.exact && v.path.trim() === r.path.trim().slice(0, -1))
                  ? '已有对应的精确路径。命中精确路径时优先执行该规则。'
                  : '跳转时保留查询参数。需要保留 POST 方法和请求体时请选择 308。'}>
                  <Select value={r.auto_slash ? r.auto_slash_code ?? 301 : 0}
                    onValue={(choice) => patch({ auto_slash: choice !== '0', auto_slash_code: choice === '308' ? 308 : undefined })}>
                    <option value={0}>关闭</option>
                    <option value={301}>301 永久跳转</option>
                    <option value={308}>308 永久跳转，保留请求方法和正文</option>
                  </Select>
                </Field>
              )}
              {r.app ? (
                <AppFields value={r.app} patch={(delta) => patch({ app: { ...r.app!, ...delta } })} addressError={err[field + 'address']} rootError={err[field + 'root']} />
              ) : r.redirect ? (
                <div className="grid gap-3 sm:grid-cols-[11rem_1fr]">
                  <RedirectCode value={r.redirect.code} onChange={(code) => patch({ redirect: { ...r.redirect!, code } })} />
                  <Field label="跳转目标" required error={err[field + 'location']} hint="本地路径或 HTTP(S) 地址，可引用 $request_uri。">
                    <input className="input num" value={r.redirect.location} onChange={(e) => patch({ redirect: { ...r.redirect!, location: e.target.value } })} />
                  </Field>
                </div>
              ) : r.status != null ? (
                <>
                  <Field label="返回状态码" required error={err[field + 'status']}>
                    <NumberInput min={400} max={599} value={r.status} onValue={(status) => patch({ status })} />
                  </Field>
                  <Switch showLabel label="自定义响应正文" checked={!!r.status_content_type}
                    onChange={(on) => patch({ status_content_type: on ? 'text/plain; charset=utf-8' : undefined, status_body: undefined })} />
                  {r.status_content_type && <>
                    <Field label="响应类型" hint="支持 text/plain、text/html 和 application/json，可指定 UTF-8。">
                      <input className="input num" value={r.status_content_type} onChange={(e) => patch({ status_content_type: e.target.value })} />
                    </Field>
                    <Field label="固定响应正文"><textarea className="input num" rows={4} spellCheck={false} value={r.status_body ?? ''} onChange={(e) => patch({ status_body: e.target.value })} /></Field>
                  </>}
                </>
              ) : r.root != null ? (
                <>
                  <Field label="静态目录" required error={err[field + 'root']} hint="每个部署节点都需要有这个可读的公开目录。">
                    <input className="input num" spellCheck={false} placeholder="/srv/www/dist" value={r.root} onChange={(e) => patch({ root: e.target.value })} />
                  </Field>
                  <Field label="目录映射">
                    <Select value={r.alias ? 'alias' : 'root'} onValue={(choice) => patch({ alias: choice === 'alias' })}>
                      <option value="root">root · 拼接完整请求路径</option>
                      <option value="alias" disabled={!!noStrip}>alias · 去掉匹配路径后拼接</option>
                    </Select>
                  </Field>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="首页文件" error={err[field + 'index']}>
                      <input className="input num" spellCheck={false} placeholder="index.html" value={r.index ?? ''} onChange={(e) => patch({ index: e.target.value })} />
                    </Field>
                    <Field label="缓存时间（秒）" hint="0 表示协商缓存。首页始终需要重新验证。" error={err[field + 'cache']}>
                      <NumberInput min={0} max={MAX_CACHE_SECONDS} value={r.cache_seconds ?? 0} onValue={(cache_seconds) => patch({ cache_seconds })} />
                    </Field>
                  </div>
                  <Switch showLabel label="单页应用（SPA）路由回退到首页" disabled={!!r.try_files?.length} checked={!!r.spa} onChange={(spa) => patch({ spa })} />
                  <Disclosure title="首页顺序与文件查找" active={!!(r.indexes?.length || r.autoindex || r.try_files?.length)}>
                    <Tokens label="备选首页" hint="按顺序查找，使用空格分隔。" placeholder="index.htm index.php" value={r.indexes} onChange={(indexes) => patch({ indexes })} />
                    <Switch showLabel label="无首页时列出目录文件" checked={!!r.autoindex} onChange={(autoindex) => patch({ autoindex })} />
                    {!r.spa && <Tokens label="文件查找顺序（try_files）" value={r.try_files} placeholder="$uri $uri/ /index.html"
                      hint="最后一项可填 /index.php?$args、@backend、=403 或 =404。添加命名路径时在请求路径中填写 @名称。"
                      onChange={(try_files) => patch({ try_files })} />}
                  </Disclosure>
                  {r.spa && <p className="text-xs text-ink-2">仅无扩展名的路径在找不到文件时回退。缺失的脚本和样式文件仍返回 404。</p>}
                </>
              ) : (
                <>
                  <PoolFields nodes={pool} live={status?.upstreams} check={check} prefix={field} err={err} onChange={(upstreams) => patch({ upstreams })} />
                  {err[field + 'nodes'] && <p role="alert" className="text-[13px] text-danger-text">{err[field + 'nodes']}</p>}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Switch showLabel label="用上游路径替换匹配部分" disabled={!!noStrip} checked={!!r.strip_prefix} onChange={(strip_prefix) => patch({ strip_prefix })} />
                    <Button small icon={Plus} onClick={() => patch({ upstreams: [...pool, { url: '', weight: 1 }] })}>添加代理节点</Button>
                  </div>
                  <p className="text-xs text-ink-2">{r.strip_prefix ? '例如将 /api/ 替换成 /v1/，/api/users 会转到 /v1/users。注意上游地址末尾的斜杠。' : '将完整请求路径拼接到上游地址。'}</p>
                </>
              )}
              {err[field + 'policy'] && <p role="alert" tabIndex={-1} aria-invalid className="text-[13px] text-danger-text">{err[field + 'policy']}</p>}
              {admin && (
                <div className="border-t border-line">
                  <Disclosure title={named ? '路径策略' : '匹配条件和路径策略'} active={!!(r.when?.length || r.policy)}
                    hint={named ? '命名路径只能从文件查找规则进入，不支持匹配条件。' : '所有条件同时满足时匹配。默认沿用网站策略，标头按网站、路径的顺序执行。'}>
                    {(!named || !!r.when?.length) && <Conditions value={r.when} onChange={(when) => patch({ when })} />}
                    <PolicyFields local value={r.policy ?? {}} patch={(delta) => patch({ policy: { ...r.policy, ...delta } })} />
                  </Disclosure>
                </div>
              )}
            </fieldset>
          )
        })}
        <div className="flex flex-wrap gap-2">
          {admin && <Button small icon={Plus} disabled={!canAdd} onClick={() => add({ path: !allPaths && !nodes.some((n) => n.url.trim()) ? '/' : '', root: '' })}>添加静态目录</Button>}
          <Button small icon={Plus} disabled={!canAdd} onClick={() => add({ path: '', upstreams: [{ url: '', weight: 1 }] })}>添加代理路径</Button>
          {admin && <>
            <Button small icon={Plus} disabled={!canAdd} onClick={() => add({ path: '', app: { protocol: 'fastcgi', address: '' } })}>添加应用网关</Button>
            <Button small icon={Plus} disabled={!canAdd} onClick={() => add({ path: '', redirect: { code: 302, location: '' } })}>添加跳转</Button>
            <Button small icon={Plus} disabled={!canAdd} onClick={() => add({ path: '', status: 403 })}>返回状态码</Button>
          </>}
        </div>
      </Section>
      {(!allPaths || nodes.length > 0 || multiple) && (
        <Section
          icon={Server}
          color="--accent-cyber"
          title={allPaths && !nodes.length ? '代理策略' : '默认上游'}
          hint={allPaths && !nodes.length ? '负载均衡策略应用于每条代理规则。' : '未匹配到路径规则时转发到这里。添加多个节点后自动分配流量。'}
          action={!allPaths && (
            <Button small icon={Plus} onClick={() => set({ upstreams: [...nodes, { url: '', weight: 1 }] })}>添加节点</Button>
          )}
        >
          {!!nodes.length && <PoolFields nodes={nodes} live={live && upstreams(live)} check={check} err={err} onChange={(upstreams) => set({ upstreams })} />}
          {multiple && (
            <div>
              <Field label="负载均衡策略" hint={{
                round_robin: '按权重依次分配请求，适合无状态服务。', ip_hash: '按来源 IP 固定节点。',
                least_conn: '结合权重和当前正在处理的请求数选择节点。', sticky: '用 Cookie 维持会话，节点不可用时重新选择。',
              }[f.lb_strategy]}>
                <Select value={f.lb_strategy} onValue={(choice) => set({ lb_strategy: choice as SiteInput['lb_strategy'] })}>
                  {Object.entries(LB_LABEL).map(([name, label]) => <option key={name} value={name}>{label}</option>)}
                </Select>
              </Field>
            </div>
          )}
        </Section>
      )}
    </>
  )
}

interface SectionProps {
  id?: string
  icon: LucideIcon
  color: string
  title: string
  hint: ReactNode
  action?: ReactNode
  /** 以 color 高亮边框 */
  active?: boolean
  children?: ReactNode
}

function Section({ id, icon: Icon, color, title, hint, action, active, children }: SectionProps) {
  return (
    <section id={id} className={cx('space-y-4 rounded-card border bg-(--bg-input) p-5', active ? 'border-(--tone)/35' : 'border-line')} style={tone(color)}>
      <div className="flex items-start gap-3">
        <span className="tile" style={tone(color)}>
          <Icon size={17} aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="text-sm font-semibold">{title}</h3>
          <p className="text-xs text-ink-2">{hint}</p>
        </div>
        {action}
      </div>
      {children}
    </section>
  )
}

function TlsSection({ f, set, err, site, settings }: DraftProps & { settings: ReturnType<typeof useQuery<Settings>> }) {
  const { admin } = useAccess()
  const keyId = useId()
  // 运维员不能读取系统设置。允许发起申请，由服务端判断全局开关。
  const open = !admin || (settings.data && fullSettings(settings.data).auto_tls_open)

  // 从新标签页开放总开关后切回来，立即可用
  const { reload } = settings
  useEffect(() => {
    window.addEventListener('focus', reload)
    return () => window.removeEventListener('focus', reload)
  }, [reload])

  // 端口仍为默认值时跟随协议切换
  const port = (tls: boolean) => (!site && [80, 443].includes(f.listen_port) ? { listen_port: tls ? 443 : 80 } : {})

  return (
    <Section
      icon={Lock}
      color="--accent-primary"
      title="HTTPS 与证书"
      hint="可以自动申请免费证书，也可以粘贴已有证书。"
      action={<Switch label="启用 HTTPS" checked={f.tls_enabled} onChange={(on) => set({ tls_enabled: on, auto_tls: on && f.auto_tls, ...(!on && { gateway: { ...f.gateway, http3_enabled: false } }), ...port(on) })} />}
    >
      <div className="flex items-center justify-between gap-4">
        <span>
          <span className="block text-sm">自动申请 HTTPS 证书 (ACME)</span>
          <span className="block text-xs text-ink-2">由 Let's Encrypt 签发，到期前自动续期。域名需已解析到本机。</span>
        </span>
        <Switch
          label="自动申请 HTTPS 证书"
          checked={f.auto_tls}
          // 总开关关闭时仍允许把已开启的站点改为手动证书
          disabled={!open && !f.auto_tls}
          onChange={(on) => set({ auto_tls: on, ...(on && { tls_enabled: true, ...port(true) }) })}
        />
      </div>
      {!admin && <p className="text-xs text-ink-2">自动申请需要超级管理员在系统设置中开放 ACME。</p>}
      {open === false && (
        <p className="flex items-start gap-2 rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
          <CircleAlert size={14} className="mt-1 shrink-0" aria-hidden />
          <span>
            管理员暂未开放自动申请证书，
            <Link to="/settings#acme" target="_blank" className="inline-flex items-center gap-1 font-semibold underline underline-offset-2">
              前往系统设置开启
              <ExternalLink size={12} aria-label="（在新标签页打开）" />
            </Link>
          </span>
        </p>
      )}
      {settings.error && <p className="text-[13px] text-danger-text">读取自动证书设置失败：{settings.error}</p>}
      {site?.tls_enabled && f.tls_enabled && <CertPanel site={site} />}
      {f.tls_enabled && !f.auto_tls && (
        <>
          <Field label="证书（PEM）" required error={err.cert_pem} hint="如有中间证书，请一并粘贴完整证书链。">
            <textarea className="input num text-xs!" rows={5} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" value={f.cert_pem} onChange={(e) => set({ cert_pem: e.target.value })} />
          </Field>
          <div>
            <label htmlFor={keyId} className="mb-1 flex items-center gap-1 text-[13px] font-medium text-ink-2">
              私钥（PEM）
              {site?.key_pem_set ? <Badge>已保存私钥</Badge> : <span className="text-danger-text">*</span>}
            </label>
            <textarea
              id={keyId} className="input num text-xs!" rows={5} spellCheck={false} autoComplete="off"
              required={!site?.key_pem_set} aria-invalid={!!err.key_pem} aria-describedby={`${keyId}-help`}
              placeholder={site?.key_pem_set ? '留空保留已保存的私钥；如需导出私钥请前往「系统设置 → 备份」通过二次认证导出' : '-----BEGIN PRIVATE KEY-----'}
              value={f.key_pem} onChange={(e) => set({ key_pem: e.target.value })}
            />
            <div id={`${keyId}-help`} className="mt-1 text-xs text-ink-3">
              {err.key_pem && <p className="text-danger-text">{err.key_pem}</p>}
              {site?.key_pem_set && f.cert_pem !== site.cert_pem && !f.key_pem
                ? <span className="text-warn-text">证书已更改，请一并填写与新证书匹配的私钥。</span>
                : '保存时会校验私钥与证书是否匹配。'}
            </div>
          </div>
        </>
      )}
    </Section>
  )
}

/** 已保存站点当前生效的证书 */
function CertPanel({ site }: { site: Site }) {
  const { data } = useQuery<CertStatus>(`/sites/${site.id}/cert/status`, { interval: 10_000 })
  const cert = { ...site, ...data }
  const meta = certMeta(cert)
  const days = certDaysLeft(cert.cert_expires_at)
  return (
    <div className="text-[13px]">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="text-ink-2">当前证书</span>
        <CertBadge site={cert} />
        {cert.cert_issuer && <span>{cert.cert_issuer}</span>}
        {days !== null && (
          <span className={cx('num ml-auto', (cert.cert_expiring_soon ?? days < 14) ? 'text-warn-text' : 'text-ink-2')}>
            {dateTime(cert.cert_expires_at).slice(0, 10)} 到期
          </span>
        )}
      </div>
      {!cert.cert_issuer && days === null && <p className="mt-1 text-xs text-ink-2">{meta.hint}</p>}
      {data?.last_error && <p className="mt-1.5 text-xs [overflow-wrap:anywhere] text-danger-text">上次申请失败：{data.last_error}</p>}
    </div>
  )
}
