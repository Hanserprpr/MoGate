import {
  Bot,
  Check,
  X,
  Crosshair,
  Cpu,
  Globe,
  ListFilter,
  LayoutDashboard,
  LogOut,
  Menu as MenuIcon,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  User as UserIcon,
  WifiOff,
} from 'lucide-react'
import { Suspense, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Navigate, NavLink, Outlet, useLocation, useNavigate, useNavigationType, useOutletContext } from 'react-router-dom'
import { accessRole, CurrentUser, ROLE_LABELS } from '../lib/access'
import { auth, SESSION_UPDATED, UNAUTHORIZED } from '../lib/api'
import { dec1, mb } from '../lib/format'
import { useMediaQuery, useQuery } from '../lib/hooks'
import { connectLive, useLive } from '../lib/live'
import { readStored } from '../lib/storage'
import { toggleTheme, useTheme } from '../lib/theme'
import type { Fleet, Health, User } from '../lib/types'
import { Dialog } from './Dialog'
import { DrillHost, openDrill } from './DrillModal'
import { EmergencyControl } from './EmergencyModal'
import { Brand, Logo } from './Logo'
import { Menu } from './Menu'
import { PageBoundary } from './PageBoundary'
import { PasswordForm } from './PasswordForm'
import { Async, Badge, Button, cx, IconButton, SkeletonRows } from './ui'

const NAV_GROUPS = [
  {
    label: '监控',
    items: [
      { to: '/dashboard', label: '态势大盘', icon: LayoutDashboard },
      { to: '/ai-traffic', label: 'AI 爬虫与引流', icon: Bot },
      { to: '/access-logs', label: '访问日志', icon: ListFilter },
      { to: '/events', label: '攻击日志', icon: ScrollText },
    ],
  },
  {
    label: '防护',
    items: [
      { to: '/sites', label: '防护站点', icon: Globe },
      { to: '/policies', label: '策略与规则', icon: ShieldCheck },
      { to: '/engines', label: '引擎中心', icon: Cpu },
    ],
  },
  {
    label: '系统',
    items: [
      { to: '/nodes', label: '节点管理', icon: Server },
      { to: '/settings', label: '系统设置', icon: Settings },
    ],
  },
]
const NAV = NAV_GROUPS.flatMap((g) => g.items)

const SIDEBAR_KEY = 'mogate.sidebar'

// 各页面共享布局的节点快照，站点和日志无需等待节点查询完成。
export const useFleet = () => useOutletContext<ReturnType<typeof useQuery<Fleet>>>()

export function Layout() {
  const { pathname, search, state } = useLocation()
  const navigate = useNavigate()
  const narrow = useMediaQuery('(max-width: 1023px)')
  const [saved, setSaved] = useState(() => readStored(SIDEBAR_KEY) === 'collapsed')
  const [mobileNav, setMobileNav] = useState(false)
  const mobile = useMediaQuery('(max-width: 767px)')
  const dark = useTheme() === 'dark'
  useEffect(() => { setMobileNav(false) }, [mobile, pathname])
  const token = auth.token
  // Only use the login response to restrict access. Always revalidate via /auth/me.
  const firstLogin: User | undefined = state?.firstLogin
  const me = useQuery<User>(token ? '/auth/me' : null, {
    interval: 60_000,
    initialData: firstLogin?.must_change_password === true ? firstLogin : undefined,
  })
  const ready = !!me.data && !me.data.must_change_password
  const fleet = useQuery<Fleet>(token && ready ? '/fleet/nodes' : null, { interval: pathname === '/nodes' ? 15_000 : 60_000 })
  const summary = fleet.data?.summary
  const managed = summary?.mode === 'agent'
  const writable = !managed && accessRole(me.data) !== 'auditor'
  const title = me.data?.must_change_password ? '首次登录' : NAV.find((n) => pathname.startsWith(n.to))?.label ?? '控制台'
  const collapsed = narrow || saved

  useEffect(() => {
    document.title = `${title} - 墨关 MoGate`
  }, [title])

  const navigation = useNavigationType()
  const previousPage = useRef(pathname)
  useLayoutEffect(() => {
    if (navigation !== 'POP' && previousPage.current !== pathname) window.scrollTo(0, 0)
    previousPage.current = pathname
  }, [pathname, navigation])

  const disconnect = useRef<(() => void) | null>(null)
  const signingOut = useRef(false)
  useEffect(() => {
    if (!token || !ready || signingOut.current) return
    disconnect.current = connectLive()
    return () => {
      disconnect.current?.()
      disconnect.current = null
    }
  }, [token, ready])

  const logout = async () => {
    if (signingOut.current) return
    signingOut.current = true
    // 先关闭实时流，避免服务端注销后触发断线重试并误报会话过期。
    disconnect.current?.()
    disconnect.current = null
    setMobileNav(false)
    try {
      await auth.logout()
      navigate('/login', { replace: true })
    } finally {
      signingOut.current = false
    }
  }

  const setUser = me.setData
  useEffect(() => {
    const update = (event: Event) => setUser(() => (event as CustomEvent<User>).detail)
    window.addEventListener(SESSION_UPDATED, update)
    return () => window.removeEventListener(SESSION_UPDATED, update)
  }, [setUser])

  useEffect(() => {
    const on = () => navigate('/login', { replace: true, state: { from: pathname + search, expired: true } })
    window.addEventListener(UNAUTHORIZED, on)
    return () => window.removeEventListener(UNAUTHORIZED, on)
  }, [navigate, pathname, search])

  if (!token) return <Navigate to="/login" replace state={{ from: pathname + search }} />

  if (!me.data) {
    return <main className="mx-auto max-w-md p-8"><Async q={me}>{() => null}</Async></main>
  }
  if (me.data.must_change_password) {
    return (
      <main className="first-login flex min-h-dvh items-center justify-center px-4 py-8">
        <section className="card w-full max-w-[26rem] p-6 shadow-(--shadow-pop)! sm:p-8">
          <Brand />
          <h1 className="mt-7 text-xl font-semibold tracking-tight">首次登录 · 请修改初始密码</h1>
          <p className="mt-2 mb-6 text-[13px] leading-5 text-ink-2">
            请为 <strong className="text-ink">{me.data.username}</strong> 设置新密码，完成后即可进入控制台。
          </p>
          <PasswordForm
            username={me.data.username}
            onChanged={(user) => {
              me.setData(() => ({ ...user, must_change_password: false }))
              navigate('/dashboard', { replace: true })
            }}
          />
        </section>
      </main>
    )
  }

  const toggleSidebar = () => {
    localStorage.setItem(SIDEBAR_KEY, saved ? 'expanded' : 'collapsed')
    setSaved(!saved)
  }

  return (
    <div className="flex min-h-dvh">
      <a href="#main" onClick={(event) => { event.preventDefault(); document.getElementById('main')?.focus() }} className="sr-only z-50 rounded-control bg-elevated px-3 py-2 focus:not-sr-only focus:fixed focus:top-2 focus:left-2">
        跳到主要内容
      </a>
      <aside className={cx('sticky top-0 z-20 flex h-dvh shrink-0 flex-col border-r border-line bg-surface max-md:hidden', collapsed ? 'w-16' : 'w-56')}>
        <div className={cx('flex h-14 shrink-0 items-center', collapsed ? 'justify-center' : 'px-5')}>{collapsed ? <Logo size={26} /> : <Brand />}</div>
        <NavList collapsed={collapsed} />
        {!narrow && (
          <div className={cx('mt-auto p-3', collapsed && 'flex justify-center')}>
            {collapsed ? (
              <IconButton label="展开导航" icon={PanelLeftOpen} onClick={toggleSidebar} />
            ) : (
              <Button variant="ghost" icon={PanelLeftClose} className="w-full justify-start px-3! text-[13px]!" onClick={toggleSidebar}>
                收起导航
              </Button>
            )}
          </div>
        )}
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center gap-1 border-b border-line bar-glass px-2 sm:gap-4 sm:px-6">
          <IconButton label="打开导航" icon={MenuIcon} className="md:hidden [&_svg]:size-5" aria-haspopup="dialog" aria-expanded={mobileNav} onClick={e => { e.currentTarget.focus(); setMobileNav(true) }} />
          <h1 className="mr-auto min-w-0 truncate text-[15px] font-semibold md:text-lg">{title}</h1>
          <div role="group" aria-label="运行状态" className="flex items-center gap-2 max-[360px]:hidden">
            <LiveIndicator />
            <MemoryPill className="max-md:hidden" />
          </div>
          <div role="group" aria-label="防护与演练" className="flex items-center gap-1 sm:gap-2 sm:border-x sm:border-line sm:px-4">
            {writable ? (
              <>
                <EmergencyControl />
                <Button variant="primary" icon={Crosshair} onClick={openDrill} aria-label="安全演练" className="max-sm:px-3">
                  <span className="max-sm:hidden">安全演练</span>
                </Button>
              </>
            ) : <Badge>{managed ? '纳管只读' : '只读审计模式'}</Badge>}
          </div>
          <div role="group" aria-label="外观与账号" className="flex items-center sm:gap-1">
            <span className="max-md:hidden"><ThemeToggle /></span>
            <UserMenu user={me.data} writable={writable} onLogout={logout} />
          </div>
        </header>
        <main id="main" tabIndex={-1} className="mx-auto w-full max-w-[1680px] min-w-0 flex-1 p-3 outline-none sm:p-6">
          {managed && (
            <div role="status" className="mb-4 flex items-start gap-2 rounded-control bg-accent-soft px-4 py-3 text-[13px] text-accent-text">
              <Server size={16} className="mt-0.5 shrink-0" aria-hidden />
              <span className="[overflow-wrap:anywhere]">当前节点已由主控纳管（{summary.node_name} → {summary.hub_url}），策略由主控统一下发，本地控制台仅提供只读查看</span>
            </div>
          )}
          <Suspense fallback={<SkeletonRows rows={6} className="h-20" />}>
            <Async q={me}>
              {(user) => (
                <CurrentUser.Provider value={managed ? { ...user, role: 'auditor' } : user} key={user.username + '/' + user.role + '/' + managed}>
                  <PageBoundary key={pathname}>
                    <Outlet context={fleet} />
                  </PageBoundary>
                </CurrentUser.Provider>
              )}
            </Async>
          </Suspense>
        </main>
      </div>

      {mobileNav && (
        <Dialog bare placement="left" width="min(82vw, 19.5rem)" title="页面导航" onClose={() => setMobileNav(false)}>
          <div className="mobile-rail">
            <div className="flex min-h-16 items-center justify-between border-b border-line pb-2 pl-2">
              <Brand />
              <IconButton label="关闭导航" icon={X} className="[&_svg]:size-5" onClick={() => setMobileNav(false)} />
            </div>
            <NavList collapsed={false} onNavigate={() => setMobileNav(false)} />
            <div data-toast-slot />
            <footer className="mt-auto pt-2">
              <div className="flex flex-wrap items-center justify-between gap-1 px-3 pb-2">
                <LiveIndicator expanded />
                <MemoryPill />
              </div>
              <Button variant="ghost" className="mb-2 w-full justify-start! gap-3!" icon={dark ? Sun : Moon} onClick={toggleTheme}>
                {dark ? '切换到浅色主题' : '切换到深色主题'}
              </Button>
              <div className="flex items-center gap-3 border-t border-line pt-3 pl-2">
                <span className="grid size-9 shrink-0 place-items-center rounded-full bg-accent-soft text-base font-semibold text-accent-text">
                  {Array.from(me.data.username)[0]?.toUpperCase()}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate font-semibold">{me.data.username}</div>
                  <p className="text-xs text-ink-3">{managed ? '纳管只读' : ROLE_LABELS[accessRole(me.data)]}</p>
                </div>
                <IconButton label="退出登录" icon={LogOut} onClick={logout} />
              </div>
            </footer>
          </div>
        </Dialog>
      )}
      {writable && <DrillHost />}
    </div>
  )
}

function NavList({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  return (
    <nav aria-label="主导航" className={cx('flex min-h-0 flex-col overflow-y-auto px-3 pb-3', collapsed ? 'gap-3 pt-2' : 'gap-5 pt-3')}>
      {NAV_GROUPS.map((g) => (
        <div key={g.label} role="group" aria-label={g.label} className={cx('flex flex-col gap-0.5', collapsed && 'not-first:border-t not-first:border-line not-first:pt-3')}>
          {!collapsed && (
            <span className="mb-1 px-3 text-[11px] font-medium text-ink-3" aria-hidden>
              {g.label}
            </span>
          )}
          {g.items.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              onClick={onNavigate}
              title={collapsed ? label : undefined}
              aria-label={collapsed ? label : undefined}
              className={({ isActive }) =>
                cx(
                  'flex items-center gap-2.5 rounded-lg py-2 text-sm transition-colors duration-150 max-md:min-h-11',
                  collapsed ? 'justify-center' : 'px-3',
                  isActive ? 'bg-accent-soft font-medium text-accent-text' : 'text-ink-2 hover:bg-hover hover:text-ink',
                )
              }
            >
              <Icon size={18} strokeWidth={1.75} className="my-px shrink-0" aria-hidden />
              {!collapsed && label}
              {onNavigate && <Check className="current-mark ml-auto" size={17} aria-hidden />}
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  )
}

function LiveIndicator({ expanded = false }: { expanded?: boolean }) {
  const status = useLive((s) => s.status)
  const text = { online: '实时监控中', connecting: '连接中', offline: '已断开，重连中' }[status]
  return (
    <span
      role="status"
      title={text}
      className={cx(
        'inline-flex min-h-7 items-center gap-2 px-1.5 text-[13px] whitespace-nowrap',
        status === 'offline' ? 'rounded-md bg-warn-soft px-2 text-warn-text' : 'text-ink-2',
      )}
    >
      {status === 'offline' ? (
        <WifiOff size={14} aria-hidden />
      ) : (
        <span className={cx('size-1.5 rounded-full', status === 'online' ? 'animate-pulse-dot bg-accent' : 'bg-ink-3')} aria-hidden />
      )}
      <span className={expanded ? undefined : 'max-lg:sr-only'}>{text}</span>
    </span>
  )
}

function MemoryPill({ className }: { className?: string }) {
  const metrics = useLive((s) => s.metrics)
  const { data: health } = useQuery<Health>('/system/health')
  const rss = metrics?.memory_rss_mb ?? health?.process_rss_mb
  const total = health?.mem_total_mb || 4096
  return (
    <span
      className={cx('num inline-flex min-h-7 items-center rounded-md bg-subtle px-2 text-xs whitespace-nowrap text-ink-2', className)}
      title={`WAF 进程内存 ${mb(rss)}，主机总内存 ${mb(total)}${metrics ? `，CPU ${dec1(metrics.cpu_percent)}%` : ''}`}
    >
      <span className="sr-only">进程内存 </span>
      {rss === undefined ? '—' : mb(rss)}
    </span>
  )
}

function ThemeToggle() {
  const dark = useTheme() === 'dark'
  return <IconButton label={dark ? '切换到浅色主题' : '切换到深色主题'} icon={dark ? Sun : Moon} onClick={toggleTheme} />
}

function UserMenu({ user, writable, onLogout }: { user: User; writable: boolean; onLogout: () => Promise<void> }) {
  const navigate = useNavigate()
  const role = accessRole(user)
  return (
    <Menu
      heading={user ? <div className="flex max-w-64 items-center gap-2"><span className="truncate">{user.username}</span><Badge>{ROLE_LABELS[role]}</Badge></div> : '账号'}
      trigger={(p) => <IconButton label="账号菜单" icon={UserIcon} {...p} />}
      items={[
        ...(writable ? [{ label: '修改密码', icon: Settings, onSelect: () => navigate('/settings#password') }] : []),
        {
          label: '退出登录',
          icon: LogOut,
          danger: true,
          onSelect: onLogout,
        },
      ]}
    />
  )
}
