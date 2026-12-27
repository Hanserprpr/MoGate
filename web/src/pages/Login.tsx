import { CircleAlert, Eye, EyeOff, LockKeyhole, Moon, Sun, UserRound } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { TotpField } from '../components/TotpField'
import { Gateway } from '../components/Gateway'
import { Logo } from '../components/Logo'
import { Button, Field, IconButton } from '../components/ui'
import { api, ApiError, auth, errorText } from '../lib/api'
import { toggleTheme, useTheme } from '../lib/theme'
import type { LoginResult } from '../lib/types'
import '../styles/login-next.css'

interface LoginState {
  from?: string
  expired?: boolean
  notice?: string
}

export function Login() {
  const navigate = useNavigate()
  const dark = useTheme() === 'dark'
  const state = (useLocation().state ?? {}) as LoginState
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [secondStep, setSecondStep] = useState(false)
  const [code, setCode] = useState('')
  const [visible, setVisible] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const usernameRef = useRef<HTMLInputElement>(null)
  const codeRef = useRef<HTMLInputElement>(null)
  const passwordRef = useRef<HTMLInputElement>(null)
  const target = state.from?.startsWith('/') && !state.from.startsWith('//') ? state.from : '/dashboard'

  useEffect(() => {
    document.title = '登录 - 墨关 MoGate'
  }, [])

  if (auth.token && !busy) return <Navigate to={target} replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy) return
    if (!username.trim() || !password) {
      const missing = !username.trim() ? usernameRef : passwordRef
      missing.current?.focus()
      return setError('请输入用户名和密码')
    }
    if (secondStep && code.length !== 6) {
      codeRef.current?.focus()
      return setError('请输入 6 位验证码')
    }
    setBusy(true)
    setError('')
    try {
      const r = await api.post<LoginResult>('/auth/login', { username: username.trim(), password, totp_code: secondStep ? code : undefined })
      if (r?.requires_2fa) {
        if (secondStep) throw new Error('验证码无效，请重新输入')
        setSecondStep(true)
        setVisible(false)
        setBusy(false)
        return
      }
      if (!r?.token) throw new Error('未收到登录凭据，请重新登录')
      auth.set(r.token)
      if (r.user?.must_change_password) {
        navigate('/dashboard', { replace: true, state: { firstLogin: r.user } })
      } else {
        navigate(target, { replace: true })
      }
    } catch (err) {
      setError(err instanceof ApiError && err.status === 401 ? (secondStep ? '验证码错误或已过期，请重试' : '用户名或密码错误') : errorText(err))
      setBusy(false)
      if (secondStep) {
        setCode('')
        requestAnimationFrame(() => codeRef.current?.focus())
      } else requestAnimationFrame(() => passwordRef.current?.select())
    }
  }

  const notice = state.notice ?? (state.expired ? '登录已过期，请重新登录' : '')

  return (
    <main className="login-next">
      <header className="flex items-center justify-between py-4 sm:py-6">
        <div className="flex items-center gap-2.5 text-xl font-bold">
          <Logo size={30} />
          墨关 <span className="text-lg font-semibold tracking-tight">MoGate</span>
        </div>
        <IconButton
          icon={dark ? Sun : Moon}
          label={dark ? '切换到浅色主题' : '切换到深色主题'}
          className="size-11! [&_svg]:size-5"
          onClick={toggleTheme}
        />
      </header>
      <div className="login-body">
        <Gateway />
        <section className="min-w-0" aria-labelledby="login-heading">
          <h1 id="login-heading" className="mb-2 text-2xl font-semibold tracking-tight sm:text-3xl">
            {secondStep ? '验证身份' : '登录控制台'}
          </h1>
          <p className="mb-7 text-sm text-ink-2 [overflow-wrap:anywhere]">
            {secondStep ? <>请在身份验证器中查看 <strong className="text-ink">{username.trim()}</strong> 的动态验证码。</> : '多引擎 Web 应用防火墙控制台'}
          </p>
          {notice && !secondStep && !error && (
            <p role="status" className="mb-4 rounded-control bg-cyber-soft px-3 py-2 text-[13px] text-cyber-text">
              {notice}
            </p>
          )}
          <form onSubmit={submit} noValidate className="space-y-5" aria-describedby={error ? 'login-error' : undefined}>
            <fieldset className="min-w-0 space-y-4" disabled={busy}>
              {secondStep ? (
                <TotpField inputRef={codeRef} value={code} onValue={(v) => { setCode(v); setError('') }} />
              ) : (
                <>
                  <div className="relative">
                    <Field label="用户名">
                      <input
                        ref={usernameRef}
                        className="input pl-11!"
                        autoComplete="username"
                        autoCapitalize="none"
                        spellCheck={false}
                        autoFocus
                        required
                        value={username}
                        onChange={(e) => { setUsername(e.target.value); setError('') }}
                      />
                    </Field>
                    <UserRound size={17} aria-hidden className="pointer-events-none absolute bottom-4 left-4 text-ink-2" />
                  </div>
                  <div className="relative">
                    <Field label="密码">
                      <input
                        ref={passwordRef}
                        className="input px-11!"
                        type={visible ? 'text' : 'password'}
                        autoComplete="current-password"
                        required
                        value={password}
                        onChange={(e) => { setPassword(e.target.value); setError('') }}
                      />
                    </Field>
                    <LockKeyhole size={17} aria-hidden className="pointer-events-none absolute bottom-4 left-4 text-ink-2" />
                    <IconButton
                      label={visible ? '隐藏密码' : '显示密码'}
                      icon={visible ? EyeOff : Eye}
                      className="absolute right-0.5 bottom-0.5 size-11!"
                      onClick={() => setVisible(!visible)}
                    />
                  </div>
                </>
              )}
            </fieldset>
            {error && (
              <p role="alert" id="login-error" className="flex items-start gap-2 rounded-control bg-danger-soft p-3 text-[13px] text-danger-text [overflow-wrap:anywhere]">
                <CircleAlert size={15} className="mt-0.5 shrink-0" aria-hidden />
                {error}
              </p>
            )}
            <Button type="submit" variant="primary" loading={busy} className="min-h-12! w-full text-[15px]!">
              {secondStep ? '验证并登录' : '登录'}
            </Button>
            {secondStep && (
              <Button
                variant="ghost"
                className="w-full"
                disabled={busy}
                onClick={() => {
                  setSecondStep(false)
                  setCode('')
                  setError('')
                  requestAnimationFrame(() => passwordRef.current?.focus())
                }}
              >
                返回
              </Button>
            )}
          </form>
          {!secondStep && (
            <p className="mt-5 text-center text-xs leading-5 text-ink-2">
              忘记密码可在服务器执行 <code className="num [overflow-wrap:anywhere]">sudo mogate-ctl reset-password</code>
            </p>
          )}
        </section>
      </div>
      <p className="pb-6 text-center text-xs text-ink-3 sm:text-left">{FEATURES.join(' · ')}</p>
    </main>
  )
}

const FEATURES = ['Coraza CRS v4', 'CrowdSec', '动态加密', '等候室']
