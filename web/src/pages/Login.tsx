import { CircleAlert, Eye, EyeOff } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { TotpField } from '../components/TotpField'
import { Logo } from '../components/Logo'
import { Button, Field, IconButton } from '../components/ui'
import { api, ApiError, auth, errorText } from '../lib/api'
import type { LoginResult } from '../lib/types'

interface LoginState {
  from?: string
  expired?: boolean
  notice?: string
}

export function Login() {
  const navigate = useNavigate()
  const state = (useLocation().state ?? {}) as LoginState
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [secondStep, setSecondStep] = useState(false)
  const [code, setCode] = useState('')
  const [visible, setVisible] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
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
    if (!username.trim() || !password) return setError('请输入用户名和密码')
    if (secondStep && code.length !== 6) return setError('请输入 6 位验证码')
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
        codeRef.current?.focus()
      } else requestAnimationFrame(() => passwordRef.current?.select())
    }
  }

  const notice = state.notice ?? (state.expired ? '登录已过期，请重新登录' : '')

  return (
    <div className="flex min-h-dvh items-center justify-center px-4 py-8">
      <main className="card w-full max-w-[24rem] p-6 shadow-(--shadow-pop)! sm:p-8">
        <div>
          <div className="mb-8 flex flex-col items-center text-center">
            <Logo size={48} />
            <h1 className="mt-4 text-[22px] leading-tight font-semibold tracking-tight">墨关 MoGate</h1>
            <p className="mt-1 text-[13px] text-ink-2">多引擎 Web 应用防火墙控制台</p>
            <p className="mt-2 text-xs text-ink-3">{FEATURES.join(' · ')}</p>
          </div>
          {notice && !secondStep && !error && (
            <p role="status" className="mb-4 rounded-control bg-cyber-soft px-3 py-2 text-[13px] text-cyber-text">
              {notice}
            </p>
          )}
          <form onSubmit={submit} noValidate className="space-y-4">
            {secondStep ? (
              <div className="animate-reveal space-y-3">
                <p className="text-sm text-ink-2 break-all">请在身份验证器中查看 {username.trim()} 的动态验证码。</p>
                <TotpField inputRef={codeRef} value={code} onValue={setCode} />
              </div>
            ) : (
              <fieldset className="space-y-4" disabled={busy}>
                <Field label="用户名">
                  <input
                    className="input"
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    autoFocus
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                </Field>
                <div className="relative">
                  <Field label="密码">
                    <input
                      ref={passwordRef}
                      className="input pr-11!"
                      type={visible ? 'text' : 'password'}
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                  </Field>
                  <IconButton
                    label={visible ? '隐藏密码' : '显示密码'}
                    icon={visible ? EyeOff : Eye}
                    className="absolute right-0.5 bottom-0.5 max-md:bottom-0"
                    onClick={() => setVisible(!visible)}
                  />
                </div>
              </fieldset>
            )}
            {error && (
              <p role="alert" className="flex items-start gap-1.5 text-[13px] text-danger-text">
                <CircleAlert size={14} className="mt-1 shrink-0" aria-hidden />
                {error}
              </p>
            )}
            <Button type="submit" variant="primary" loading={busy} className="w-full">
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
                }}
              >
                返回
              </Button>
            )}
          </form>
          {!secondStep && (
            <p className="mt-5 text-center text-xs leading-5 text-ink-3">
              忘记密码可在服务器执行 <code className="whitespace-nowrap">sudo mogate-ctl reset-password</code>
            </p>
          )}
        </div>
      </main>
    </div>
  )
}

const FEATURES = ['Coraza CRS v4', 'CrowdSec', '动态加密', '等候室']
