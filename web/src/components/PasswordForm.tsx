import { LogOut } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, ApiError, auth } from '../lib/api'
import { collect, focusInvalid } from '../lib/form'
import { useForm } from '../lib/hooks'
import type { LoginResult, User } from '../lib/types'
import { Button, Field } from './ui'

const EMPTY_PASSWORD = { old: '', next: '', confirm: '' }

export function PasswordForm({ username, onChanged }: { username: string; onChanged?: (user: User) => void }) {
  const firstLogin = !!onChanged
  const navigate = useNavigate()
  const [rejected, setRejected] = useState('')
  const form = useForm(EMPTY_PASSWORD, (f) => {
    const bytes = new TextEncoder().encode(f.next).length
    return collect({
      old: !f.old && '请输入当前密码',
      next: Array.from(f.next).length < 8 ? '至少 8 个字符' : bytes > 72 ? '密码过长，最多 72 字节（一个汉字占 3 字节）' : f.next === f.old && '新密码不能与当前密码相同',
      confirm: f.confirm !== f.next && '两次输入的新密码不一致',
    })
  })
  const { f, set, errors } = form

  const change = async (v: typeof EMPTY_PASSWORD) => {
    try {
      const res = await api.put<LoginResult>('/auth/password', { old_password: v.old, new_password: v.next })
      if (!res?.token || (firstLogin && !res.user)) {
        auth.clear()
        navigate('/login', { replace: true, state: { notice: '密码已修改，请用新密码登录' } })
        return
      }
      auth.set(res.token)
      if (res.user) onChanged?.(res.user)
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 401) throw e
      // 令牌过期和旧密码错误都返回 401；令牌仍有效则说明是旧密码错误
      await api.get('/auth/me')
      setRejected(v.old)
      focusInvalid(form.ref.current)
      throw new Error('当前密码不正确')
    }
  }

  const field = (key: keyof typeof EMPTY_PASSWORD, label: string, autoComplete: string, hint?: string) => (
    <Field label={label} required hint={hint} error={errors[key] || (key === 'old' && rejected && rejected === f.old ? '当前密码不正确' : '')}>
      <input className="input" type="password" autoComplete={autoComplete} value={f[key]} onChange={(e) => set({ [key]: e.target.value })} />
    </Field>
  )

  return (
    <form
      ref={form.ref}
      noValidate
      className="max-w-sm space-y-4"
      onSubmit={async (e) => {
        e.preventDefault()
        if (await form.submit(change, '密码已修改')) {
          form.reset(EMPTY_PASSWORD)
          setRejected('')
        }
      }}
    >
      <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />
      {field('old', '当前密码', 'current-password')}
      {field('next', '新密码', 'new-password', firstLogin ? '至少 8 个字符，最多 72 字节。' : '至少 8 个字符，最多 72 字节。修改后其他设备需要重新登录。')}
      {field('confirm', '确认新密码', 'new-password')}
      <Button variant="primary" type="submit" loading={form.pending} className={firstLogin ? 'w-full' : undefined}>
        {firstLogin ? '修改密码并进入控制台' : '修改密码'}
      </Button>
      {firstLogin && (
        <Button
          variant="ghost"
          icon={LogOut}
          className="w-full"
          disabled={form.pending}
          onClick={async () => {
            await auth.logout()
            navigate('/login', { replace: true })
          }}
        >
          退出登录
        </Button>
      )}
    </form>
  )
}
