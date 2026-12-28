import { Select } from '../../components/Select'
import { KeyRound, Pencil, Plus, Trash2, Users as UsersIcon } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { confirmAction } from '../../components/Feedback'
import { FormDialog } from '../../components/FormDialog'
import { Async, Badge, Button, Empty, Field, IconButton, Panel } from '../../components/ui'
import { accessRole, ROLE_LABELS, useAccess } from '../../lib/access'
import { api, auth } from '../../lib/api'
import { collect } from '../../lib/form'
import { dateTime } from '../../lib/format'
import { useAction, useQuery } from '../../lib/hooks'
import type { Role, User } from '../../lib/types'

type Editor = { mode: 'create'; user?: undefined } | { mode: 'role' | 'password'; user: User }
const roles: Role[] = ['auditor', 'operator', 'admin']
const scope: Record<Role, string> = {
  auditor: '只能查看面板和日志。',
  operator: '可管理站点、规则和事件，执行演练。无法管理系统设置、用户和备份。',
  admin: '拥有全部权限，包括用户管理、系统设置和备份。',
}
const userPath = (name: string) => `/system/users/${encodeURIComponent(name)}`

export function Users() {
  const { user: me, admin } = useAccess()
  const q = useQuery<{ items?: User[] | null }>(admin ? '/system/users' : null)
  const { pending, run } = useAction()
  const [editor, setEditor] = useState<Editor | null>(null)
  const navigate = useNavigate()
  const users = q.data?.items ?? []
  const adminCount = users.filter((u) => u.role === 'admin').length
  const lastAdmin = (user: User) => user.role === 'admin' && adminCount <= 1
  const refresh = (changed?: User) => {
    if (changed && changed.username === me?.username) {
      auth.clear()
      navigate('/login', { replace: true, state: { notice: '当前账号已变更，请重新登录' } })
    } else void q.reload()
  }
  const remove = async (user: User) => {
    if (lastAdmin(user)) return
    const ok = await confirmAction({
      title: `删除用户「${user.username}」？`,
      body: user.username === me?.username ? '这将删除当前账号并退出登录，无法撤销。' : '删除后该用户将无法再登录控制台。此操作无法撤销。',
      action: '删除用户',
      danger: true,
    })
    if (ok && (await run(user.username, () => api.del(userPath(user.username)), '用户已删除'))) refresh(user)
  }

  if (!admin) return null
  return (
    <Panel
      title="多用户与 RBAC 权限"
      icon={UsersIcon}
      bodyClass=""
      actions={
        <Button variant="primary" icon={Plus} onClick={() => setEditor({ mode: 'create' })}>
          新建用户
        </Button>
      }
    >
      <Async q={q}>
        {() =>
          !users.length ? (
            <Empty title="暂无用户" icon={UsersIcon} />
          ) : (
            <div className="overflow-x-auto">
              <table className="tbl tbl-pinned min-w-[730px]">
                <caption className="sr-only">控制台用户与角色</caption>
                <thead>
                  <tr>
                    <th scope="col">用户名</th>
                    <th scope="col">角色</th>
                    <th scope="col">双因素认证</th>
                    <th scope="col">创建时间</th>
                    <th scope="col" className="text-right!">
                      操作
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((user) => {
                    const locked = lastAdmin(user)
                    const busy = !!pending || q.loading
                    const name = user.username
                    return (
                      <tr key={name}>
                        <td className="max-w-72 [overflow-wrap:anywhere]">
                          {name} {name === me?.username && <Badge>当前账号</Badge>}
                        </td>
                        <td>
                          <Badge tone={user.role === 'admin' ? 'accent' : user.role === 'operator' ? 'cyber' : 'neutral'}>
                            {(user.role && ROLE_LABELS[user.role]) || '未知角色'}
                          </Badge>
                        </td>
                        <td>
                          <Badge tone={user.totp_enabled ? 'accent' : 'neutral'}>{user.totp_enabled ? '2FA 已启用' : '2FA 未启用'}</Badge>
                        </td>
                        <td className="num whitespace-nowrap">{dateTime(user.created_at)}</td>
                        <td>
                          <div className="flex items-center justify-end gap-1">
                            {locked && <span className="mr-1 text-xs text-ink-2">最后一位超管</span>}
                            <IconButton label={`编辑角色 ${name}`} icon={Pencil} disabled={busy || locked} onClick={() => setEditor({ mode: 'role', user })} />
                            <IconButton label={`重置密码 ${name}`} icon={KeyRound} disabled={busy} onClick={() => setEditor({ mode: 'password', user })} />
                            <IconButton label={`删除用户 ${name}`} icon={Trash2} danger disabled={busy || locked} onClick={() => remove(user)} />
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )
        }
      </Async>
      {editor && <UserForm editor={editor} self={editor.user?.username === me?.username} onClose={() => setEditor(null)} onSaved={() => refresh(editor.user)} />}
    </Panel>
  )
}

function UserForm({ editor: { mode, user }, self, onClose, onSaved }: { editor: Editor; self: boolean; onClose: () => void; onSaved: () => void }) {
  const title = { create: '新建用户', role: '编辑角色', password: '重置密码' }[mode]
  const initial = { username: user?.username ?? '', password: '', confirm: '', role: accessRole(user) }
  return (
    <FormDialog
      title={user ? `${title} · ${user.username}` : title}
      subtitle={self ? '修改当前账号后将退出登录。' : undefined}
      initial={initial}
      validate={(f) => {
        const bytes = new TextEncoder().encode(f.password).length
        return collect({
          username: mode === 'create' && !f.username.trim() && '请填写用户名',
          role: mode === 'role' && f.role === user?.role && '请选择不同的角色',
          password: mode !== 'role' && (bytes < 8 || bytes > 72) && '密码长度应为 8 到 72 字节',
          confirm: mode !== 'role' && f.confirm !== f.password && '两次输入的密码不一致',
        })
      }}
      save={(f) => {
        if (!user) return api.post('/system/users', { username: f.username.trim(), role: f.role, password: f.password })
        return api.put(userPath(user.username), mode === 'role' ? { role: f.role } : { password: f.password })
      }}
      submitLabel={{ create: '创建用户', role: '确认更改角色', password: '确认重置密码' }[mode]}
      success={{ create: '用户已创建', role: '角色已更新', password: '密码已重置' }[mode]}
      onClose={onClose}
      onSaved={onSaved}
    >
      {(f, set, err) => (
        <>
          {mode === 'create' && (
            <Field label="用户名" required error={err.username}>
              <input className="input" autoComplete="off" value={f.username} onChange={(e) => set({ username: e.target.value })} />
            </Field>
          )}
          {mode !== 'password' && (
            <Field label="角色" hint={scope[f.role]} error={err.role}>
              <Select value={f.role} onValue={(choice) => set({ role: choice as Role })}>
                {roles.map((role) => (
                  <option key={role} value={role}>
                    {ROLE_LABELS[role]}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          {mode !== 'role' && (
            <>
              <Field label="新密码" required error={err.password} hint="8 到 72 字节。">
                <input className="input" type="password" autoComplete="new-password" value={f.password} onChange={(e) => set({ password: e.target.value })} />
              </Field>
              <Field label="确认新密码" required error={err.confirm}>
                <input className="input" type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => set({ confirm: e.target.value })} />
              </Field>
            </>
          )}
        </>
      )}
    </FormDialog>
  )
}
