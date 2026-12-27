import { createContext, useContext, type ReactNode } from 'react'
import type { Role, User } from './types'

export const ROLE_LABELS: Record<Role, string> = { admin: '超级管理员', operator: '运维员', auditor: '只读审计员' }
export const CurrentUser = createContext<User | null>(null)

// 未识别的角色只展示只读界面，权限始终由服务端校验。
export const accessRole = (user?: User | null): Role => (user?.role === 'admin' || user?.role === 'operator' ? user.role : 'auditor')

export function useAccess() {
  const user = useContext(CurrentUser)
  const role = accessRole(user)
  return { user, role, admin: role === 'admin', readOnly: role === 'auditor' }
}

export function WriteOnly({ children }: { children: ReactNode }) {
  return useAccess().readOnly ? null : children
}

export function WriteFields({ children }: { children: ReactNode }) {
  const { readOnly } = useAccess()
  return (
    <fieldset disabled={readOnly} className="min-w-0">
      {children}
    </fieldset>
  )
}
