import type { ReactNode } from 'react'
import { Button } from './ui'

interface SaveBarProps {
  form: { dirty: boolean; pending: boolean; reset: () => void }
  label: string
  children?: ReactNode
}

/** 页面内表单的提交区：有修改时提示并可放弃 */
export function SaveBar({ form, label, children }: SaveBarProps) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
      <Button variant="primary" type="submit" loading={form.pending}>
        {label}
      </Button>
      {children}
      {form.dirty && (
        <Button variant="ghost" disabled={form.pending} onClick={() => form.reset()}>
          放弃修改
        </Button>
      )}
      <span role="status" className="text-[13px] text-warn-text">
        {form.dirty && '有未保存的修改'}
      </span>
    </div>
  )
}
