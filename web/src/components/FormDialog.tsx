import { useId, type ReactNode } from 'react'
import type { Errors } from '../lib/form'
import { useForm } from '../lib/hooks'
import { Dialog } from './Dialog'
import { confirmDiscard } from './Feedback'
import { Button } from './ui'

interface Props<T> {
  title: string
  subtitle?: ReactNode
  initial: T
  validate: (f: T) => Errors
  save: (f: T) => Promise<unknown>
  submitLabel: string
  success: string
  onClose: () => void
  onSaved: () => void
  placement?: 'right' | 'center'
  width?: string
  tabs?: (errors: Errors) => ReactNode
  /** 校验未通过时调用，用于切换到出错字段所在的标签 */
  onInvalid?: (errors: Errors) => void
  children: (f: T, set: (patch: Partial<T>) => void, errors: Errors) => ReactNode
}

/** 新建与编辑弹窗：有修改时关闭需确认，保存成功后关闭 */
export function FormDialog<T extends object>({ title, subtitle, initial, validate, save, submitLabel, success, onClose, onSaved, placement, width, tabs, onInvalid, children }: Props<T>) {
  const id = useId()
  const { f, set, errors, dirty, pending, submit, ref } = useForm(initial, validate)
  const errorCount = Object.keys(errors).length

  const close = async () => {
    if (!pending && (!dirty || (await confirmDiscard()))) onClose()
  }

  return (
    <Dialog
      title={title}
      subtitle={subtitle}
      placement={placement}
      width={width}
      tabs={tabs?.(errors)}
      onClose={close}
      footer={
        <>
          {errorCount > 0 && (
            <span role="status" className="mr-auto text-[13px] text-danger-text">
              有 {errorCount} 处需要修改
            </span>
          )}
          <Button onClick={close}>取消</Button>
          <Button variant="primary" type="submit" form={id} loading={pending}>
            {submitLabel}
          </Button>
        </>
      }
    >
      <form
        id={id}
        ref={ref}
        noValidate
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault()
          const invalid = validate(f)
          if (Object.keys(invalid).length) onInvalid?.(invalid)
          if (!(await submit(save, success))) return
          onSaved()
          onClose()
        }}
      >
        {children(f, set, errors)}
      </form>
    </Dialog>
  )
}
