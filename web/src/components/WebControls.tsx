import { ArrowDown, ArrowUp, ChevronRight, Plus, Trash2 } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import type { Condition } from '../lib/web'
import { Badge, Button, Field, IconButton, NumberInput, cx } from './ui'

interface GroupProps {
  title: string
  hint?: string
  active?: boolean
  children: ReactNode
}

export function Disclosure({ title, hint, active, children }: GroupProps) {
  const [open, setOpen] = useState(false)
  return (
    <details className="group/disclosure min-w-0 border-b border-line last:border-b-0" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="flex cursor-pointer list-none items-center gap-2 py-3 text-sm hover:text-accent-text [&::-webkit-details-marker]:hidden">
        <ChevronRight size={15} className="shrink-0 text-ink-3 transition-transform group-open/disclosure:rotate-90" aria-hidden />
        <span className="min-w-0 flex-1">
          <span className="block font-medium">{title}</span>
          {hint && <span className="mt-0.5 block text-xs leading-5 text-ink-3">{hint}</span>}
        </span>
        {active && <Badge tone="accent">已配置</Badge>}
      </summary>
      {open && <div className="min-w-0 space-y-3 pb-4 sm:pl-6">{children}</div>}
    </details>
  )
}

export function Amount({ label, value, onChange, max, min = 0, hint, error, placeholder }: {
  label: string; value?: number; onChange: (n: number) => void; max: number; min?: number; hint?: string; error?: string; placeholder?: string
}) {
  return (
    <Field label={label} hint={hint} error={error}>
      <NumberInput min={min} max={max} value={value || NaN} placeholder={placeholder ?? '0'}
        onValue={(n) => onChange(Number.isNaN(n) ? 0 : n)} />
    </Field>
  )
}

const split = (s: string) => s.split(/[\s,，]+/).filter(Boolean)
export function Tokens({ label, value, placeholder, hint, onChange, error, multiline }: {
  label: string; value?: string[]; placeholder?: string; hint?: string; onChange: (values: string[]) => void; error?: string; multiline?: boolean
}) {
  // Keep the separator while typing, and resync after removing/reordering a row.
  const [draft, setDraft] = useState<string>()
  const current = (value ?? []).join(multiline ? '\n' : ' ')
  const shown = draft != null && split(draft).join(' ') === (value ?? []).join(' ') ? draft : current
  const props = {
    className: 'input num', spellCheck: false, value: shown, placeholder,
    onBlur: () => setDraft(undefined),
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
      setDraft(e.target.value)
      onChange(split(e.target.value))
    },
  }
  return <Field label={label} hint={hint} error={error}>{multiline ? <textarea rows={3} {...props} /> : <input {...props} />}</Field>
}

export function reorder<T>(list: T[], from: number, to: number) {
  const next = [...list]
  next.splice(to, 0, ...next.splice(from, 1))
  return next
}

export function OrderButtons({ index, count, label, move }: { index: number; count: number; label: string; move: (to: number) => void }) {
  if (count < 2) return null
  return (
    <>
      <IconButton label={'上移' + label} icon={ArrowUp} disabled={!index} onClick={() => move(index - 1)} />
      <IconButton label={'下移' + label} icon={ArrowDown} disabled={index === count - 1} onClick={() => move(index + 1)} />
    </>
  )
}

interface ListProps<T> {
  label: string
  value?: T[]
  initial: T
  max: number
  onChange: (items: T[]) => void
  children: (item: T, patch: (delta: Partial<T>) => void) => ReactNode
}

export function Rules<T extends object>({ label, value = [], max, initial, onChange, children }: ListProps<T>) {
  const items = value ?? []
  return (
    <div className="min-w-0 space-y-2">
      {items.map((item, i) => (
        <fieldset className="min-w-0 space-y-2 rounded-control border border-line p-3" aria-label={label + ' ' + (i + 1)} key={i}>
          <div className="flex items-center">
            <span className="mr-auto text-[13px] font-medium text-ink-2">{label} {i + 1}</span>
            <OrderButtons index={i} count={items.length} label={label + (i + 1)} move={(to) => onChange(reorder(items, i, to))} />
            <IconButton label={'移除' + label + (i + 1)} icon={Trash2} danger onClick={() => onChange(items.filter((_, j) => i !== j))} />
          </div>
          {children(item, (delta) => onChange(items.map((v, j) => j === i ? { ...v, ...delta } : v)))}
        </fieldset>
      ))}
      <Button small icon={Plus} disabled={items.length >= max} onClick={() => onChange([...items, initial])}>添加{label}</Button>
    </div>
  )
}

export function Conditions({ value, onChange }: { value?: Condition[]; onChange: (value: Condition[]) => void }) {
  return (
    <Rules<Condition> label="匹配条件" value={value} max={16} onChange={onChange} initial={{ source: '$request_method', op: 'eq', value: 'GET' }}>
      {(c, patch) => (
        <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_8rem_minmax(0,1fr)]">
          <Field label="变量或模板" required><input className="input num" value={c.source} onChange={(e) => patch({ source: e.target.value })} /></Field>
          <Field label="比较方式">
            <select className="input" value={c.op} onChange={(e) => patch({ op: e.target.value as Condition['op'] })}>
              <option value="eq">等于</option><option value="ne">不等于</option><option value="prefix">前缀</option>
              <option value="regex">正则</option><option value="iregex">正则忽略大小写</option>
              <option value="nregex">正则不匹配</option><option value="niregex">正则不匹配（忽略大小写）</option>
            </select>
          </Field>
          <Field label="匹配值"><input className="input num" value={c.value} onChange={(e) => patch({ value: e.target.value })} /></Field>
        </div>
      )}
    </Rules>
  )
}

export function RedirectCode({ value, onChange, internal }: { value?: number; onChange: (n: number) => void; internal?: boolean }) {
  return (
    <Field className={cx(!internal && 'sm:max-w-44')} label={internal ? '重写方式' : '跳转状态码'}>
      <select className="input" value={value ?? 0} onChange={(e) => onChange(+e.target.value)}>
        {internal && <option value={0}>内部重写</option>}
        <option value={301}>301 永久</option><option value={302}>302 临时</option>
        <option value={307}>307 保留方法</option><option value={308}>308 永久保留方法</option>
      </select>
    </Field>
  )
}
