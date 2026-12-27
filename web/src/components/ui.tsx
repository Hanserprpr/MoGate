import { ChevronLeft, ChevronRight, CircleAlert, Copy, Hourglass, RotateCw, type LucideIcon } from 'lucide-react'
import {
  cloneElement,
  useId,
  useRef,
  type ButtonHTMLAttributes,
  type CSSProperties,
  type InputHTMLAttributes,
  type KeyboardEvent,
  type ReactElement,
  type ReactNode,
} from 'react'
import { copyText } from '../lib/clipboard'
import { int } from '../lib/format'

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ')

type Variant = 'primary' | 'default' | 'ghost' | 'danger'
const VARIANTS: Record<Variant, string> = {
  primary: 'btn-primary font-medium',
  default: 'border border-line-strong bg-surface text-ink hover:bg-hover',
  ghost: 'text-ink-2 hover:bg-hover hover:text-ink',
  danger: 'bg-(--danger-solid) text-(--on-danger) hover:bg-(--danger-solid-hover) font-medium',
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant
  icon?: LucideIcon
  loading?: boolean
  small?: boolean
}

export function Button({ variant = 'default', icon: Icon, loading, small, className, children, disabled, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      {...rest}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cx(
        'inline-flex shrink-0 items-center justify-center gap-1.5 rounded-control whitespace-nowrap transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-55',
        small ? 'min-h-7 px-2.5 text-[13px] max-md:min-h-9' : 'min-h-9 px-3.5 text-sm max-md:min-h-11',
        VARIANTS[variant],
        className,
      )}
    >
      {loading ? <Hourglass size={15} aria-hidden /> : Icon && <Icon size={15} aria-hidden />}
      {children}
    </button>
  )
}

interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  label: string
  icon: LucideIcon
  danger?: boolean
}

export function IconButton({ label, icon: Icon, danger, className, ...rest }: IconButtonProps) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      {...rest}
      className={cx(
        'inline-flex size-8 shrink-0 items-center justify-center rounded-control text-ink-2 transition-colors hover:bg-hover disabled:cursor-not-allowed disabled:opacity-50 max-md:size-11',
        danger ? 'hover:text-danger-text' : 'hover:text-ink',
        className,
      )}
    >
      <Icon size={16} aria-hidden />
    </button>
  )
}

export function CopyButton({ text, what, label = '复制' }: { text: string; what: string; label?: string }) {
  return (
    <Button small icon={Copy} onClick={() => copyText(text, what)}>
      {label}
    </Button>
  )
}

/** 用轻量标题划分同一张表单，不再嵌套卡片。 */
export function FieldGroup({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return (
    <fieldset className="min-w-0">
      <legend className="mb-2 w-full text-[13px] font-semibold">
        <span className="flex items-center gap-3 after:h-px after:flex-1 after:bg-line">{title}</span>
      </legend>
      <div className={cx('grid min-w-0 gap-3', className)}>{children}</div>
    </fieldset>
  )
}

interface FieldProps {
  label: string
  hint?: ReactNode
  error?: string | null
  required?: boolean
  className?: string
  children: ReactElement<{ id?: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean }>
}

export function Field({ label, hint, error, required, className, children }: FieldProps) {
  const id = useId()
  const described = [error && `${id}-e`, hint && `${id}-h`].filter(Boolean).join(' ')
  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1 block text-[13px] font-medium text-ink-2">
        {label}
        {required && <span className="text-danger-text"> *</span>}
      </label>
      {cloneElement(children, { id, 'aria-describedby': described || undefined, 'aria-invalid': !!error || undefined })}
      {error && (
        <p id={`${id}-e`} className="mt-1 flex items-start gap-1 text-[13px] text-danger-text">
          <CircleAlert size={14} className="mt-[3px] shrink-0" aria-hidden />
          {error}
        </p>
      )}
      {hint && (
        <p id={`${id}-h`} className="mt-1 text-xs text-ink-3">
          {hint}
        </p>
      )}
    </div>
  )
}

type NumberInputProps = Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange'> & {
  value: number
  onValue: (n: number) => void
}

/** 清空时值为 NaN，由表单校验提示，不强行改写用户输入 */
export function NumberInput({ value, onValue, className, ...rest }: NumberInputProps) {
  return (
    <input
      type="number"
      inputMode="numeric"
      {...rest}
      className={cx('input num', className)}
      value={Number.isNaN(value) ? '' : value}
      onChange={(e) => onValue(e.target.valueAsNumber)}
    />
  )
}

interface SwitchProps {
  checked: boolean
  onChange: (v: boolean) => void
  label: string
  disabled?: boolean
  /** 在开关旁显示文字标签 */
  showLabel?: boolean
}

export function Switch({ checked, onChange, label, disabled, showLabel }: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="inline-flex min-h-6 shrink-0 items-center gap-2 text-sm disabled:cursor-not-allowed disabled:opacity-55 max-md:min-h-11"
    >
      <span
        className={cx(
          'relative h-5 w-9 rounded-full border transition-colors duration-150',
          checked ? 'border-transparent bg-(--accent-solid)' : 'border-control bg-subtle',
        )}
      >
        <span
          className={cx(
            'absolute top-[2px] left-[2px] size-3.5 rounded-full transition-transform duration-150',
            checked ? 'translate-x-4 bg-(--on-accent)' : 'bg-ink-2',
          )}
        />
      </span>
      {showLabel && <span>{label}</span>}
    </button>
  )
}

interface SegmentedProps<T extends string> {
  className?: string
  value: T
  options: { value: T; label: ReactNode; title?: string }[]
  onChange: (v: T) => void
  label: string
  disabled?: boolean
  tone?: (v: T) => string
  full?: boolean
}

/** 单选分段控件：方向键切换，符合 radiogroup 约定 */
export function Segmented<T extends string>({ value, options, onChange, label, disabled, tone, full, className }: SegmentedProps<T>) {
  const root = useRef<HTMLDivElement>(null)
  const onKey = (e: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key]
    if (!step || disabled) return
    e.preventDefault()
    const i = (options.findIndex((o) => o.value === value) + step + options.length) % options.length
    onChange(options[i].value)
    root.current?.querySelectorAll<HTMLElement>('[role=radio]')[i]?.focus()
  }
  return (
    <div
      ref={root}
      role="radiogroup"
      aria-label={label}
      onKeyDown={onKey}
      className={cx('inline-flex rounded-control bg-subtle p-0.5', full && 'flex w-full', className)}
    >
      {options.map((o) => {
        const on = o.value === value
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={on}
            tabIndex={on ? 0 : -1}
            title={o.title}
            disabled={disabled}
            onClick={() => !on && onChange(o.value)}
            className={cx(
              'min-h-7 rounded-md px-2.5 text-[13px] whitespace-nowrap transition-colors duration-150 disabled:cursor-not-allowed max-md:min-h-10',
              full && 'flex-1',
              on ? cx('font-medium', tone?.(o.value) ?? 'bg-(--bg-selected) text-ink shadow-xs') : 'text-ink-2 hover:text-ink',
            )}
          >
            {o.label}
          </button>
        )
      })}
    </div>
  )
}

interface TabsProps<T extends string> {
  value: T
  tabs: { value: T; label: ReactNode; invalid?: boolean }[]
  onChange: (v: T) => void
  label: string
  idPrefix: string
  /** 每个标签对应独立的面板，id 为 `${idPrefix}-panel-${value}` */
  separate?: boolean
  /** 桌面宽度不足时换行显示，不横向滚动 */
  wrap?: boolean
}

export function Tabs<T extends string>({ value, tabs, onChange, label, idPrefix, separate, wrap }: TabsProps<T>) {
  const root = useRef<HTMLDivElement>(null)
  const onKey = (e: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    const i = (tabs.findIndex((t) => t.value === value) + step + tabs.length) % tabs.length
    onChange(tabs[i].value)
    root.current?.querySelectorAll<HTMLElement>('[role=tab]')[i]?.focus()
  }
  return (
    <div ref={root} role="tablist" aria-label={label} onKeyDown={onKey} className={cx('flex gap-1 overflow-x-auto border-b border-line', wrap && 'max-md:gap-0.5 md:flex-wrap')}>
      {tabs.map((t) => {
        const on = t.value === value
        return (
          <button
            key={t.value}
            type="button"
            role="tab"
            id={`${idPrefix}-tab-${t.value}`}
            aria-controls={separate ? `${idPrefix}-panel-${t.value}` : `${idPrefix}-panel`}
            aria-selected={on}
            tabIndex={on ? 0 : -1}
            onClick={() => onChange(t.value)}
            className={cx(
              'min-h-11 shrink-0 border-b-2 px-3 text-sm whitespace-nowrap transition-colors duration-150 -outline-offset-2 max-md:min-h-11',
              wrap && 'max-md:grow max-md:px-1 max-md:text-xs',
              on
                ? 'border-accent font-medium text-ink'
                : 'border-transparent text-ink-2 hover:text-ink',
            )}
          >
            {t.label}
            {t.invalid && <span className="ml-1.5 inline-block size-1.5 rounded-full bg-danger align-middle" role="img" aria-label="有内容需要修改" />}
          </button>
        )
      })}
    </div>
  )
}

export type Tone = 'accent' | 'danger' | 'warn' | 'cyber' | 'neutral'
const TONES: Record<Tone, string> = {
  accent: 'bg-accent-soft text-accent-text',
  danger: 'bg-danger-soft text-danger-text',
  warn: 'bg-warn-soft text-warn-text',
  cyber: 'bg-cyber-soft text-cyber-text',
  neutral: 'bg-subtle text-ink-2',
}
/** 供 .tile / .lamp 等以 --tone 取色的样式使用 */
export const tone = (cssVariable: string) => ({ '--tone': `var(${cssVariable})` }) as CSSProperties

export function Badge({ tone = 'neutral', icon: Icon, mono, children }: { tone?: Tone; icon?: LucideIcon; mono?: boolean; children: ReactNode }) {
  return (
    <span className={cx('inline-flex items-center gap-1 rounded-md px-[7px] py-0.5 text-[11.5px] leading-4 font-medium whitespace-nowrap', TONES[tone], mono && 'num')}>
      {Icon && <Icon size={12} aria-hidden />}
      {children}
    </span>
  )
}

interface PanelProps {
  title?: ReactNode
  icon?: LucideIcon
  /** 标题图标颜色的 CSS 变量名，默认为弱化的文字色 */
  color?: string
  actions?: ReactNode
  children: ReactNode
  className?: string
  bodyClass?: string
}

export function Panel({ title, icon: Icon, color = '--text-muted', actions, children, className, bodyClass = 'p-5' }: PanelProps) {
  return (
    <section className={cx('card flex min-w-0 flex-col', className)}>
      {title && (
        <header className="flex min-h-13 flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-line px-5 py-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            {Icon && <Icon size={16} style={{ color: `var(${color})` }} aria-hidden />}
            {title}
          </h2>
          {actions}
        </header>
      )}
      <div className={cx('min-w-0 flex-auto', bodyClass)}>{children}</div>
    </section>
  )
}

export const Skeleton = ({ className, style }: { className?: string; style?: CSSProperties }) => (
  <div className={cx('skeleton', className)} style={style} aria-hidden />
)

export function SkeletonRows({ rows = 5, className = 'h-9' }: { rows?: number; className?: string }) {
  return (
    <div role="status" className="space-y-2">
      <span className="sr-only">加载中</span>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className={className} />
      ))}
    </div>
  )
}

export function Empty({ icon: Icon, title, children, action }: { icon: LucideIcon; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-1 px-4 py-10 text-center">
      <span className="tile mb-2 size-11!" style={tone('--text-muted')}>
        <Icon size={20} aria-hidden />
      </span>
      <p className="font-medium">{title}</p>
      {children && <p className="max-w-sm text-[13px] text-ink-2">{children}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div role="alert" className="flex h-full flex-col items-center justify-center gap-1 px-4 py-10 text-center">
      <CircleAlert size={24} className="mb-1 text-danger-text" aria-hidden />
      <p className="font-medium">加载失败</p>
      <p className="max-w-sm text-[13px] text-ink-2">{message}</p>
      <Button className="mt-3" icon={RotateCw} onClick={onRetry}>
        重新加载
      </Button>
    </div>
  )
}

interface AsyncProps<T> {
  q: { data: T | undefined; error: string | null; reload: () => void }
  skeleton?: ReactNode
  children: (data: T) => ReactNode
}

/** 统一处理加载、失败与刷新失败（保留旧数据并提示） */
export function Async<T>({ q, skeleton, children }: AsyncProps<T>) {
  if (q.data === undefined) return q.error ? <ErrorState message={q.error} onRetry={q.reload} /> : (skeleton ?? <SkeletonRows />)
  return (
    <>
      {q.error && (
        <div role="alert" className="mb-3 flex flex-wrap items-center gap-2 rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
          <CircleAlert size={14} aria-hidden />
          <span className="flex-1">刷新失败，当前显示的是旧数据。{q.error}</span>
          <Button small variant="ghost" onClick={q.reload}>
            重试
          </Button>
        </div>
      )}
      {children(q.data)}
    </>
  )
}

export function Pagination({ page, size, total, onPage }: { page: number; size: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size))
  return (
    <nav aria-label="分页" className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-5 py-2.5 text-[13px] text-ink-2">
      <span>
        共 <span className="num text-ink">{int(total)}</span> 条
      </span>
      <span className="flex items-center gap-1">
        <IconButton label="上一页" icon={ChevronLeft} disabled={page <= 1} onClick={() => onPage(page - 1)} />
        <span className="num px-1">
          {page} / {pages}
        </span>
        <IconButton label="下一页" icon={ChevronRight} disabled={page >= pages} onClick={() => onPage(page + 1)} />
      </span>
    </nav>
  )
}

/** 水平占比条，宽度按最大值归一 */
export function Bar({ ratio, color }: { ratio: number; color: string }) {
  return (
    <span className="block h-1 overflow-hidden rounded-full bg-subtle" aria-hidden>
      <span
        className="block h-full rounded-full transition-[width] duration-500"
        style={{ width: `${Math.min(100, Math.max(0, ratio * 100))}%`, background: `var(${color})` }}
      />
    </span>
  )
}
