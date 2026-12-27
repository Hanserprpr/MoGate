import { cx } from './ui'

export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 40 44" fill="currentColor" className="shrink-0 text-accent-text" aria-hidden>
      <path d="M2 2h8v6h6V2h8v6h6V2h8v23L27 35V24l3-3v-6H10v6l3 3v11L2 25Z" />
      <path d="M16 19h8v19l-4 4-4-4Z" />
    </svg>
  )
}

export function Brand({ className }: { className?: string }) {
  return (
    <span className={cx('flex items-center gap-2.5', className)}>
      <Logo size={26} />
      <span className="text-base font-bold tracking-wide">墨关</span>
      <span className="rounded border border-line bg-subtle px-1.5 text-[11px] leading-4 font-medium text-ink-2">MoGate</span>
    </span>
  )
}
