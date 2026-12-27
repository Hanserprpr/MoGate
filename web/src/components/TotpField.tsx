import type { Ref } from 'react'
import { Field } from './ui'

export function TotpField({ value, onValue, error, inputRef }: { value: string; onValue: (code: string) => void; error?: string; inputRef?: Ref<HTMLInputElement> }) {
  return (
    <Field label="6 位动态验证码" required error={error}>
      <input
        ref={inputRef}
        className="input num text-center text-xl! tracking-[0.35em]"
        inputMode="numeric"
        autoComplete="one-time-code"
        autoFocus
        pattern="[0-9]{6}"
        value={value}
        onChange={(e) => onValue(e.target.value.replace(/\D/g, '').slice(0, 6))}
      />
    </Field>
  )
}
