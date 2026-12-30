import { useCallback, useEffect, useRef, useState } from 'react'
import { api, errorText } from './api'
import { focusInvalid, type Errors } from './form'
import { readWithRetry } from './readWithRetry'
import { clearErrors, toast } from './toast'

interface QueryState<T> {
  path: string | null
  data: T | undefined
  error: string | null
  loading: boolean
}

/** 读取接口数据。path 变化时保留旧数据直到新数据返回，避免布局跳动；path 为 null 时不请求。 */
export function useQuery<T>(path: string | null, opts: { interval?: number; initialData?: T; resetOnChange?: boolean; retryOnTimeoutMs?: number } = {}) {
  const [state, setState] = useState<QueryState<T>>({ path, data: opts.initialData, error: null, loading: path !== null })
  const controller = useRef<AbortController | null>(null)

  const reload = useCallback(async () => {
    if (path === null) return
    controller.current?.abort()
    const ctl = new AbortController()
    controller.current = ctl
    setState((s) => (opts.resetOnChange && s.path !== path
      ? { path, data: undefined, error: null, loading: true }
      : { ...s, path, error: opts.retryOnTimeoutMs && s.data === undefined ? null : s.error, loading: true }))
    try {
      const data = opts.retryOnTimeoutMs
        ? await readWithRetry(signal => api.get<T>(path, signal), ctl.signal, opts.retryOnTimeoutMs)
        : await api.get<T>(path, ctl.signal)
      if (!ctl.signal.aborted) setState({ path, data, error: null, loading: false })
    } catch (e) {
      if (!ctl.signal.aborted) setState((s) => ({ ...s, error: errorText(e), loading: false }))
    }
  }, [path, opts.resetOnChange, opts.retryOnTimeoutMs])

  useEffect(() => {
    void reload()
    return () => controller.current?.abort()
  }, [reload])

  const { interval } = opts
  useEffect(() => {
    if (!interval) return
    const id = setInterval(() => {
      if (document.visibilityState === 'visible') void reload()
    }, interval)
    return () => clearInterval(id)
  }, [interval, reload])

  const setData = useCallback((fn: (prev: T) => T) => {
    // 本地更新优先于仍在途中的旧请求
    controller.current?.abort()
    setState((s) => (s.data === undefined ? s : { ...s, data: fn(s.data), loading: false }))
  }, [])

  // Scope changes must not render the previous node or time window for even one frame.
  if (opts.resetOnChange && state.path !== path) return { data: undefined, error: null, loading: true, reload, setData }
  return { data: state.data, error: state.error, loading: state.loading, reload, setData }
}

/** 执行一次写操作：防重复提交，成功与失败都给出提示。返回是否成功。 */
export function useAction() {
  const [pending, setPending] = useState<string | null>(null)
  const busy = useRef(false)

  const run = useCallback(async <T,>(key: string, fn: () => Promise<T>, success?: string | ((r: T) => string)) => {
    if (busy.current) return false
    busy.current = true
    setPending(key)
    clearErrors()
    try {
      const r = await fn()
      if (success) toast.ok(typeof success === 'function' ? success(r) : success)
      return true
    } catch (e) {
      toast.error(errorText(e))
      return false
    } finally {
      busy.current = false
      setPending(null)
    }
  }, [])

  return { pending, run }
}

/** 表单状态：提交后才校验并聚焦首个错误，之后随输入复查，改对即消除 */
export function useForm<T extends object>(initial: T, validate: (f: T) => Errors) {
  const [base, setBase] = useState(initial)
  const [f, setF] = useState(initial)
  const [submitted, setSubmitted] = useState(false)
  const ref = useRef<HTMLFormElement>(null)
  const { pending, run } = useAction()

  const submit = async (save: (f: T) => Promise<unknown>, success: string) => {
    setSubmitted(true)
    if (Object.keys(validate(f)).length) {
      focusInvalid(ref.current)
      return false
    }
    if (!(await run('save', () => save(f), success))) return false
    setBase(f)
    setSubmitted(false)
    return true
  }

  return {
    f,
    set: (patch: Partial<T>) => setF((prev) => ({ ...prev, ...patch })),
    /** 放弃修改，或以新值作为未修改状态 */
    reset: (next: T = base) => {
      setBase(next)
      setF(next)
      setSubmitted(false)
    },
    errors: submitted ? validate(f) : ({} as Errors),
    dirty: JSON.stringify(f) !== JSON.stringify(base),
    pending: !!pending,
    submit,
    ref,
  }
}

export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms)
    return () => clearTimeout(id)
  }, [value, ms])
  return v
}

export function useMediaQuery(query: string): boolean {
  const [match, setMatch] = useState(() => matchMedia(query).matches)
  useEffect(() => {
    const m = matchMedia(query)
    const on = () => setMatch(m.matches)
    on()
    m.addEventListener('change', on)
    return () => m.removeEventListener('change', on)
  }, [query])
  return match
}

/** 每 ms 毫秒触发一次重渲染，用于倒计时与相对时间 */
export function useNow(ms: number): number {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), ms)
    return () => clearInterval(id)
  }, [ms])
  return now
}
