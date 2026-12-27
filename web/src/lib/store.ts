import { useSyncExternalStore } from 'react'

export interface Store<T> {
  get: () => T
  set: (next: T | ((prev: T) => T)) => void
  use: <S>(selector: (s: T) => S) => S
}

/** 极简外部状态。selector 必须返回稳定引用（直接取字段即可）。 */
export function createStore<T>(initial: T): Store<T> {
  let state = initial
  const subs = new Set<() => void>()
  const subscribe = (fn: () => void) => {
    subs.add(fn)
    return () => {
      subs.delete(fn)
    }
  }
  return {
    get: () => state,
    set: (next) => {
      state = typeof next === 'function' ? (next as (p: T) => T)(state) : next
      subs.forEach((fn) => fn())
    },
    use: (selector) => useSyncExternalStore(subscribe, () => selector(state)),
  }
}
