const legacyKey = (key: string) => key.replace(/^mogate\./, 'aegis.')

/** 旧会话首次读取时迁移；新旧值同时存在时以新值为准。 */
export function readStored(key: string) {
  const current = localStorage.getItem(key)
  if (current !== null) return current
  const old = legacyKey(key)
  const value = localStorage.getItem(old)
  if (value !== null) {
    try {
      localStorage.setItem(key, value)
      localStorage.removeItem(old)
    } catch {
      // 存储空间不足时仍能使用原会话。
    }
  }
  return value
}

export function removeStored(key: string) {
  localStorage.removeItem(key)
  localStorage.removeItem(legacyKey(key))
}
