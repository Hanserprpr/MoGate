export type Errors = Record<string, string>

/** 去掉没有错误的字段 */
export const collect = (checks: Record<string, string | false | null | undefined>): Errors =>
  Object.fromEntries(Object.entries(checks).filter((e): e is [string, string] => !!e[1]))

/** 校验失败后聚焦第一个出错的字段；等待 React 写入 aria-invalid 后执行 */
export function focusInvalid(root: HTMLElement | null) {
  requestAnimationFrame(() => root?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus())
}

export const inRange = (n: number, min: number, max: number) => Number.isInteger(n) && n >= min && n <= max

export function validIpCidr(v: string, needPrefix = false): boolean {
  const [ip, prefix, extra] = v.split('/')
  if (extra !== undefined || (needPrefix && prefix === undefined)) return false
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split('.').every((n) => +n <= 255 && String(+n) === n)
  let v6 = false
  if (!v4 && ip.includes(':') && /^[0-9a-f:.]+$/i.test(ip)) {
    try {
      v6 = !!new URL(`http://[${ip}]/`)
    } catch {
      v6 = false
    }
  }
  return (v4 || v6) && (prefix === undefined || (/^\d{1,3}$/.test(prefix) && +prefix <= (v4 ? 32 : 128)))
}

export function validHttpUrl(v: string): boolean {
  try {
    const u = new URL(v)
    return (u.protocol === 'http:' || u.protocol === 'https:') && !!u.hostname
  } catch {
    return false
  }
}
