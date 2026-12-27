import { toast } from './toast'

export async function copyText(text: string, what: string) {
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(text)
    } else {
      // 控制台常以 http://内网IP 访问，此时没有 clipboard API
      const el = document.createElement('textarea')
      el.value = text
      el.style.position = 'fixed'
      el.style.opacity = '0'
      const host = [...document.querySelectorAll('dialog[open]')].at(-1) ?? document.body
      host.append(el)
      el.select()
      const ok = document.execCommand('copy')
      el.remove()
      if (!ok) throw new Error()
    }
    toast.ok(`已复制${what}`)
  } catch {
    toast.error('浏览器拒绝了复制，请手动选择文本复制')
  }
}
