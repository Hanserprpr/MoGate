import type { PageTheme } from './types'
import { preview, visitorPage } from './visitorpage'

export function renderPowPage(difficulty: number, done: boolean, pageTheme: PageTheme = 'safeline', siteName = 'demo.mogate.local'): string {
  return preview(visitorPage('pow', pageTheme, {
    Badge: `SECURITY CHECK · SHA-256 ${difficulty}-BIT`,
    Site: siteName,
    Title: done ? '验证成功' : '正在验证您的浏览器安全性',
    Subtitle: done ? '即将进入网站。' : '此过程完全自动，验证通过后将自动跳转至您访问的页面，无需任何操作。',
    State: done ? '浏览器已通过安全校验' : '浏览器正在自动完成安全校验',
    Progress: done ? '1' : '0.68',
    Percent: done ? '100' : '68',
    Count: `${(2 ** difficulty).toLocaleString()} HASHES`,
    Rate: '— H/s',
    EventID: 'evt-preview-sample',
  }))
}
