import type { PageTheme, Settings } from './types'
import { escapeHtml, preview, visitorPage } from './visitorpage'

const SAMPLE_REQUEST_ID = 'evt-9f3a81c4-b2d7-41e5-a890-2d35d4cbd1a7'
const DEFAULT_TITLE = '访问已被 墨关 MoGate 拦截'
const DEFAULT_SUBTITLE = '如有疑问，请向站点管理员提供下方请求编号。'

// Custom HTML supports only the existing title, subtitle and ID variables.
export function defaultBlockPage(pageTheme: PageTheme, site = '墨关 MoGate') {
  return visitorPage('block', pageTheme, {
    Badge: 'HTTP 403 · ACCESS DENIED',
    Title: '{{title}}',
    Subtitle: '{{subtitle}}',
    EventID: '{{request_id}}',
    Site: site,
  })
}

export function renderBlockPage(
  s: Pick<Settings, 'block_page_title' | 'block_page_subtitle' | 'block_page_html'>,
  pageTheme: PageTheme = 'safeline',
): string {
  const values: Record<string, string> = {
    '{{title}}': escapeHtml(s.block_page_title || DEFAULT_TITLE),
    '{{subtitle}}': escapeHtml(s.block_page_subtitle || DEFAULT_SUBTITLE),
  }
  const page = (s.block_page_html || defaultBlockPage(pageTheme, 'demo.mogate.local')).replace(
    /\{\{(title|subtitle|request_id|event_id|\.RequestID|\.EventID)\}\}/g,
    (m) => values[m] ?? SAMPLE_REQUEST_ID,
  )
  return preview(page.includes(SAMPLE_REQUEST_ID) ? page : `${page}<p>Request ID: <code>${SAMPLE_REQUEST_ID}</code></p>`)
}
