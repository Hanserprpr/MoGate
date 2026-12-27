import { DEFAULT_WAITING_ROOM } from './site'
import type { PageTheme, WaitingRoomConfig } from './types'
import { preview, visitorPage } from './visitorpage'

export function renderWaitingPage(
  c: Pick<WaitingRoomConfig, 'custom_title' | 'custom_subtitle'>,
  pageTheme: PageTheme = 'safeline',
  siteName = 'demo.mogate.local',
): string {
  return preview(visitorPage('waiting', pageTheme, {
    Badge: 'WAITING ROOM · 自动排队中',
    Site: siteName,
    Title: c.custom_title || DEFAULT_WAITING_ROOM.custom_title,
    Subtitle: c.custom_subtitle || DEFAULT_WAITING_ROOM.custom_subtitle,
    Ahead: '前方还有 12 人',
    ETA: '预计等待 18 秒',
  }))
}
