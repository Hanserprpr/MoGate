import { DEFAULT_MAINTENANCE } from './site'
import type { MaintenanceConfig, PageTheme } from './types'
import { preview, visitorPage } from './visitorpage'

export function renderMaintenancePage(
  c: Pick<MaintenanceConfig, 'title' | 'subtitle' | 'estimated_time'>,
  siteName: string,
  pageTheme: PageTheme = 'safeline',
): string {
  return preview(visitorPage('maintenance', pageTheme, {
    Badge: 'HTTP 503 · MAINTENANCE',
    Site: siteName.trim() || '站点名称',
    Title: c.title.trim() || DEFAULT_MAINTENANCE.title,
    Subtitle: c.subtitle.trim() || DEFAULT_MAINTENANCE.subtitle,
    EstimatedTime: c.estimated_time.trim() || DEFAULT_MAINTENANCE.estimated_time,
  }))
}
