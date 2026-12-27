import layout from '../../../internal/visitor/assets/page.html?raw'
import css from '../../../internal/visitor/assets/page.css?raw'
import block from '../../../internal/visitor/assets/block.html?raw'
import maintenance from '../../../internal/visitor/assets/maintenance.html?raw'
import waiting from '../../../internal/visitor/assets/waiting.html?raw'
import pow from '../../../internal/visitor/assets/pow.html?raw'
import type { PageTheme } from './types'

const widgets = { block, maintenance, waiting, pow }

export const escapeHtml = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&#34;', "'": '&#39;' })[c]!)

const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`
export const preview = (page: string) => page.replace(/^(\s*<!doctype[^>]*>)?/i, (doctype) => doctype + csp)

// The shared fragments contain only simple text fields. Keep scripts out of
// srcDoc and replace data in a single pass so field values stay literal.
export function visitorPage(kind: keyof typeof widgets, theme: PageTheme, fields: Record<string, string>): string {
  const values: Record<string, string> = { ...fields, PageTheme: theme, Nonce: '' }
  return layout
    .replace('/*styles*/', () => css)
    .replace('PAGE_KIND', kind)
    .replace('<!--widget-->', () => widgets[kind])
    .replace('<!--script-->', '')
    .replace(/\{\{\.(\w+)\}\}/g, (_, key: string) => escapeHtml(values[key]))
}
