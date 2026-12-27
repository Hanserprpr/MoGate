import { readStored } from './storage'
import { createStore } from './store'

export type Theme = 'dark' | 'light'
const KEY = 'mogate.theme'

export const themeStore = createStore<Theme>((readStored(KEY) ?? document.documentElement.dataset.theme) === 'light' ? 'light' : 'dark')

export function toggleTheme() {
  const next: Theme = themeStore.get() === 'dark' ? 'light' : 'dark'
  document.documentElement.dataset.theme = next
  localStorage.setItem(KEY, next)
  themeStore.set(next)
}

export const useTheme = () => themeStore.use((t) => t)

/** 读取当前主题下的 CSS 变量，供画布类组件使用 */
export const cssVar = (name: string) => getComputedStyle(document.documentElement).getPropertyValue(name).trim()
