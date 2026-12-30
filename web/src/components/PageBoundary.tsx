import { Component, lazy, type ComponentType, type ReactNode } from 'react'
import { recoverPage } from '../lib/recoverPage'
import { ErrorState } from './ui'

class PageLoadError extends Error {}

// 只对动态导入失败尝试自动恢复，页面自身的渲染错误留在内容区。
export function lazyPage(load: () => Promise<{ default: ComponentType }>) {
  return lazy(async () => {
    try {
      return await load()
    } catch (cause) {
      throw new PageLoadError('页面资源加载失败', { cause })
    }
  })
}

export class PageBoundary extends Component<{ children: ReactNode }> {
  state = { failed: false }
  private recovery?: AbortController

  static getDerivedStateFromError() {
    return { failed: true }
  }

  componentDidCatch(error: unknown) {
    if (error instanceof PageLoadError) {
      this.recovery = new AbortController()
      void recoverPage(this.recovery.signal)
    }
  }

  componentWillUnmount() {
    this.recovery?.abort()
  }

  render() {
    if (this.state.failed) {
      return <ErrorState message="当前页面暂时无法显示。请重新加载，或通过导航打开其他页面。" onRetry={() => window.location.reload()} />
    }
    return this.props.children
  }
}
