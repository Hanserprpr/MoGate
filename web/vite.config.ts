import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const backend = process.env.MOGATE_API ?? process.env.AEGIS_API ?? 'http://127.0.0.1:9443'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    fs: { allow: ['.', '../internal/visitor/assets'] },
    proxy: {
      '/api': {
        target: backend,
        changeOrigin: true,
        // SSE 是长连接：关闭超时，并禁止压缩，否则事件会被缓冲后才送达
        timeout: 0,
        proxyTimeout: 0,
        configure: (proxy) => {
          proxy.on('proxyReq', (proxyReq, req) => {
            if (req.url?.includes('/events/stream')) proxyReq.setHeader('Accept-Encoding', 'identity')
          })
          proxy.on('proxyRes', (proxyRes) => {
            if (proxyRes.headers['content-type']?.includes('text/event-stream')) {
              proxyRes.headers['cache-control'] = 'no-cache, no-transform'
              proxyRes.headers['x-accel-buffering'] = 'no'
            }
          })
        },
      },
    },
  },
  build: {
    outDir: 'dist',
    chunkSizeWarningLimit: 700,
  },
})
