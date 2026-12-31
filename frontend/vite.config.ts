import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'node:path'

const API = process.env.NDR_API_URL ?? 'http://localhost:8788' // backend base URL for the dev proxy

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { '@': path.resolve(import.meta.dirname, 'src') } },
  server: { port: 5174, proxy: { '/api': API } },
  build: { chunkSizeWarningLimit: 1200, rollupOptions: { output: { manualChunks: { echarts: ['echarts/core', 'echarts/charts', 'echarts/components', 'echarts/renderers'] } } } },
})
