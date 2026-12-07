import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'      // keep the line your template generated
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    strictPort: true,                         // NEW: fail instead of silently using another port
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        ws: true,
      },
    },
  },
  test: {                                     // NEW
    environment: 'jsdom',
    setupFiles: './src/test/setup.ts',
  },
})