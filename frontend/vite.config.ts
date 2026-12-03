import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'      // keep the line your template generated
import tailwindcss from '@tailwindcss/vite'   // NEW

export default defineConfig({
  plugins: [react(), tailwindcss()],          // tailwindcss() added
  server: {                                   // NEW block
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        ws: true,
      },
    },
  },
})