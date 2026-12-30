import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { securityHeaders } from './securityPolicy.js'

export default defineConfig({
  plugins: [react(), securityHeaders()],
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8000'
    }
  }
})
