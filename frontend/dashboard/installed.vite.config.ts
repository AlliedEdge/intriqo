import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  root: path.resolve(__dirname, 'installed'),
  publicDir: false,
  plugins: [react()],
  define: { 'import.meta.env.VITE_API_BASE_URL': JSON.stringify('/api/v1') },
  resolve: {
    alias: [
      { find: '@/app/providers/AuthProvider', replacement: path.resolve(__dirname, 'installed/AuthProvider.tsx') },
      { find: /^@\/api$/, replacement: path.resolve(__dirname, 'installed/api.ts') },
      { find: '@', replacement: path.resolve(__dirname, 'src') },
    ],
  },
  build: { outDir: 'dist' },
})
