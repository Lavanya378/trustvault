import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
// Proxy /api to the Express server so the browser sees ONE origin (localhost:5173).
// This lets the secure viewer iframe and cookies work without cross-origin blocking.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': { target: 'http://localhost:4000', changeOrigin: false } } }
});
