import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// base './' keeps every asset URL relative, so the same build works at
// http://nas:8080/ and behind a proxy prefix such as https://example.com/waystation/.
export default defineConfig({
  base: './',
  plugins: [react()],
  build: { outDir: '../dist', emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 700 },
  server: { proxy: { '/api': 'http://127.0.0.1:8080', '/dav': 'http://127.0.0.1:8080', '/ca.crt': 'http://127.0.0.1:8080' } },
});
