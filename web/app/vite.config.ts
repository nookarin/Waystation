import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// base './' keeps every asset URL relative, so the same build works at
// http://nas:8080/ and behind a proxy prefix such as https://example.com/waystation/.
export default defineConfig({
  base: './',
  plugins: [react()],
  // Playwright specs in e2e/ are run by `npm run test:e2e`, not by Vitest.
  test: { exclude: ['e2e/**', 'node_modules/**'] },
  build: { outDir: '../dist', emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 700 },
  server: { proxy: { '/api': 'http://127.0.0.1:8080', '/dav': 'http://127.0.0.1:8080', '/ca.crt': 'http://127.0.0.1:8080' } },
});
