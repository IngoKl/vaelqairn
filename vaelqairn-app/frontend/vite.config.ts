/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { thirdPartyLicenses } from './third-party-licenses.ts'

// Dev: `npm run dev` on :5173 proxies /api to the Python backend (default :8321).
// Point it at another backend with VAELQAIRN_API, e.g. VAELQAIRN_API=http://127.0.0.1:8399 npm run dev.
// Build: output goes into the Python package so `uv run vaelqairn` serves it, with
// THIRD_PARTY_LICENSES.txt listing the licenses of the npm packages in the bundle.
const apiTarget = process.env.VAELQAIRN_API || 'http://127.0.0.1:8321'

export default defineConfig({
  plugins: [react(), tailwindcss(), thirdPartyLicenses(['tailwindcss'])],
  server: {
    port: 5173,
    // The docs reader bundles the Markdown and diagrams under ../docs, the practice targets ../examples.
    fs: { allow: ['..'] },
    proxy: { '/api': { target: apiTarget } },
  },
  build: {
    outDir: '../src/vaelqairn/static',
    emptyOutDir: true,
    chunkSizeWarningLimit: 2000,
  },
  // Vitest reads this file too; its default `node` environment suits the pure-logic tests. The first test of a
  // file that renders pages loads much of the app, which can take longer than Vitest's 5 s on a busy machine.
  test: { testTimeout: 20_000 },
})
