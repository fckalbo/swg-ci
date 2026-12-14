import { defineConfig, devices } from '@playwright/test'

const devBase = (process.env.E2E_DEV_URL || 'http://127.0.0.1:5173').replace(/\/$/, '')

export default defineConfig({
  testDir: './e2e',
  timeout: 300_000,
  workers: 1,
  reporter: [['list']],
  use: {
    ...devices['Desktop Chrome'],
    baseURL: devBase,
    viewport: { width: 1440, height: 900 },
    launchOptions: { slowMo: 350 },
  },
  projects: [{ name: 'interactive', testMatch: '**/ui-interactive-audit.spec.ts' }],
})
