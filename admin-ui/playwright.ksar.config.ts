import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { defineConfig, devices } from '@playwright/test'

const uiBase = (process.env.E2E_KSAR_URL || 'http://127.0.0.1:4174').replace(/\/$/, '')

function chromeExecutable() {
  if (process.env.PLAYWRIGHT_CHROME_PATH) return process.env.PLAYWRIGHT_CHROME_PATH
  const cached = join(homedir(), '.cache/ms-playwright/chromium-1223/chrome-linux64/chrome')
  return existsSync(cached) ? cached : undefined
}

const executablePath = chromeExecutable()

export default defineConfig({
  testDir: './e2e',
  testMatch: '**/ksar-smoke.spec.ts',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: process.env.CI ? 2 : 3,
  reporter: [['list']],
  timeout: 45_000,
  expect: { timeout: 12_000 },
  use: {
    ...devices['Desktop Chrome'],
    baseURL: uiBase,
    viewport: { width: 1440, height: 900 },
    trace: 'on-first-retry',
    ...(executablePath ? { launchOptions: { executablePath } } : {}),
  },
  webServer: {
    command: 'npm run build && npm run preview -- --port 4174 --host 127.0.0.1',
    url: uiBase,
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
    env: {
      ...process.env,
      VITE_SIDECAR_PROXY_TARGET: 'http://127.0.0.1:9',
    },
  },
})
