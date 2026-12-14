import { defineConfig, devices } from '@playwright/test'
import {
  discoverChromiumFamilyBrowsers,
  userProxyContextUse,
  type ChromiumFamilyBrowser,
} from './e2e/user-proxy-env'

const includeWebkit = process.env.E2E_WEBKIT === '1'
const includeChromiumFamily = process.env.E2E_CHROMIUM_FAMILY === '1'

function chromiumFamilyProjects() {
  const browsers = includeChromiumFamily
    ? discoverChromiumFamilyBrowsers()
    : (['chromium'] as ChromiumFamilyBrowser[])
  return browsers.map((browser) => ({
    name: `user-proxy-${browser}`,
    testMatch: '**/user-proxy-live.spec.ts',
    use: {
      ...devices['Desktop Chrome'],
      ...userProxyContextUse(browser),
    },
  }))
}

export default defineConfig({
  testDir: './e2e',
  timeout: 90_000,
  workers: 1,
  fullyParallel: false,
  reporter: [['list']],
  projects: [
    ...chromiumFamilyProjects(),
    {
      name: 'user-proxy-firefox',
      testMatch: '**/user-proxy-live.spec.ts',
      timeout: 120_000,
      use: {
        ...devices['Desktop Firefox'],
        ...userProxyContextUse('firefox'),
      },
    },
    ...(includeWebkit
      ? [
          {
            name: 'user-proxy-webkit',
            testMatch: '**/user-proxy-live.spec.ts',
            use: {
              ...devices['Desktop Safari'],
              ...userProxyContextUse('webkit'),
            },
          },
        ]
      : []),
  ],
})
