import { defineConfig, devices } from '@playwright/test'
import { userProxyContextUse } from './e2e/user-proxy-env'

const sidecarBase = (process.env.E2E_SIDECAR_URL || 'http://127.0.0.1:8010').replace(/\/$/, '')
const uiBase = (process.env.E2E_UI_URL || 'http://127.0.0.1:4173').replace(/\/$/, '')
const devBase = (process.env.E2E_DEV_URL || 'http://127.0.0.1:5173').replace(/\/$/, '')
const skipPreviewServer = process.env.E2E_DEV_JOURNEY === '1'
const includeUserProxy = process.env.E2E_USER_PROXY === '1'
const includeWebkit = process.env.E2E_WEBKIT === '1'

export default defineConfig({
  testDir: './e2e',
  globalSetup: './e2e/global-setup.ts',
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: [['list']],
  timeout: 60_000,
  use: {
    trace: 'on-first-retry',
  },
  projects: [
    {
      name: 'api-rbac',
      testMatch: '**/rbac-api.spec.ts',
      use: {
        baseURL: sidecarBase,
      },
    },
    {
      name: 'ui-browser',
      testMatch: ['**/capture-client-guide-screenshots.spec.ts', '**/ui-dashboard.spec.ts', '**/ui-health.spec.ts', '**/ui-traffic.spec.ts', '**/ui-route-matrix.spec.ts', '**/ui-nav-flash.spec.ts'],
      retries: 1,
      use: {
        ...devices['Desktop Chrome'],
        baseURL: uiBase,
        viewport: { width: 1440, height: 900 },
      },
    },
    {
      name: 'ui-v2-premium',
      testMatch: '**/ui-v2-premium.spec.ts',
      timeout: 120_000,
      use: {
        ...devices['Desktop Chrome'],
        baseURL: devBase,
        viewport: { width: 1440, height: 900 },
      },
    },
    {
      name: 'ui-dev-journey',
      testMatch: '**/ui-admin-user-journey.spec.ts',
      timeout: 240_000,
      use: {
        ...devices['Desktop Chrome'],
        baseURL: devBase,
        viewport: { width: 1440, height: 900 },
      },
    },
    {
      name: 'ui-console-audit',
      testMatch: '**/ui-console-audit.spec.ts',
      timeout: 120_000,
      use: {
        ...devices['Desktop Chrome'],
        baseURL: devBase,
        viewport: { width: 1440, height: 900 },
      },
    },
    ...(includeUserProxy
      ? [
          {
            name: 'user-proxy-chromium',
            testMatch: '**/user-proxy-live.spec.ts',
            timeout: 90_000,
            use: {
              ...devices['Desktop Chrome'],
              ...userProxyContextUse('chromium'),
            },
          },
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
                  timeout: 90_000,
                  use: {
                    ...devices['Desktop Safari'],
                    ...userProxyContextUse('webkit'),
                  },
                },
              ]
            : []),
        ]
      : []),
  ],
  ...(skipPreviewServer
    ? {}
    : {
        webServer: {
          command: `npm run preview -- --port 4173 --host 127.0.0.1`,
          url: uiBase,
          reuseExistingServer: !process.env.CI,
          timeout: 120_000,
          env: {
            ...process.env,
            VITE_SIDECAR_PROXY_TARGET: sidecarBase,
          },
        },
      }),
})
