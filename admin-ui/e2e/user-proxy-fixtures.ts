import { test as base, firefox, type BrowserContext } from '@playwright/test'
import { firefoxUserPrefs, prepareFirefoxPilotProfile } from './user-proxy-env'

/**
 * Firefox user-proxy runs in launchPersistentContext so certutil-imported pilot CA
 * survives across tests. Chromium projects use the default Playwright page fixture.
 */
export const test = base.extend<{}, { firefoxPilotContext: BrowserContext }>({
  firefoxPilotContext: [
    async ({}, use, testInfo) => {
      if (!testInfo.project.name.startsWith('user-proxy-firefox')) {
        await use(undefined as unknown as BrowserContext)
        return
      }
      const ctx = await firefox.launchPersistentContext(prepareFirefoxPilotProfile(), {
        ignoreHTTPSErrors: false,
        viewport: { width: 1440, height: 900 },
        firefoxUserPrefs: firefoxUserPrefs(),
      })
      await use(ctx)
      await ctx.close()
    },
    { scope: 'worker' },
  ],

  page: async ({ page, firefoxPilotContext }, use, testInfo) => {
    if (testInfo.project.name.startsWith('user-proxy-firefox')) {
      const fxPage = firefoxPilotContext.pages()[0] ?? (await firefoxPilotContext.newPage())
      await use(fxPage)
      return
    }
    await use(page)
  },
})

export { expect } from '@playwright/test'
