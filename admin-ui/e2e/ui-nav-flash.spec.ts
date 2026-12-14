import { test, expect } from '@playwright/test'
import { ensureLoggedIn } from './ui-fixtures'

/** Sidebar hops that use lazy-loaded route chunks (FA-019). */
const NAV_HOPS: { link: string; heading: string }[] = [
  { link: 'Traffic', heading: 'Traffic decisions' },
  { link: 'Policies', heading: 'Policy manager' },
  { link: 'Health', heading: 'Health' },
  { link: 'Dashboard', heading: 'Dashboard' },
]

test.describe('Client nav no blank flash (FA-019)', () => {
  test.beforeEach(async ({ page }) => {
    await ensureLoggedIn(page)
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible({
      timeout: 20_000,
    })
  })

  test('sidebar clicks keep non-empty body during lazy route loads', async ({ page }) => {
    for (const hop of NAV_HOPS) {
      const lenBefore = (await page.locator('body').innerText()).trim().length
      expect(lenBefore).toBeGreaterThan(0)

      await page.getByRole('link', { name: hop.link }).click()

      await expect
        .poll(async () => (await page.locator('body').innerText()).trim().length, {
          timeout: 5000,
        })
        .toBeGreaterThan(0)

      await expect(page.getByRole('heading', { name: hop.heading, level: 1 })).toBeVisible({
        timeout: 20_000,
      })
    }
  })
})
