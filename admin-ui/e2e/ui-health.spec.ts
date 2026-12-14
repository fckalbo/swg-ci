import { test, expect } from '@playwright/test'
import { ensureLoggedIn } from './ui-fixtures'

test.describe('Health workspace', () => {
  test.beforeEach(async ({ page }) => {
    await ensureLoggedIn(page)
    await page.goto('/health')
  })

  test('StatusCard lanes, Grafana embeds, and theme toggle stay clean', async ({ page }) => {
    await expect(page.getByRole('heading', { name: 'Health', level: 1 })).toBeVisible({ timeout: 20_000 })

    await page.getByRole('tab', { name: 'Service status' }).click()
    await expect(page.getByText('Working').first()).toBeVisible({ timeout: 25_000 })

    const jobsTab = page.getByRole('tab', { name: 'Background jobs & charts' })
    await expect(jobsTab).toBeVisible()
    await jobsTab.click({ force: true })
    await expect(page.getByText('Background jobs & data stores')).toBeVisible()

    const statusCards = page.locator('section').filter({ hasText: 'Background jobs & data stores' }).locator('> div.grid > div')
    await expect(statusCards.first()).toBeVisible({ timeout: 20_000 })

    await expect(page.getByText('Live chart (Grafana)')).toBeVisible()
    const grafanaFrame = page.locator(
      'iframe[title="AI-SWG Overview"], iframe[title="AI Performance"], iframe[title="Infrastructure"], iframe[title="HA Status"]',
    )
    await expect(grafanaFrame.first()).toBeVisible({ timeout: 20_000 })
    const frameBox = await grafanaFrame.first().boundingBox()
    expect(frameBox?.width ?? 0).toBeGreaterThan(200)
    expect(frameBox?.height ?? 0).toBeGreaterThan(200)

    const themeButton = page.getByRole('button', { name: /Theme/i })
    for (let i = 0; i < 3; i += 1) {
      await themeButton.click()
      await page.waitForTimeout(400)
      const overflow = await page.evaluate(() => {
        const doc = document.documentElement
        return doc.scrollWidth > doc.clientWidth + 2
      })
      expect(overflow).toBe(false)
      await expect(grafanaFrame.first()).toBeVisible()
    }
  })
})
