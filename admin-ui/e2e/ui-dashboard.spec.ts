import { test, expect } from '@playwright/test'
import { ensureLoggedIn } from './ui-fixtures'

test.describe('Dashboard telemetry', () => {
  test.beforeEach(async ({ page }) => {
    await ensureLoggedIn(page)
    await page.goto('/')
  })

  test('loads live metrics without NaN or empty-state leaks', async ({ page }) => {
    await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible()

    await expect(page.getByText('Key metrics')).toBeVisible({ timeout: 20_000 })
    await expect(page.getByText('Total Requests', { exact: true })).toBeVisible()
    await expect(page.getByText('Block Rate', { exact: true }).first()).toBeVisible()

    await page.waitForFunction(() => !document.body.innerText.includes('NaN'), undefined, {
      timeout: 25_000,
    })

    const bodyText = await page.locator('body').innerText()
    expect(bodyText).not.toMatch(/\bNaN\b/)
    expect(bodyText).not.toMatch(/placeholder text|lorem ipsum|TBD metrics/i)

    await expect(page.getByText('Executive KPIs (Grafana)')).toBeVisible({ timeout: 20_000 })
    await expect(page.locator('iframe[title="Classify RPS"]')).toHaveCount(1)

    await expect(page.getByText('Verdict summary')).toBeVisible()
    await expect(page.getByText('Topology')).toBeVisible()
  })
})
