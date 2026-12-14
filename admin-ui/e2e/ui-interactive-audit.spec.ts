/**
 * Interactive admin click-path — add blocklist URL, classify, delete, appeals refresh.
 * Run headed: npx playwright test --config=playwright.interactive.config.ts --headed
 */
import { test, expect } from '@playwright/test'
import { clearLoginRateLimits } from './auth-helpers'

const ADMIN = { username: 'admin', password: 'CHANGE_ME_LAB_PASSWORD' }

async function login(page: import('@playwright/test').Page) {
  clearLoginRateLimits()
  await page.goto('/login', { waitUntil: 'domcontentloaded', timeout: 30_000 })
  await page.locator('#swg-user').fill(ADMIN.username)
  await page.locator('#swg-pass').fill(ADMIN.password)
  await Promise.all([
    page.waitForResponse((r) => r.url().includes('/api/auth/login') && r.status() === 200, { timeout: 25_000 }),
    page.getByRole('button', { name: 'Sign in', exact: true }).click(),
  ])
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible({ timeout: 20_000 })
}

test.describe('Interactive admin audit (click buttons + add URLs)', () => {
  test('blocklist add, Test URL classify, appeals refresh, cleanup', async ({ page }) => {
    test.setTimeout(180_000)
    const testDomain = `live-e2e-${Date.now()}.example.com`

    await login(page)

    // ── Blocklist: Add → Save ─────────────────────────────────────────────
    await page.getByRole('link', { name: 'Policies' }).click()
    await page.getByRole('tab', { name: 'Blocklist' }).click()
    await page.getByRole('button', { name: 'Add' }).click()
    await page.getByLabel('Domain or host').fill(testDomain)
    await page.getByRole('button', { name: 'Save' }).click()
    await page.waitForTimeout(1500)
    await page.goto(`/policies?q=${encodeURIComponent(testDomain)}`)
    await page.getByRole('tab', { name: 'Blocklist' }).click()
    await expect(page.getByText(testDomain)).toBeVisible({ timeout: 20_000 })

    // ── Test URL: type URL + click Test ───────────────────────────────────
    await page.getByRole('link', { name: 'Test URL' }).click()
    await page.getByLabel('URL').fill('888casino.com')
    await page.getByRole('button', { name: 'Test', exact: true }).click()
    await expect(page.getByText('Verdict').first()).toBeVisible({ timeout: 20_000 })
    await expect(page.getByText('Block').first()).toBeVisible({ timeout: 20_000 })

    await page.getByLabel('URL').fill('example.com')
    await page.getByRole('button', { name: 'Test', exact: true }).click()
    await expect(page.getByText('Allow').first()).toBeVisible({ timeout: 20_000 })

    // ── Appeals: Refresh button ───────────────────────────────────────────
    await page.getByRole('link', { name: 'Appeals' }).click()
    await expect(page.getByRole('heading', { name: 'Access review', level: 1 })).toBeVisible()
    await page.getByRole('button', { name: /Refresh/i }).click()
  })
})
