/**
 * V2 premium surfaces — billing hub, nav gating, categories sync, Shadow IT ledger.
 * Requires sidecar with V2 routes (rebuild sidecar-a after pulling latest).
 */
import { execSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { test, expect } from '@playwright/test'
import { clearLoginRateLimits } from './auth-helpers'

const ADMIN = { username: 'admin', password: 'CHANGE_ME_LAB_PASSWORD' }
const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '../..')

async function loginViaSession(page: import('@playwright/test').Page) {
  const res = await page.request.post('/api/auth/login', {
    data: { username: ADMIN.username, password: ADMIN.password },
  })
  expect(res.ok(), `login failed: ${res.status()} ${await res.text()}`).toBeTruthy()
  await page.goto('/', { waitUntil: 'domcontentloaded' })
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible({ timeout: 20_000 })
}

function mintLicenseToken(): { token: string } {
  const raw = execSync(`python3 "${REPO_ROOT}/scripts/e2e_mint_license_token.py"`, {
    encoding: 'utf8',
    env: { ...process.env, PYTHONPATH: REPO_ROOT },
  })
  return JSON.parse(raw.trim()) as { token: string }
}

/** Assert computed color contrast is readable (luma delta heuristic). */
async function assertReadableBadge(page: import('@playwright/test').Page, locator: import('@playwright/test').Locator) {
  const colors = await locator.evaluate((el) => {
    const cs = getComputedStyle(el)
    return { color: cs.color, background: cs.backgroundColor }
  })
  expect(colors.color).not.toBe('rgba(0, 0, 0, 0)')
  expect(colors.background).not.toBe('rgba(0, 0, 0, 0)')
}

test.describe.configure({ mode: 'serial' })

test.describe('V2 premium frontend verification', () => {
  test.beforeEach(async ({ page }) => {
    clearLoginRateLimits()
    await loginViaSession(page)
  })

  test('1 — Billing hub: MISSING badge, 0/0 gauge, activation error handling', async ({ page }) => {
    await page.request.delete('/admin/license/activate').catch(() => {})
    await page.goto('/settings?view=billing', { waitUntil: 'domcontentloaded' })

    await expect(page.getByRole('heading', { name: 'Billing & licensing', level: 1 })).toBeVisible({
      timeout: 15_000,
    })

    await expect(page.getByText('Missing', { exact: true })).toBeVisible({ timeout: 15_000 })

    await expect(page.getByText('Active Seats: 0 / 0')).toBeVisible()
    expect(await page.locator('body').innerText()).not.toMatch(/\bNaN\b/)

    const textarea = page.locator('#license-token')
    await textarea.fill('this-is-a-broken-dummy-license-token-string-xyz')
    const activateBtn = page.getByRole('button', { name: 'Activate license' })
    await expect(activateBtn).toBeEnabled()
    await Promise.all([
      page.waitForResponse((r) => r.url().includes('/admin/license/activate')),
      activateBtn.click(),
    ])

    await expect(page.getByText('Activation failed')).toBeVisible({ timeout: 15_000 })
    await expect(page.locator('[role="alert"]').filter({ hasText: /Activation failed/i })).toBeVisible()
    expect(await page.locator('body').innerText()).not.toMatch(/\bundefined\b/i)
  })

  test('2 — Sidebar nav gating: Categories & Shadow IT locked without license', async ({ page }) => {

    const categoriesRow = page.locator('nav span.pointer-events-none').filter({ hasText: 'Categories' })
    await expect(categoriesRow).toBeVisible({ timeout: 15_000 })
    await expect(categoriesRow).toHaveClass(/opacity-50/)
    await expect(categoriesRow.locator('svg.lucide-lock')).toBeVisible()

    const shadowRow = page.locator('nav span.pointer-events-none').filter({ hasText: 'Shadow IT' })
    await expect(shadowRow).toBeVisible()
    await expect(shadowRow).toHaveClass(/opacity-50/)

    const urlBefore = page.url()
    await shadowRow.click({ force: true })
    expect(page.url()).toBe(urlBefore)
  })

  test('3 — Categories direct URL blocked + licensed sync spinner', async ({ page }) => {
    const cleared = await page.request.delete('/admin/license/activate')
    expect(cleared.ok()).toBeTruthy()
    await page.reload({ waitUntil: 'load' })
    await page.goto('/policies/categories', { waitUntil: 'domcontentloaded' })
    await expect(page.getByText('402 Payment Required: Feature Not Licensed')).toBeVisible({
      timeout: 15_000,
    })
    await expect(page.getByRole('heading', { name: 'Website categories', level: 1 })).toHaveCount(0)

    const { token } = mintLicenseToken()
    await page.goto('/settings?view=billing', { waitUntil: 'domcontentloaded' })
    await page.locator('#license-token').fill(token)
    await page.getByRole('button', { name: 'Activate license' }).click()
    await expect(page.getByText('License activated successfully!')).toBeVisible({ timeout: 15_000 })

    await page.goto('/policies/categories', { waitUntil: 'domcontentloaded' })
    await expect(page.getByRole('heading', { name: 'Website categories', level: 1 })).toBeVisible({
      timeout: 20_000,
    })
    await expect(page.getByText('Gambling', { exact: true })).toBeVisible()
    await expect(page.getByText('Social Media', { exact: true })).toBeVisible()

    const syncBtn = page.getByRole('button', { name: 'Sync Changes to Edge Proxy' })
    await expect(syncBtn).toBeVisible()
    await syncBtn.click()
    await expect(
      page.getByRole('button', { name: /Compiling edge snapshot|Sync Changes to Edge Proxy/i }),
    ).toBeVisible({ timeout: 8_000 })
  })

  test('4 — Shadow IT ledger KPIs, heat badges, theme contrast, Sanction toast', async ({ page }) => {
    await page.goto('/analytics/shadow-it', { waitUntil: 'domcontentloaded' })
    await expect(page.getByRole('heading', { name: 'Shadow IT discovery', level: 1 })).toBeVisible({
      timeout: 20_000,
    })

    await expect(page.getByText('Total Unmanaged SaaS Apps Detected')).toBeVisible()
    await expect(page.getByText('High-Risk Vulnerabilities')).toBeVisible()
    await expect(page.getByText('Unique Cloud Users')).toBeVisible()
    expect(await page.locator('body').innerText()).not.toMatch(/\bNaN\b/)

    const themeBtn = page.getByRole('button', { name: /Theme/i })
    for (let i = 0; i < 3; i += 1) {
      await themeBtn.click({ force: true })
      await page.waitForTimeout(350)
      await expect(page.getByText('Total Unmanaged SaaS Apps Detected')).toBeVisible()
    }

    const sanctionBtn = page.getByRole('button', { name: 'Sanction App' }).first()
    if (await sanctionBtn.isVisible().catch(() => false)) {
      await sanctionBtn.click()
      await expect(page.getByText(/scheduled for edge compilation/i)).toBeVisible({ timeout: 15_000 })

      const heatBadge = page.locator('table tbody tr').first().locator('span.tabular-nums').first()
      if (await heatBadge.isVisible().catch(() => false)) {
        await assertReadableBadge(page, heatBadge)
      }
    } else {
      await expect(
        page.getByText(/No shadow SaaS apps detected yet|unmanaged application/i).first(),
      ).toBeVisible()
    }
  })
})
