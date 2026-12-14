/**
 * Live admin-user journey against Vite dev (http://127.0.0.1:5173).
 * Credentials: admin / CHANGE_ME_LAB_PASSWORD — simulates the operator login form.
 */
import { test, expect } from '@playwright/test'
import { clearLoginRateLimits, seedTrafficLog } from './auth-helpers'

const ADMIN = { username: 'admin', password: 'CHANGE_ME_LAB_PASSWORD' }

test.beforeAll(() => {
  seedTrafficLog()
})

async function loginViaConsoleForm(page: import('@playwright/test').Page) {
  clearLoginRateLimits()
  await page.goto('/login', { waitUntil: 'domcontentloaded', timeout: 30_000 })
  await page.locator('#swg-user').waitFor({ state: 'visible', timeout: 15_000 })
  await page.locator('#swg-user').fill(ADMIN.username)
  await page.locator('#swg-pass').fill(ADMIN.password)
  await Promise.all([
    page.waitForResponse((r) => r.url().includes('/api/auth/login') && r.status() === 200, { timeout: 25_000 }),
    page.getByRole('button', { name: 'Sign in', exact: true }).click(),
  ])
  await page.waitForURL((url) => !url.pathname.endsWith('/login'), { timeout: 25_000 })
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible({ timeout: 20_000 })
}

test.describe('Admin user journey (localhost:5173)', () => {
  test('full operator click-path: dashboard → health → logs → traffic', async ({ page }) => {
    test.setTimeout(240_000)

    // ── 1. Login & dashboard landing ──────────────────────────────────────
    await loginViaConsoleForm(page)
    await expect(page.getByText('Key metrics')).toBeVisible({ timeout: 20_000 })
    expect(await page.locator('body').innerText()).not.toMatch(/\bNaN\b/)

    const edgeCard = page.locator('[data-slot="card"]').filter({
      has: page.getByText('Edge policy (Wasm)', { exact: true }),
    })
    await expect(edgeCard).toBeVisible({ timeout: 20_000 })
    await expect(edgeCard.getByText('Allow vs block', { exact: true })).toBeVisible({ timeout: 30_000 })
    await expect(edgeCard.getByRole('img', { name: /Allow.*block/i })).toBeVisible({ timeout: 10_000 })
    await expect(edgeCard.getByText('L1 memory allocation', { exact: true })).toBeVisible({ timeout: 10_000 })

    const themeBtn = page.getByRole('button', { name: /Theme/i })
    for (let i = 0; i < 3; i += 1) {
      await themeBtn.click({ force: true })
      await page.waitForTimeout(400)
      await expect(edgeCard.getByText('Allow vs block', { exact: true })).toBeVisible()
    }

    const rawToggle = edgeCard.getByRole('button', { name: /Show raw JSON|Hide raw JSON/i })
    await rawToggle.click()
    await expect(edgeCard.locator('pre')).toBeVisible()
    await rawToggle.click()
    await expect(edgeCard.locator('pre')).toHaveCount(0)

    const rebuildBtn = edgeCard.getByRole('button', { name: 'Rebuild snapshot now' })
    await rebuildBtn.click()
    await expect(edgeCard.getByRole('button', { name: /Compiling snapshot/i })).toBeVisible({ timeout: 8_000 })
    const rebuildDone = await page
      .waitForResponse(
        (r) => r.url().includes('/admin/edge-policy/rebuild') && r.status() === 200,
        { timeout: 45_000 },
      )
      .then(() => true)
      .catch(() => false)
    if (rebuildDone) {
      await expect(
        edgeCard.getByText(/Snapshot compiled successfully!|Rebuild skipped:/),
      ).toBeVisible({ timeout: 15_000 })
    }
    await expect(
      edgeCard.getByRole('button', { name: /Rebuild snapshot now|Compiling snapshot/i }),
    ).toBeVisible({ timeout: 120_000 })

    // ── 2. Classification funnel (Dashboard) ─────────────────────────────
    await expect(page.getByText('Classification funnel')).toBeVisible()
    const funnel = page.locator('section').filter({ hasText: 'Classification funnel' })
    await expect(funnel.getByText('L1 — Edge Wasm filter')).toBeVisible()
    await expect(funnel.getByText('L2 — Sidecar policy & cache')).toBeVisible()
    await expect(funnel.getByText('L3 — AI / Triton path')).toBeVisible()

    // ── 3. Health workspace ───────────────────────────────────────────────
    await page.getByRole('link', { name: 'Health' }).click()
    await expect(page.getByRole('heading', { name: 'Health', level: 1 })).toBeVisible({ timeout: 15_000 })
    await page.getByRole('tab', { name: 'Service status' }).click()
    await expect(page.getByText('Working').first()).toBeVisible({ timeout: 25_000 })

    await page.getByRole('tab', { name: 'Background jobs & charts' }).click({ force: true })
    await expect(page.getByText('Background jobs & data stores')).toBeVisible({ timeout: 15_000 })

    // ── 4. Loki memory gauge (Logs page) ─────────────────────────────────
    await page.getByRole('link', { name: 'Logs' }).click()
    await expect(page.getByText('Loki memory utilization')).toBeVisible({ timeout: 15_000 })

    // ── 5. Traffic delete flow ────────────────────────────────────────────
    await page.getByRole('link', { name: 'Traffic' }).click()
    await expect(page.getByRole('heading', { name: 'Traffic decisions', level: 1 })).toBeVisible({
      timeout: 15_000,
    })

    const table = page.locator('table')
    await expect(table).toBeVisible({ timeout: 20_000 })
    expect(await table.innerText()).not.toMatch(/\bCONNECT\b/)

    const deleteBtn = table.locator('tbody tr').first().getByRole('button', { name: /^Delete log / })
    await expect(deleteBtn).toBeVisible()
    page.once('dialog', (d) => d.accept())
    await deleteBtn.click()
    await expect(page.getByText('Log entry deleted successfully.')).toBeVisible({ timeout: 15_000 })

    // ── 6. Logout ─────────────────────────────────────────────────────────
    await page.getByRole('button', { name: ADMIN.username }).click()
    await page.getByRole('button', { name: 'Sign out' }).click()
    await page.waitForURL((url) => url.pathname.endsWith('/login'), { timeout: 15_000 })
    await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
  })
})
