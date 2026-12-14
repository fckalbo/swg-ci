import { test, expect } from '@playwright/test'
import { ensureLoggedIn } from './ui-fixtures'

test.describe('Traffic decisions matrix', () => {
  test.beforeEach(async ({ page }) => {
    await ensureLoggedIn(page)
    await page.goto('/traffic')
  })

  test('streams rows with JWT user, client IP, destination; hides CONNECT tunnels', async ({ page }) => {
    await expect(page.getByRole('heading', { name: 'Traffic decisions', level: 1 })).toBeVisible({
      timeout: 20_000,
    })

    const table = page.locator('table')
    await expect(table).toBeVisible({ timeout: 25_000 })

    const firstRow = table.locator('tbody tr').first()
    await expect(firstRow).toBeVisible()
    await expect(firstRow.locator('td').nth(1)).not.toHaveText('—')
    await expect(firstRow.locator('td').nth(2)).not.toHaveText('—')
    await expect(firstRow.locator('td').nth(3)).not.toHaveText('—')

    const tableText = await table.innerText()
    expect(tableText).not.toMatch(/\bCONNECT\b/)
  })

  test('delete button calls API, removes row, and shows toast', async ({ page }) => {
    const table = page.locator('table')
    await expect(table).toBeVisible({ timeout: 25_000 })

    const deleteButton = table.locator('tbody tr').first().getByRole('button', { name: /^Delete log / })
    await expect(deleteButton).toBeVisible()
    const label = await deleteButton.getAttribute('aria-label')
    const logId = (label || '').replace(/^Delete log /, '').trim()
    expect(logId.length).toBeGreaterThan(10)

    const targetRow = table.locator('tbody tr').filter({ has: deleteButton })
    page.once('dialog', (dialog) => dialog.accept())

    const deleteReq = page.waitForRequest(
      (req) => req.method() === 'DELETE' && req.url().includes(`/admin/traffic-logs/${logId}`),
    )
    const deleteRes = page.waitForResponse(
      (res) => res.request().method() === 'DELETE' && res.url().includes(`/admin/traffic-logs/${logId}`),
    )

    await deleteButton.click()
    await deleteReq
    const response = await deleteRes
    expect(response.status()).toBe(200)

    await expect(targetRow).toHaveCount(0, { timeout: 10_000 })
    await expect(page.getByText('Log entry deleted successfully.')).toBeVisible()
  })
})
