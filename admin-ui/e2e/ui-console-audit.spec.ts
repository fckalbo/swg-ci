/**
 * Sysadmin console sweep — every primary nav route loads without fatal errors.
 */
import { test, expect } from '@playwright/test'
import { clearLoginRateLimits } from './auth-helpers'

const ROUTES: { path: string; heading: RegExp | string }[] = [
  { path: '/', heading: /^Dashboard$/ },
  { path: '/health', heading: /^Health$/ },
  { path: '/logs', heading: /^Logs$/ },
  { path: '/traffic', heading: /^Traffic decisions$/ },
  { path: '/analytics/shadow-it', heading: /Shadow IT discovery/i },
  { path: '/policies', heading: /^Policy manager$/ },
  { path: '/policies?view=bulk', heading: /^Policy manager$/ },
  { path: '/policies/categories', heading: /^Website categories$/ },
  { path: '/wildcards', heading: /^Access review$/ },
  { path: '/audit', heading: /^Admin audit$/ },
  { path: '/appeals', heading: /^Access review$/ },
  { path: '/data-leaks', heading: /Data leaks|Fuites/i },
  { path: '/tools/test-url', heading: /Test URL|Classifier/i },
  { path: '/admin', heading: /^Admin users$/ },
  { path: '/scripts', heading: /Scripts/i },
  { path: '/settings', heading: /^Settings$/ },
  { path: '/settings?view=billing', heading: /Billing & licensing/i },
  { path: '/identity', heading: /LDAP \/ Active Directory/i },
  { path: '/backup', heading: /^Policy backup$/ },
]

test.describe('Console route audit (sysadmin)', () => {
  test.beforeEach(async ({ page }) => {
    clearLoginRateLimits()
    const res = await page.request.post('/api/auth/login', {
      data: { username: 'admin', password: 'CHANGE_ME_LAB_PASSWORD' },
    })
    expect(res.ok(), `login failed: ${res.status()} ${await res.text()}`).toBeTruthy()
  })

  for (const route of ROUTES) {
    test(`loads ${route.path}`, async ({ page }) => {
      const errors: string[] = []
      page.on('pageerror', (err) => errors.push(err.message))
      await page.goto(route.path, { waitUntil: 'domcontentloaded', timeout: 30_000 })
      await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible({
        timeout: 25_000,
      })
      const body = await page.locator('body').innerText()
      expect(body).not.toMatch(/\bNaN\b/)
      expect(body).not.toMatch(/Unhandled Runtime Error/i)
      expect(errors, errors.join('; ')).toHaveLength(0)
    })
  }
})
