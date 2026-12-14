import { test, expect } from '@playwright/test'
import { ensureLoggedIn } from './ui-fixtures'

/** Routes smoke-tested for admin session (C-011). */
const ADMIN_ROUTES: { path: string; heading?: RegExp | string }[] = [
  { path: '/', heading: 'Dashboard' },
  { path: '/health', heading: /Health|System health/i },
  { path: '/policies', heading: /Policies/i },
  { path: '/audit', heading: /Audit/i },
  { path: '/logs', heading: /Logs/i },
  { path: '/traffic', heading: /Traffic/i },
  { path: '/appeals', heading: /Access review/i },
  { path: '/onboarding', heading: /Setup|Onboarding/i },
  { path: '/settings', heading: /Settings/i },
  { path: '/tools/test-url', heading: /Test URL/i },
  { path: '/admin', heading: /Admin|Users/i },
  { path: '/scripts', heading: /Scripts/i },
  { path: '/backup', heading: /Policy backup/i },
  { path: '/endpoints', heading: /Endpoint/i },
  { path: '/email-security', heading: /Email/i },
  { path: '/integrations/log-export', heading: /SIEM forwarding/i },
  { path: '/settings?view=billing', heading: /Billing|License/i },
  { path: '/policies/categories', heading: /Categor/i },
  { path: '/analytics/shadow-it', heading: /Shadow IT/i },
  { path: '/data-leaks', heading: /Data leaks|Fuites/i },
  { path: '/wildcards', heading: /Access review/i },
  { path: '/identity', heading: /LDAP|Identity|Directory/i },
  { path: '/policies?view=bulk', heading: /Policy manager/i },
]

test.describe('Route matrix (admin)', () => {
  test.beforeEach(async ({ page }) => {
    await ensureLoggedIn(page)
  })

  for (const route of ADMIN_ROUTES) {
    test(`loads ${route.path}`, async ({ page }) => {
      await page.goto(route.path)
      await expect(page).not.toHaveURL(/\/login/)
      if (route.heading instanceof RegExp) {
        await expect(page.getByRole('heading', { name: route.heading }).first()).toBeVisible({
          timeout: 25_000,
        })
      } else if (route.heading) {
        await expect(page.getByRole('heading', { name: route.heading, level: 1 }).first()).toBeVisible({
          timeout: 25_000,
        })
      }
      await expect(page.getByText('Something went wrong')).toHaveCount(0)
    })
  }

  test('unknown path shows 404', async ({ page }) => {
    await page.goto('/this-route-does-not-exist-phase6c')
    await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible()
  })
})
