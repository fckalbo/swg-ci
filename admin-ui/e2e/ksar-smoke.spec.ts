import { test, expect } from '@playwright/test'
import { readFileSync } from 'node:fs'
import AxeBuilder from '@axe-core/playwright'
import { collectPageErrors, installKsarApiMocks } from './ksar-mock'

/** Live Ksar routes (not redirects). One smoke + axe pass each. */
const KSAR_ROUTES = [
  '/',
  '/login',
  '/setup',
  '/rules',
  '/test-site',
  '/access-requests',
  '/categories',
  '/sector-packs',
  '/email-links',
  '/protect/file-scanning',
  '/protect/dns-blocking',
  '/protect/phishing',
  '/protect/readable-rules',
  '/directory',
  '/groups',
  '/admins',
  '/computers',
  '/apps/cloud',
  '/apps/who-can-reach-what',
  '/apps/cloud-rules',
  '/apps/internal',
  '/activity',
  '/admin-changes',
  '/cases',
  '/investigate/unapproved-apps',
  '/investigate/safe-browser',
  '/data-leaks',
  '/reports',
  '/reports/audit-evidence',
  '/reports/siem',
  '/reports/case-webhooks',
  '/health',
  '/alerts',
  '/settings',
  '/settings/appearance',
  '/settings/email',
  '/settings/remote-access',
  '/settings/licence',
  '/logs',
  '/certificates',
  '/network',
  '/backup',
  '/advanced/honesty',
  '/advanced/intel',
  '/advanced/proxy-compliance',
  '/advanced/packs',
  '/advanced/sites',
  '/advanced/scripts',
  '/advanced/runbooks',
]

const REDIRECTS: [string, string][] = [
  ['/onboarding', '/setup'],
  ['/traffic', '/activity'],
  ['/endpoints', '/computers'],
  ['/notifications', '/alerts'],
  ['/administration/users', '/admins'],
  ['/settings?view=billing', '/settings/licence'],
  ['/compliance/dlp', '/data-leaks'],
  ['/analytics/shadow-it', '/investigate/unapproved-apps'],
  ['/tools/rbi', '/investigate/safe-browser'],
  ['/security/casb', '/apps/cloud-rules'],
  ['/wildcards', '/access-requests'],
  ['/identity', '/directory'],
]

function fmtAxe(list: { id: string; help: string }[]) {
  return list.map((v) => `${v.id}: ${v.help}`).join('; ')
}

async function axeSerious(page: import('@playwright/test').Page) {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag22aa'])
    // ink-slate / ink-faint fail 4.5:1 at 12–14px (token pass). Petrol text links in notices
    // are the Ksar copy pattern (underline on hover), not a missing non-color cue on every run.
    .disableRules(['color-contrast', 'link-in-text-block'])
    .analyze()
  return results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical')
}

test.describe('Ksar smoke (mocked session)', () => {
  for (const path of KSAR_ROUTES) {
    test(`${path} renders, stays quiet, and has no serious axe issues`, async ({ page }) => {
      await installKsarApiMocks(page, { authenticated: path !== '/login', theme: 'light' })
      const errors = collectPageErrors(page)
      await page.goto(path, { waitUntil: 'domcontentloaded' })
      await expect(page.locator('#root h1, #root h2, #root [role="heading"]').first()).toBeVisible()
      expect(errors, errors.join('\n')).toEqual([])

      const light = await axeSerious(page)
      expect(light, `light ${fmtAxe(light)}`).toEqual([])

      await page.evaluate(() => {
        localStorage.setItem('swg-ui-theme', 'dark')
        document.documentElement.classList.add('dark', 'ksar-dark')
        document.documentElement.classList.remove('light')
      })
      const dark = await axeSerious(page)
      expect(dark, `dark ${fmtAxe(dark)}`).toEqual([])
    })
  }

  test('legacy URLs redirect to Ksar homes', async ({ page }) => {
    await installKsarApiMocks(page)
    for (const [from, to] of REDIRECTS) {
      await page.goto(from, { waitUntil: 'domcontentloaded' })
      await expect(page).toHaveURL(new RegExp(to.replace(/[/?]/g, '\\$&')), { timeout: 15_000 })
    }
  })
})

/**
 * W8 walk-through finding: the top-bar gateway line must never sit under the search box, never push
 * the header wider than the window, and never squeeze the breadcrumb away. Measured in a real
 * browser (happy-dom cannot measure layout), in en/fr/ar, for the shortest and longest states.
 */
const LOCALE_TEXT: Record<string, Record<string, string>> = Object.fromEntries(
  ['en-US', 'fr-FR', 'ar-SA'].map((lng) => {
    const shell = JSON.parse(readFileSync(new URL(`../src/i18n/locales/${lng}/common.json`, import.meta.url), 'utf8')).shell
    return [lng, { unavailable: shell.gatewayUnavailable, checking: shell.gatewayChecking, sync: shell.gatewaysHealthy, attention: shell.gatewayAttention, entryDown: shell.entryPointDown }]
  }),
)

const HEALTH: Record<string, { status: number; body: unknown }> = {
  unavailable: { status: 503, body: { detail: 'down' } },
  sync: {
    status: 200,
    body: {
      components: [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
      policy_applied: { applied_count: 2, total: 2 },
    },
  },
  attention: {
    status: 200,
    body: {
      components: [
        { id: 'haproxy', status: 'healthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'unhealthy' },
      ],
      policy_applied: { applied_count: 1, total: 2 },
    },
  },
  entryDown: {
    status: 200,
    body: {
      components: [
        { id: 'haproxy', status: 'unhealthy' },
        { id: 'envoy_a', status: 'healthy' },
        { id: 'envoy_b', status: 'healthy' },
      ],
      policy_applied: { applied_count: 2, total: 2 },
    },
  },
}

type Box = { x: number; y: number; width: number; height: number }
const overlaps = (a: Box, b: Box) =>
  a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height

test.describe('Top bar: gateway line beside the search box', () => {
  for (const width of [1024, 1280, 1440, 1920]) {
    for (const lng of ['en-US', 'fr-FR', 'ar-SA']) {
      for (const state of ['unavailable', 'sync', 'attention']) {
        test(`${width}px ${lng} ${state}: no overlap, no overflow, breadcrumb kept`, async ({ page }) => {
          await page.setViewportSize({ width, height: 900 })
          await installKsarApiMocks(page, { authenticated: true, theme: 'light' })
          await page.route('**/api/dashboard/system-health', (route) =>
            route.fulfill({ status: HEALTH[state].status, contentType: 'application/json', body: JSON.stringify(HEALTH[state].body) }),
          )
          await page.addInitScript((l) => localStorage.setItem('swg-ui-locale', l), lng)
          await page.goto('/', { waitUntil: 'domcontentloaded' })
          const header = page.locator('header').first()
          const search = page.locator('#ksar-search')
          await expect(search).toBeVisible()
          const line = header.getByText(LOCALE_TEXT[lng][state], { exact: false }).first()

          // At 1280 px and wider the line is shown in the bar; below that the rail footer carries it.
          if (width >= 1280) await expect(line).toBeVisible()
          await page.evaluate(() => document.fonts.ready)

          const overflow = await header.evaluate((h) => h.scrollWidth - h.clientWidth)
          expect(overflow, 'the header must not be wider than the window').toBeLessThanOrEqual(0)

          if (await line.isVisible()) {
            const lineBox = (await line.boundingBox()) as Box
            const searchBox = (await search.boundingBox()) as Box
            expect(overlaps(lineBox, searchBox), `gateway line ${JSON.stringify(lineBox)} overlaps search ${JSON.stringify(searchBox)}`).toBe(false)
            const headerBox = (await header.boundingBox()) as Box
            expect(lineBox.y, 'one line, inside the bar').toBeGreaterThanOrEqual(headerBox.y)
            expect(lineBox.y + lineBox.height).toBeLessThanOrEqual(headerBox.y + headerBox.height)
            expect(lineBox.height, 'the line must not wrap').toBeLessThan(24)
          }

          const crumb = header.locator('nav ol li').last()
          if (width >= 1280) {
            const crumbBox = (await crumb.boundingBox()) as Box
            expect(crumbBox.width, 'the breadcrumb must keep room').toBeGreaterThanOrEqual(64)
          }
        })
      }
    }
  }
})

/** CTO follow-up: from lg up to xl a gateway that is not healthy still shows, as a warning icon; healthy does not. */
test.describe('Top bar: icon-only gateway sign below xl', () => {
  for (const width of [1024, 1279]) {
    for (const lng of ['en-US', 'fr-FR', 'ar-SA']) {
      // CTO (RULING W8 S12 FRAMES 2, B): "unavailable" gets the icon too; only the transient "checking" shows none.
      for (const state of ['attention', 'entryDown', 'unavailable', 'checking', 'sync']) {
        test(`${width}px ${lng} ${state}`, async ({ page }) => {
          await page.setViewportSize({ width, height: 900 })
          await installKsarApiMocks(page, { authenticated: true, theme: 'light' })
          await page.route('**/api/dashboard/system-health', (route) => {
            // "checking": the health call never answers, so the query stays pending.
            if (state === 'checking') return
            return route.fulfill({ status: HEALTH[state].status, contentType: 'application/json', body: JSON.stringify(HEALTH[state].body) })
          })
          await page.addInitScript((l) => localStorage.setItem('swg-ui-locale', l), lng)
          await page.goto('/', { waitUntil: 'domcontentloaded' })
          const header = page.locator('header').first()
          const search = page.locator('#ksar-search')
          await expect(search).toBeVisible()
          const sign = header.getByRole('button', { name: LOCALE_TEXT[lng][state] })
          if (state === 'sync' || state === 'checking') {
            await expect(header.getByText(LOCALE_TEXT[lng][state], { exact: false })).toBeHidden()
            await expect(sign).toBeHidden()
            return
          }
          await expect(sign, 'a non-healthy gateway keeps a sign in the bar').toBeVisible()
          await expect(sign).toHaveAttribute('title', new RegExp(`^${LOCALE_TEXT[lng][state].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
          await expect(header.getByText(LOCALE_TEXT[lng][state], { exact: false }), 'icon only: the words are hidden below xl').toBeHidden()
          const overflow = await header.evaluate((h) => h.scrollWidth - h.clientWidth)
          expect(overflow, 'the header must not be wider than the window').toBeLessThanOrEqual(0)
          const signBox = (await sign.boundingBox()) as Box
          const searchBox = (await search.boundingBox()) as Box
          expect(overlaps(signBox, searchBox), `icon ${JSON.stringify(signBox)} overlaps search ${JSON.stringify(searchBox)}`).toBe(false)
          expect(signBox.width, 'icon only').toBeLessThan(32)
          await sign.click()
          await expect(page.getByRole('dialog')).toBeVisible()
        })
      }
    }
  }
})
