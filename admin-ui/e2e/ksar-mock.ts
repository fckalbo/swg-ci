import type { Page, Route } from '@playwright/test'

const AUTH = {
  authenticated: true,
  username: 'ksar-e2e',
  tenant_id: 'global',
  roles: ['superadmin', 'admin', 'policy_editor', 'auditor'],
}

/** Generous empty payloads so pages settle into empty/error chrome instead of hanging. */
const EMPTY = {
  authenticated: true,
  items: [],
  appeals: [],
  endpoints: [],
  cases: [],
  events: [],
  components: [],
  counts: {},
  preferences: { theme: 'light', dashboard_refresh_sec: 0 },
  utilization: { named_seats: { active: 1, max: 20 }, users: { active: 1, max: 20 } },
  license: { sku: 'business', seats: 50 },
  status: 'ACTIVE',
  enabled_features: ['category_blocking', 'shadow_it_analytics', 'email_filtering', 'dlp_scanning'],
}

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    body: JSON.stringify(body),
  })
}

export async function installKsarApiMocks(
  page: Page,
  opts: { authenticated?: boolean; theme?: 'light' | 'dark' } = {},
) {
  const authenticated = opts.authenticated !== false
  const theme = opts.theme === 'dark' ? 'dark' : 'light'
  const payload = {
    ...EMPTY,
    preferences: { ...EMPTY.preferences, theme },
  }
  await page.addInitScript((t) => {
    try {
      if (!localStorage.getItem('swg-ui-theme')) localStorage.setItem('swg-ui-theme', t)
    } catch {
      /* ignore */
    }
  }, theme)
  await page.route('**/*', async (route) => {
    const req = route.request()
    const url = req.url()
    let path = url
    try {
      path = new URL(url).pathname
    } catch {
      /* keep raw */
    }
    if (path.includes('/admin/auth-check')) {
      return json(route, authenticated ? AUTH : { authenticated: false })
    }
    const isSidecar =
      path === '/admin' || path.startsWith('/admin/') || path === '/api' || path.startsWith('/api/')
    if (isSidecar) {
      if (req.method() === 'GET') return json(route, payload)
      return json(route, { ok: true })
    }
    if (path.includes('openid-configuration') || path.includes('__oidc_probe')) {
      return route.fulfill({ status: 404, body: '' })
    }
    return route.continue()
  })
}

export function collectPageErrors(page: Page) {
  const errors: string[] = []
  page.on('pageerror', (err) => {
    errors.push(err.message)
  })
  page.on('console', (msg) => {
    if (msg.type() !== 'error') return
    const text = msg.text()
    if (
      /favicon|oidc|openid|vite_dev_proxy|Failed to load resource|net::ERR|Content Security Policy|Loading the font/i.test(
        text,
      )
    )
      return
    errors.push(text)
  })
  return errors
}
