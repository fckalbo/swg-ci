/**
 * Live user persona — traffic through SWG gateway (127.0.0.1:80).
 *
 * Chromium: Playwright explicit proxy + strict TLS (ignoreHTTPSErrors=false).
 * Firefox: launchPersistentContext + pilot CA in NSS + prefs-only proxy (PAC or manual
 * 127.0.0.1:80) — mirrors production user browsers, not a TLS-bypass sandbox.
 */
import fs from 'node:fs'
import { test, expect } from './user-proxy-fixtures'
import {
  assertExampleAllowed,
  assertGatewayDeny,
  assertHttpsPilotCaTrusted,
  assertSwgBlockPage,
  CA_PATH,
  gotoViaProxy,
  PAC_PATH,
  prepareFirefoxPilotProfile,
  PROXY_GATEWAY,
} from './user-proxy-env'

test.describe('User proxy (SWG gateway)', () => {
  test.beforeAll(() => {
    expect(fs.existsSync(CA_PATH), `pilot CA required at ${CA_PATH} — run scripts/setup-pilot-client.sh`).toBe(
      true,
    )
    prepareFirefoxPilotProfile()
  })

  test.beforeEach(({}, testInfo) => {
    testInfo.annotations.push(
      { type: 'proxy', description: PROXY_GATEWAY },
      { type: 'pac', description: PAC_PATH },
      { type: 'ca', description: CA_PATH },
    )
  })

  test('allowed: example.com HTTP — clean transit', async ({ page }, testInfo) => {
    const resp = await gotoViaProxy(page, 'http://example.com/')
    expect(resp?.status(), 'example.com should return 200 via gateway').toBe(200)
    await assertExampleAllowed(page)
    expect(testInfo.project.name, 'Chromium and Firefox must share the same allow assertions').toMatch(
      /user-proxy-(chromium|firefox|chrome|brave|opera|edge)/,
    )
  })

  test('allowed: https://example.com — MITM CA trust (no TLS bypass)', async ({ page }) => {
    const resp = await gotoViaProxy(page, 'https://example.com/')
    expect(resp?.status(), 'HTTPS example.com should succeed with pilot CA trusted').toBe(200)
    await assertHttpsPilotCaTrusted(page)
    await assertExampleAllowed(page)
  })

  test('blocked: 888casino.com — SWG block page DOM + 403', async ({ page }) => {
    const resp = await gotoViaProxy(page, 'http://888casino.com/')
    expect(resp?.status(), 'gambling host should be denied at gateway with HTTP 403').toBe(403)
    await assertSwgBlockPage(page, '888casino.com')
  })

  test('blocked: draftkings.com — SWG block page after gateway deny', async ({ page }) => {
    const resp = await gotoViaProxy(page, 'http://draftkings.com/')
    expect(resp?.status(), 'draftkings should not reach origin (403 via category/policy)').toBe(403)
    await assertGatewayDeny(page, 'draftkings')
  })
})
