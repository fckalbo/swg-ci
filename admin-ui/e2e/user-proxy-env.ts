import { execSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Page } from '@playwright/test'
import { expect } from '@playwright/test'

/** HAProxy gateway — must match config/pilot-proxy.pac (PROXY 127.0.0.1:80). */
export const PROXY_GATEWAY = (process.env.SWG_PROXY_GATEWAY || 'http://127.0.0.1:80').replace(/\/$/, '')

export const PAC_PATH =
  process.env.SWG_PAC_PATH || path.join(os.homedir(), '.config', 'ai-swg', 'proxy.pac')

export const CA_PATH =
  process.env.SWG_CA_PATH || path.join(os.homedir(), '.config', 'ai-swg', 'ca.crt')

const E2E_DIR = path.dirname(fileURLToPath(import.meta.url))
export const FIREFOX_PROFILE_DIR =
  process.env.SWG_FIREFOX_PROFILE_DIR || path.join(E2E_DIR, '.firefox-pilot-profile')

/** W4-CA transition: NSS nicknames accepted during Pilot → Amastan rename (exact only). */
export const ALLOWED_FIREFOX_CA_NICKS = ['AI-SWG Pilot CA', 'Amastan Appliance CA'] as const

export function isAllowedFirefoxCaNick(nick: string): boolean {
  return (ALLOWED_FIREFOX_CA_NICKS as readonly string[]).includes(nick)
}

function firefoxCaNickFromPem(caPath: string): string {
  try {
    const subject = execSync(`openssl x509 -in "${caPath}" -noout -subject -nameopt RFC2253`, {
      encoding: 'utf8',
    })
    const m = /CN=([^,]+)/.exec(subject)
    const cn = (m?.[1] || '').trim()
    if (isAllowedFirefoxCaNick(cn)) return cn
  } catch {
    /* fall through */
  }
  return 'AI-SWG Pilot CA'
}

function proxyHostPort(): { host: string; port: number } {
  const url = new URL(`${PROXY_GATEWAY}/`)
  return {
    host: url.hostname,
    port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
  }
}

/**
 * Import pilot CA into a dedicated Firefox NSS profile (Playwright ephemeral profiles ignore
 * Ubuntu system store). Falls back to enterprise_roots when certutil is unavailable.
 */
export function prepareFirefoxPilotProfile(): string {
  fs.mkdirSync(FIREFOX_PROFILE_DIR, { recursive: true })
  const nssDir = `sql:${FIREFOX_PROFILE_DIR}`

  if (!fs.existsSync(CA_PATH)) {
    return FIREFOX_PROFILE_DIR
  }

  try {
    execSync('certutil -h 2>/dev/null', { stdio: 'ignore' })
  } catch {
    return FIREFOX_PROFILE_DIR
  }

  try {
    execSync(`certutil -L -d "${nssDir}"`, { stdio: 'ignore' })
  } catch {
    execSync(`certutil -N -d "${nssDir}" --empty-password`, { stdio: 'ignore' })
  }

  const nick = firefoxCaNickFromPem(CA_PATH)
  for (const old of ALLOWED_FIREFOX_CA_NICKS) {
    try {
      execSync(`certutil -D -d "${nssDir}" -n "${old}"`, { stdio: 'ignore' })
    } catch {
      /* not yet imported */
    }
  }

  execSync(`certutil -A -d "${nssDir}" -n "${nick}" -t "C,," -i "${CA_PATH}"`, {
    stdio: 'ignore',
  })

  return FIREFOX_PROFILE_DIR
}

/**
 * Firefox prefs for live SWG user-journey tests.
 * - enterprise_roots: inherit host NSS / p11-kit when available.
 * - Proxy via prefs (not Playwright proxy) to mirror PAC/manual production deploys.
 * - no_proxies_on: localhost/127.0.0.1 only — external test hosts stay on-proxy.
 */
export function firefoxUserPrefs(): Record<string, string | number | boolean> {
  const { host, port } = proxyHostPort()
  const pacReady = fs.existsSync(PAC_PATH)
  const pacUri = `file://${PAC_PATH}`
  const preferPac = process.env.E2E_FIREFOX_PAC !== '0' && pacReady

  const manualProxy = {
    'network.proxy.type': 1,
    'network.proxy.http': host,
    'network.proxy.http_port': port,
    'network.proxy.ssl': host,
    'network.proxy.ssl_port': port,
    'network.proxy.share_proxy_settings': true,
    'network.proxy.failover_timeout': 0,
  }

  const pacProxy = {
    'network.proxy.type': 2,
    'network.proxy.autoconfig_url': pacUri,
    'network.proxy.share_proxy_settings': true,
    'network.proxy.autoconfig_url.include_path': false,
  }

  return {
    'security.enterprise_roots.enabled': true,
    'security.cert_pinning.process_headers_from_non_builtin_roots': true,
    'network.proxy.allow_hijacking_localhost': false,
    // Only loopback bypass — never *.local or corporate zones that could skip the gateway.
    'network.proxy.no_proxies_on': 'localhost, 127.0.0.1',
    ...(preferPac ? pacProxy : manualProxy),
  }
}

/** Playwright Firefox launch prefs (profile path supplied via launchPersistentContext). */
export function firefoxLaunchOptions() {
  return {
    firefoxUserPrefs: firefoxUserPrefs(),
    slowMo: 200,
  }
}

export type ChromiumFamilyBrowser = 'chromium' | 'chrome' | 'brave' | 'opera' | 'edge'

/** Installed Chromium-family browsers for optional per-vendor E2E (same Blink proxy stack). */
export function discoverChromiumFamilyBrowsers(): ChromiumFamilyBrowser[] {
  const found = new Set<ChromiumFamilyBrowser>(['chromium'])
  const candidates: { id: ChromiumFamilyBrowser; paths: string[]; channel?: string }[] = [
    { id: 'chrome', paths: ['/usr/bin/google-chrome-stable', '/usr/bin/google-chrome'], channel: 'chrome' },
    { id: 'brave', paths: ['/snap/bin/brave', '/usr/bin/brave-browser', '/usr/bin/brave'] },
    { id: 'opera', paths: ['/usr/bin/opera', '/usr/bin/opera-stable', '/snap/bin/opera'] },
    { id: 'edge', paths: ['/usr/bin/microsoft-edge', '/usr/bin/microsoft-edge-stable'], channel: 'msedge' },
  ]
  for (const c of candidates) {
    if (c.paths.some((p) => fs.existsSync(p))) found.add(c.id)
  }
  return [...found]
}

function chromiumLaunchOptions(browser: ChromiumFamilyBrowser) {
  const slowMo = 200
  if (browser === 'chrome') return { channel: 'chrome' as const, slowMo }
  if (browser === 'edge') return { channel: 'msedge' as const, slowMo }
  const paths: Record<string, string[]> = {
    brave: ['/snap/bin/brave', '/usr/bin/brave-browser', '/usr/bin/brave'],
    opera: ['/usr/bin/opera', '/usr/bin/opera-stable', '/snap/bin/opera'],
  }
  if (browser === 'brave' || browser === 'opera') {
    const exe = paths[browser].find((p) => fs.existsSync(p))
    if (exe) return { executablePath: exe, slowMo }
  }
  return { slowMo }
}

/**
 * Shared Playwright `use` block for user-proxy projects.
 * Firefox: prefs-only proxy + imported pilot CA profile (no Playwright proxy wrapper — avoids
 * double-config and DIRECT fallback). Chromium-family: explicit proxy server + strict TLS.
 */
export function userProxyContextUse(
  browserName: ChromiumFamilyBrowser | 'firefox' | 'webkit',
) {
  const viewport = { width: 1440, height: 900 }

  if (browserName === 'firefox') {
    return {
      ignoreHTTPSErrors: false,
      viewport,
      launchOptions: firefoxLaunchOptions(),
    }
  }

  const base = {
    proxy: { server: PROXY_GATEWAY },
    ignoreHTTPSErrors: false,
    viewport,
  }

  if (browserName === 'webkit') {
    return { ...base, launchOptions: { slowMo: 200 } }
  }

  return {
    ...base,
    launchOptions: chromiumLaunchOptions(browserName),
  }
}

/** Assert SWG custom block page (sidecar build_block_page_html) — not a generic CDN 403. */
export async function assertSwgBlockPage(page: Page, expectedHost: string) {
  expect(await page.title()).toBe('Access blocked')

  const card = page.locator('div.card')
  await expect(card).toBeVisible({ timeout: 15_000 })

  const h1 = card.locator('h1')
  await expect(h1).toBeVisible()
  await expect(h1).toContainText(/blocked by your organisation's security policy/i)
  await expect(h1).toContainText(expectedHost, { ignoreCase: true })

  await expect(page.locator('form[action*="/appeal"]')).toBeVisible()
  await expect(page.getByLabel(/Request a review/i)).toBeVisible()
  await expect(page.getByRole('button', { name: 'Submit appeal' })).toBeVisible()
  await expect(page.getByText(/Submissions are rate-limited/i)).toBeVisible()

  const bodyBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  expect(bodyBg, 'SWG block page uses dark pilot theme').toMatch(/rgb\(15, 23, 42\)|#0f172a/i)
}

/** Confirm HTTPS succeeded with pilot CA trusted (no Playwright TLS bypass). */
export async function assertHttpsPilotCaTrusted(page: Page) {
  const secInfo = await page.evaluate(() => ({
    ok: window.isSecureContext,
    proto: window.location.protocol,
  }))
  expect(secInfo.proto).toBe('https:')
  expect(secInfo.ok, 'page must be a secure context (pilot CA trusted, not bypassed)').toBe(true)
}

/** Retry navigation on transient proxy socket churn (Chromium + Firefox). */
export async function gotoViaProxy(page: Page, url: string) {
  const transient =
    /ERR_NETWORK_CHANGED|ERR_PROXY_CONNECTION_FAILED|ERR_CONNECTION_RESET|NS_ERROR_(PROXY|NET|INTERrupted)/
  let lastErr: unknown
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      return await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45_000 })
    } catch (err) {
      lastErr = err
      const msg = err instanceof Error ? err.message : String(err)
      if (!transient.test(msg) || attempt === 2) throw err
      await page.waitForTimeout(400 * (attempt + 1))
    }
  }
  throw lastErr
}

/** Assert clean allow transit through gateway (production example.com content). */
export async function assertExampleAllowed(page: Page) {
  await expect(page).toHaveTitle(/Example Domain/i)
  await expect(page.getByRole('heading', { name: 'Example Domain' })).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByText(/This domain is for use in documentation examples/i)).toBeVisible()
}

/** Gateway deny — SWG block page preferred; some hosts return generic Access Denied after redirect. */
export async function assertGatewayDeny(page: Page, hostHint: string) {
  const title = await page.title()
  if (title === 'Access blocked') {
    await assertSwgBlockPage(page, hostHint)
    return
  }
  const body = (await page.locator('body').innerText()).toLowerCase()
  expect(
    body.includes('access blocked') ||
      body.includes('submit appeal') ||
      body.includes('blocked by your organisation') ||
      body.includes('access denied'),
    `expected gateway deny for ${hostHint}, title=${title}`,
  ).toBeTruthy()
}
