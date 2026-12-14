import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Browser } from '@playwright/test'
import { adminCredentials, clearLoginRateLimits } from './auth-helpers'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
export const uiAuthFile = path.join(__dirname, '.auth/admin.json')

/** Establish a BFF session on the page context (shares cookies with navigations). */
export async function ensureLoggedIn(page: import('@playwright/test').Page): Promise<void> {
  clearLoginRateLimits()
  const { username, password } = adminCredentials()
  let lastBody = ''
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const res = await page.request.post('/api/auth/login', {
      data: { username, password },
    })
    if (res.ok()) return
    lastBody = `${res.status()} ${await res.text()}`
    await page.waitForTimeout(750 * (attempt + 1))
  }
  throw new Error(`login failed after retries: ${lastBody}`)
}

export async function persistUiSession(browser: Browser, baseURL: string): Promise<void> {
  fs.mkdirSync(path.dirname(uiAuthFile), { recursive: true })
  const context = await browser.newContext({ baseURL })
  const page = await context.newPage()
  await ensureLoggedIn(page)
  await context.storageState({ path: uiAuthFile })
  await context.close()
}
