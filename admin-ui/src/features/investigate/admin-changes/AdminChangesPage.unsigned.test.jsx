// @vitest-environment happy-dom
/**
 * W6-R item 1 (founder ruling 2026-12-20, ledger L3141): Admin Changes never says "Intact" for an
 * unsigned trail. It shows "Not signed" with the inbox guidance in plain words, whatever the sidecar's
 * ok flag says (an older sidecar answered ok: true for an unsigned trail).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import AdminChangesPage from './AdminChangesPage.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const here = dirname(fileURLToPath(import.meta.url))
const localesDir = join(here, '../../../i18n/locales')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']
const adminChanges = (loc) =>
  JSON.parse(readFileSync(join(localesDir, loc, 'investigate.json'), 'utf8')).adminChanges || {}

const { get } = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/shared/lib/api.js', () => ({ api: { get: (...a) => get(...a) } }))

let verify = null
let cleanup = () => {}

beforeEach(() => {
  get.mockReset()
  get.mockImplementation(async (url) => {
    if (url === '/admin/audit') return { data: { entries: [] } }
    if (url === '/admin/audit/verify') return { data: verify }
    throw new Error(`unexpected GET ${url}`)
  })
})

afterEach(async () => {
  cleanup()
  document.body.innerHTML = ''
  await act(async () => {
    await i18n.changeLanguage('en-US')
  })
})

async function renderAndCheckTrail(lang = 'en-US') {
  await act(async () => {
    await i18n.changeLanguage(lang)
  })
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <AdminChangesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  cleanup = () => act(() => root.unmount())
  const t = i18n.getFixedT(lang, 'investigate')
  const button = [...container.querySelectorAll('button')].find((b) => b.textContent === t('adminChanges.checkTrail'))
  expect(button, 'Check the trail button').toBeTruthy()
  await act(async () => {
    button.click()
  })
  for (let i = 0; i < 100 && !container.querySelector('[data-testid="admin-changes-verify"]'); i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
  }
  const node = container.querySelector('[data-testid="admin-changes-verify"]')
  expect(node, 'verify result').toBeTruthy()
  return { text: node.textContent, t }
}

describe('Admin Changes trail check: an unsigned trail is "Not signed", never "Intact"', () => {
  it.each([
    ['this sidecar (ok: false)', { ok: false, status: 'unsigned', issues: [{ reason: '_status', status: 'unsigned' }] }],
    ['an older sidecar (ok: true)', { ok: true, status: 'unsigned', issues: [{ reason: '_status', status: 'unsigned' }] }],
    ['status only in issues', { ok: true, issues: [{ reason: '_status', status: 'unsigned' }] }],
  ])('%s', async (_label, payload) => {
    verify = payload
    const { text, t } = await renderAndCheckTrail()
    expect(text).toContain(t('adminChanges.verifyUnsigned'))
    expect(text).toContain(t('adminChanges.verifyUnsignedTodo'))
    expect(text).not.toMatch(/intact/i)
    expect(text.toLowerCase()).toContain('not signed')
    expect(text.toLowerCase()).toContain('still recorded')
    expect(text.toLowerCase()).toContain('signing key')
  })

  it('says it in French too', async () => {
    verify = { ok: false, status: 'unsigned', issues: [{ reason: '_status', status: 'unsigned' }] }
    const { text, t } = await renderAndCheckTrail('fr-FR')
    expect(text).toContain(t('adminChanges.verifyUnsigned'))
    expect(text).toContain(t('adminChanges.verifyUnsignedTodo'))
    expect(text).not.toContain(adminChanges('en-US').verifyUnsigned)
  })

  it('still says Intact for a signed, intact trail', async () => {
    verify = { ok: true, status: 'intact', issues: [{ reason: '_status', status: 'intact' }], checked_at: '2026-12-20T10:00:00Z' }
    const { text } = await renderAndCheckTrail()
    expect(text).toMatch(/^Intact/)
    expect(text.toLowerCase()).not.toContain('not signed')
  })

  it('has the Not signed copy in all eight locales; en, fr and ar are written, not copied', () => {
    const en = adminChanges('en-US')
    for (const loc of LOCALES) {
      const a = adminChanges(loc)
      expect(a.verifyUnsigned, `${loc} verifyUnsigned`).toBeTruthy()
      expect(a.verifyUnsignedTodo, `${loc} verifyUnsignedTodo`).toBeTruthy()
    }
    for (const loc of ['fr-FR', 'ar-SA']) {
      expect(adminChanges(loc).verifyUnsigned).not.toBe(en.verifyUnsigned)
      expect(adminChanges(loc).verifyUnsignedTodo).not.toBe(en.verifyUnsignedTodo)
    }
  })
})
