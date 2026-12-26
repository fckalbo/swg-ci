// @vitest-environment happy-dom
/**
 * W10 A10 (founder decision 10): the auditor file has a check value, not a signature. The page no
 * longer paints the API's English honesty text; it uses its own string, which says the same as the
 * README line in the file, in the reader's language.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/reports.json'
import fr from '@/i18n/locales/fr-FR/reports.json'
import AuditEvidencePage from './AuditEvidencePage.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const API_ENGLISH = 'Check value: the SHA-256 of this file. API text in English only.'

const { get } = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/shared/lib/api.js', () => ({ api: { get: (...a) => get(...a), post: vi.fn() } }))
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ isAdmin: false }) }))
vi.mock('@/components/ksar/ToastProvider.jsx', () => ({ useToast: () => () => {} }))

let cleanup = () => {}

beforeEach(() => {
  get.mockReset()
  get.mockImplementation(async (url) => {
    if (url === '/api/v1/audit/bundle/status') {
      return { data: { ff_audit_bundle_enabled: true, check_alg: 'sha256', honesty: API_ENGLISH } }
    }
    if (url === '/api/v1/audit/bundle/preview') return { data: { preview: {} } }
    if (url === '/admin/audit/verify') return { data: { ok: true, status: 'intact', issues: [] } }
    throw new Error(`unexpected GET ${url}`)
  })
})

afterEach(() => {
  cleanup()
  document.body.innerHTML = ''
})

async function render(lang) {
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
          <AuditEvidencePage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  cleanup = () => act(() => root.unmount())
  const t = i18n.getFixedT(lang, 'reports')
  for (let i = 0; i < 100 && !container.textContent.includes(t('auditEvidence.checkValue')); i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
  }
  return { text: container.textContent, t }
}

describe('Audit evidence check value (A10)', () => {
  it.each(['en-US', 'fr-FR'])('%s shows its own check-value line, not the API English', async (lang) => {
    const { text, t } = await render(lang)
    expect(text).toContain(t('auditEvidence.checkValue'))
    expect(text).not.toContain(API_ENGLISH)
  })

  it('the English line says the same as the README line in the file', () => {
    expect(en.auditEvidence.checkValue).toBe(
      'Check value: the SHA-256 of the evidence file. It is not a signature; signing with the appliance key is on the roadmap.',
    )
    expect(fr.auditEvidence.checkValue).not.toBe(en.auditEvidence.checkValue)
    expect(fr.auditEvidence.checkValue).toMatch(/SHA-256/)
    for (const v of [en.auditEvidence.checkValue, fr.auditEvidence.checkValue]) expect(v).not.toMatch(/lab/i)
  })
})
