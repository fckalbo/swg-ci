// @vitest-environment happy-dom
/**
 * Mocked Cloud apps chrome (light / dark / ar-SA) — in-process assertions only.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { mkdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import CloudAppsPage from '@/features/apps/cloud/CloudAppsPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({ isLoading: false, isShadowItEnabled: true }),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canPolicyEdit: true, isSuperadmin: true, isAdmin: true }),
}))

const entitlementsBundle = {
  data: {
    groups: { local_groups: [{ group_id: 'finance', name: 'Finance' }] },
    systems: {
      outside: [{ id: 'd1', name: 'Dropbox', host: 'dropbox.com' }],
    },
    grants: { items: [] },
  },
  isPending: false,
  error: null,
  dataUpdatedAt: 1,
}

const accessSystems = {
  data: {
    outside: [{ id: 'd1', name: 'Dropbox', host: 'dropbox.com' }],
  },
  isPending: false,
}

vi.mock('@/features/access/accessApi.js', () => ({
  useCompileStatus: () => ({
    data: { half_status: { casb: 'enforced' }, last_compile_at: '2026-11-09T14:12:00Z' },
    isPending: false,
    error: null,
  }),
  useEntitlementsBundle: () => entitlementsBundle,
  useAccessSystems: () => accessSystems,
  useInvalidateAccess: () => async () => {},
  checkPolicyDryRunWithOverlay: vi.fn(async () => ({})),
  deployPlan: vi.fn(async () => ({ status: 'ok' })),
  buildDraftOverlay: vi.fn(() => ({})),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: async () => ({ data: {} }) },
}))

function renderPage(lng, dark) {
  document.documentElement.classList.toggle('dark', dark)
  document.documentElement.setAttribute('dir', lng === 'ar-SA' ? 'rtl' : 'ltr')
  document.documentElement.setAttribute('lang', lng)
  const el = document.createElement('div')
  document.body.innerHTML = ''
  document.body.appendChild(el)
  const root = createRoot(el)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    i18n.changeLanguage(lng)
    root.render(
      <I18nextProvider i18n={i18n}>
        <QueryClientProvider client={qc}>
          <ToastProvider>
            <MemoryRouter>
              <CloudAppsPage />
            </MemoryRouter>
          </ToastProvider>
        </QueryClientProvider>
      </I18nextProvider>,
    )
  })
  return { el, root }
}

function restoreDocumentAndI18n() {
  document.documentElement.classList.remove('dark')
  document.documentElement.setAttribute('dir', 'ltr')
  document.documentElement.setAttribute('lang', 'en-US')
  void i18n.changeLanguage('en-US')
}

function maybeWriteHtml(name, innerHtml) {
  try {
    const dir = join(tmpdir(), 'admin-ui-apps-preview')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, `${name}.html`), `<html>${innerHtml}</html>`)
  } catch {
    // optional debug artifact — never fail the suite
  }
}

describe('apps mocked preview chrome', () => {
  afterEach(() => {
    restoreDocumentAndI18n()
  })

  it('renders Cloud apps copy under light, dark, and ar-SA', () => {
    const cases = [
      ['apps-cloud-light', 'en-US', false, /Cloud apps/i],
      ['apps-cloud-dark', 'en-US', true, /Cloud apps/i],
      ['apps-cloud-ar', 'ar-SA', false, /تطبيقات سحابية/],
    ]
    for (const [name, lng, dark, pattern] of cases) {
      const { el, root } = renderPage(lng, dark)
      expect(el.textContent).toMatch(pattern)
      if (dark) expect(document.documentElement.classList.contains('dark')).toBe(true)
      if (lng === 'ar-SA') {
        expect(document.documentElement.getAttribute('dir')).toBe('rtl')
        expect(document.documentElement.getAttribute('lang')).toBe('ar-SA')
      }
      maybeWriteHtml(name, el.innerHTML)
      root.unmount()
    }
    restoreDocumentAndI18n()
    expect(i18n.language).toMatch(/^en/)
    expect(document.documentElement.getAttribute('dir')).toBe('ltr')
    expect(document.documentElement.getAttribute('lang')).toBe('en-US')
  })
})
