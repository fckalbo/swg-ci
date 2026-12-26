// @vitest-environment happy-dom
/**
 * W10 A37 (book B-151, B-152): "Mark false alarm" goes through PATCH /cases/{id} with
 * { status: 'false_positive', reason } (the SOAR /actions route is off in every pack), and Export
 * evidence downloads the ZIP the server answers as case-<id>.zip, not a JSON copy of its metadata.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import CaseDetailPage from './CaseDetailPage.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({
  get: vi.fn(),
  post: vi.fn(),
  patch: vi.fn(),
  toast: vi.fn(),
  auth: { isAdmin: true, canCaseAct: true },
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...a) => h.get(...a),
    post: (...a) => h.post(...a),
    patch: (...a) => h.patch(...a),
  },
}))
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => h.auth }))
vi.mock('@/components/ksar/ToastProvider.jsx', () => ({ useToast: () => h.toast }))

const CASE = { case_id: 'case-1', status: 'open', one_screen: { sources: [] }, timeline: [], timeline_by_source: {} }

let cleanup = () => {}

beforeEach(async () => {
  h.get.mockReset()
  h.post.mockReset()
  h.patch.mockReset()
  h.toast.mockReset()
  h.get.mockImplementation(async (url) => {
    if (url === '/api/v1/cases/case-1') return { data: { case: CASE } }
    throw new Error(`unexpected GET ${url}`)
  })
  await act(async () => {
    await i18n.changeLanguage('en-US')
  })
})

afterEach(() => {
  cleanup()
  document.body.innerHTML = ''
  vi.restoreAllMocks()
})

async function settle(done) {
  for (let i = 0; i < 100 && !done(); i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 10))
    })
  }
}

function button(label) {
  return [...document.body.querySelectorAll('button')].find((b) => (b.textContent || '').trim() === label)
}

async function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/cases/case-1']}>
          <Routes>
            <Route path="/cases/:caseId" element={<CaseDetailPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  cleanup = () => act(() => root.unmount())
  await settle(() => Boolean(button('Mark false alarm')))
  return container
}

function type(input, value) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set
  act(() => {
    setter.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

describe('CaseDetailPage false alarm (A37)', () => {
  it('saves the false alarm through PATCH with the reason, never the SOAR action route', async () => {
    h.patch.mockResolvedValue({ data: { case: { ...CASE, status: 'false_positive' } } })
    await renderPage()

    act(() => button('Mark false alarm').click())
    const input = document.getElementById('false-reason')
    expect(input).toBeTruthy()
    type(input, '  Known test laptop  ')
    act(() => button('Save false alarm').click())
    await settle(() => h.toast.mock.calls.length > 0)

    expect(h.patch).toHaveBeenCalledTimes(1)
    expect(h.patch).toHaveBeenCalledWith('/api/v1/cases/case-1', { status: 'false_positive', reason: 'Known test laptop' })
    expect(h.post.mock.calls.filter(([url]) => String(url).includes('/actions'))).toEqual([])
    expect(h.toast).toHaveBeenCalledWith(i18n.getFixedT('en-US', 'investigate')('cases.falseAlarmSaved'))
  })
})

describe('CaseDetailPage export (A37)', () => {
  it('downloads the ZIP the server answers as case-<id>.zip', async () => {
    const zip = new Blob(['PK\u0003\u0004'], { type: 'application/zip' })
    h.post.mockResolvedValue({ data: zip })
    const created = []
    vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
      created.push(blob)
      return 'blob:case-1'
    })
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
    const clicked = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function click() {
      clicked.push({ download: this.download, href: this.href })
    })
    await renderPage()

    act(() => button('Export evidence').click())
    await settle(() => h.toast.mock.calls.length > 0)

    expect(h.post).toHaveBeenCalledWith('/api/v1/cases/case-1/export', {}, { responseType: 'blob' })
    expect(clicked).toEqual([{ download: 'case-case-1.zip', href: 'blob:case-1' }])
    expect(created).toEqual([zip])
    const t = i18n.getFixedT('en-US', 'investigate')
    expect(h.toast).toHaveBeenCalledWith(t('cases.exportDone'))
    expect(t('cases.exportDone')).toMatch(/ZIP/)
    expect(t('cases.exportDone')).not.toMatch(/JSON/)
  })
})
