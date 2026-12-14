// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import RulesPage from './RulesPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

/**
 * A fake rules API at the adminApi boundary. The real hooks, the real "Add a rule" drawer and
 * the real "Import list" panel run on top of it. Like sidecar/app/admin.py, it refuses any
 * page_size other than 50, 100, 500 or 1000 (F-014).
 */
const h = vi.hoisted(() => {
  const API_SIZES = [50, 100, 500, 1000]
  const state = {
    auth: { canPolicyEdit: true, isAdmin: true, isSuperadmin: false },
    lists: { allow: ['allow.example'], block: ['block.example'] },
    sni: [],
    sniAddAnswer: null,
    pageSizes: [],
  }
  function listFrom(kind) {
    return async (_tenant, { page = 1, pageSize = 50, q = '' } = {}) => {
      state.pageSizes.push(pageSize)
      if (!API_SIZES.includes(pageSize)) {
        const err = new Error('Request failed with status code 422')
        err.response = { status: 422, data: { detail: 'page_size must be one of [50, 100, 500, 1000]' } }
        throw err
      }
      const all = state.lists[kind].filter((d) => !q || d.includes(q))
      const start = (page - 1) * pageSize
      return { domains: all.slice(start, start + pageSize), total: all.length, page, page_size: pageSize }
    }
  }
  return { API_SIZES, state, listFrom }
})

const toastFn = vi.fn()
const deleteFromWhitelist = vi.fn().mockResolvedValue({ status: 'removed' })

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => toastFn }
})

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.state.auth,
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getWhitelist: (...a) => h.listFrom('allow')(...a),
  getBlocklist: (...a) => h.listFrom('block')(...a),
  getOverrides: vi.fn().mockResolvedValue({ overrides: {} }),
  addToWhitelist: vi.fn().mockResolvedValue({ status: 'added' }),
  addToBlocklist: vi.fn().mockResolvedValue({ status: 'added' }),
  deleteFromWhitelist: (...a) => deleteFromWhitelist(...a),
  deleteFromBlocklist: vi.fn().mockResolvedValue({ status: 'removed' }),
  setOverride: vi.fn().mockResolvedValue({}),
  removeOverride: vi.fn().mockResolvedValue({}),
  getSniBypassList: vi.fn(async () => ({ domains: [...h.state.sni], total: h.state.sni.length })),
  addSniBypass: vi.fn(async (domain) => {
    h.state.sni.push(domain)
    return h.state.sniAddAnswer ? { ...h.state.sniAddAnswer, domain } : { status: 'added', domain }
  }),
  removeSniBypass: vi.fn().mockResolvedValue({ status: 'removed' }),
  getWhitelistJob: vi.fn().mockResolvedValue({ status: 'done' }),
  postWhitelistTrancoRefresh: vi.fn().mockResolvedValue({}),
  uploadWhitelistFile: vi.fn().mockResolvedValue({}),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: vi.fn().mockResolvedValue({ data: { verdict: 'allow', status: 'ok' } }) },
}))

vi.mock('./BlocklistFeedPanel.jsx', () => ({
  BlocklistFeedPanel: () => null,
}))

const ROLES = {
  admin: { canPolicyEdit: true, isAdmin: true, isSuperadmin: false },
  policy_editor: { canPolicyEdit: true, isAdmin: false, isSuperadmin: false },
  auditor: { canPolicyEdit: false, isAdmin: false, isSuperadmin: false },
}

/** Every render error React reports, caught or not, so a crash fails with its own message. */
const renderErrors = []

function renderPage(entry) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container, {
    onUncaughtError: (error) => renderErrors.push(error),
    onCaughtError: (error) => renderErrors.push(error),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={[entry]}>
            <Routes>
              <Route path="/" element={<RulesPage />} />
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root, cleanup: () => act(() => root.unmount()) }
}

async function settle(ms = 0) {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms))
  })
}

/** Poll until `find()` returns something (the list renders after its queries resolve; one tick
 *  is not always enough on a loaded machine: this test failed in 2 of 4 CI runs for that). */
async function waitFor(find, what, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    const found = find()
    if (found) return found
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`)
    await settle(10)
  }
}

function buttonNamed(name, scope = document.body) {
  return [...scope.querySelectorAll('button')].find((b) => (b.textContent || '').trim() === name)
}

async function click(el) {
  expect(el, 'element to click').toBeTruthy()
  await act(async () => {
    el.click()
  })
  await settle()
}

function openDialogTitle() {
  const dialog = document.querySelector('[role="dialog"]')
  return dialog?.querySelector('h2')?.textContent || null
}

async function typeInto(input, value) {
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
    setter?.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
  await settle()
}

describe('RulesPage', () => {
  beforeEach(() => {
    toastFn.mockClear()
    deleteFromWhitelist.mockClear()
    renderErrors.length = 0
    h.state.auth = ROLES.admin
    h.state.lists = { allow: ['allow.example'], block: ['block.example'] }
    h.state.sni = []
    h.state.sniAddAnswer = null
    h.state.pageSizes = []
  })

  afterEach(() => {
    document.body.innerHTML = ''
    document.body.style.overflow = ''
  })

  it('renders filter chips for allow and block', async () => {
    const { container, cleanup } = renderPage('/')
    expect(container.textContent).toMatch(/Always allow/i)
    expect(container.textContent).toMatch(/Always block/i)
    cleanup()
  })

  it.each(Object.keys(ROLES))('lists rules with every filter on for the %s role (F-014)', async (role) => {
    h.state.auth = ROLES[role]
    const { container, cleanup } = renderPage('/')
    await settle(10)
    expect(container.textContent).not.toContain('Could not load rules')
    expect(container.textContent).not.toContain('page_size must be one of')
    expect(container.querySelector('tbody')?.textContent).toContain('allow.example')
    expect(container.querySelector('tbody')?.textContent).toContain('block.example')
    expect(h.state.pageSizes.length).toBeGreaterThan(0)
    for (const size of h.state.pageSizes) {
      expect(h.API_SIZES, `page_size ${size}`).toContain(size)
    }
    expect(Boolean(buttonNamed('Add a rule', container))).toBe(ROLES[role].canPolicyEdit)
    expect(Boolean(buttonNamed('Import list', container))).toBe(ROLES[role].canPolicyEdit)
    cleanup()
  })

  it('says the merged list is capped at 5,000 and that search narrows it', async () => {
    h.state.lists.block = Array.from({ length: 5200 }, (_, i) => `b${String(i).padStart(5, '0')}.example`)
    const { container, cleanup } = renderPage('/')
    await settle(20)
    expect(container.textContent).not.toContain('Could not load rules')
    expect(container.textContent).toContain('Showing the first 5,000')
    expect(container.textContent).toMatch(/search/i)
    for (const size of h.state.pageSizes) expect(size).toBeLessThanOrEqual(1000)
    cleanup()
  })

  it('opens the add-rule drawer once from location state addDomain', async () => {
    const { cleanup } = renderPage({
      pathname: '/',
      state: { addDomain: 'https://vendor.example/path' },
    })
    await settle()
    expect(openDialogTitle()).toBe('Add a rule')
    expect(document.querySelector('#add-rule-domain')?.value).toBe('vendor.example')
    expect(renderErrors.map((e) => e.message)).toEqual([])
    cleanup()
  })

  it('opens "Add a rule" twice, then "Import list", with no error (F-092)', async () => {
    const { container, cleanup } = renderPage('/')
    await settle()

    await click(buttonNamed('Add a rule', container))
    expect(renderErrors.map((e) => e.message)).toEqual([])
    expect(openDialogTitle()).toBe('Add a rule')
    await click(buttonNamed('Cancel'))
    expect(openDialogTitle()).toBe(null)

    await click(buttonNamed('Add a rule', container))
    expect(openDialogTitle()).toBe('Add a rule')
    await click(buttonNamed('Cancel'))

    await click(buttonNamed('Import list', container))
    expect(openDialogTitle()).toBe('Import list')

    expect(renderErrors.map((e) => e.message)).toEqual([])
    expect(container.textContent).toContain('allow.example')
    cleanup()
  })

  it('the add-rule drawer does not call the superadmin-only preview for an admin', async () => {
    const { api } = await import('@/shared/lib/api.js')
    api.get.mockClear()
    const { container, cleanup } = renderPage('/')
    await settle()
    await click(buttonNamed('Add a rule', container))
    await typeInto(document.querySelector('#add-rule-domain'), 'phish.test')
    expect(api.get).not.toHaveBeenCalled()
    expect(document.body.textContent).not.toContain('Insufficient permissions')
    cleanup()
  })

  it('delete confirm calls the allow-list remover and toasts', async () => {
    const { container, cleanup } = renderPage('/?filter=allow')
    await settle()
    const menuBtn = await waitFor(
      () => container.querySelector('tbody button[aria-haspopup="menu"]'),
      'the row menu button',
    )
    await click(menuBtn)
    await click(
      await waitFor(
        () => [...container.querySelectorAll('button')].find((b) => /^Remove$/i.test(b.textContent || '')),
        'the Remove menu item',
      ),
    )
    const confirmInput = await waitFor(
      () => document.querySelector('[role="alertdialog"] input'),
      'the confirmation field',
    )
    await typeInto(confirmInput, 'allow.example')
    await click(document.querySelector('[role="alertdialog"] button[data-variant="danger"]'))
    await waitFor(() => deleteFromWhitelist.mock.calls.length > 0, 'the remove call')
    expect(deleteFromWhitelist).toHaveBeenCalledWith('allow.example', 'global')
    expect(toastFn).toHaveBeenCalled()
    cleanup()
  })

  it('shows an amber "Not applied yet" chip on a rule the edge has not applied (W1-A not_applied)', async () => {
    h.state.sniAddAnswer = {
      status: 'added',
      not_applied:
        'Saved, but not applied to Envoy: /etc/envoy/dynamic/proxy-dns.json is missing: render the Envoy configs on the host first.',
    }
    const { container, cleanup } = renderPage('/')
    await settle()
    await click(buttonNamed('Add a rule', container))
    await typeInto(document.querySelector('#add-rule-domain'), 'tunnel.example')
    await click(document.querySelector('#rule-type-sni'))
    await click(buttonNamed('Save rule'))
    await settle(10)

    const row = [...container.querySelectorAll('tbody tr')].find((tr) => tr.textContent.includes('tunnel.example'))
    expect(row, 'row for tunnel.example').toBeTruthy()
    const chip = [...row.querySelectorAll('[data-tone]')].find((c) => c.textContent.includes('Not applied yet'))
    expect(chip, 'not applied chip').toBeTruthy()
    expect(chip.getAttribute('data-tone')).toBe('safe')
    expect(container.textContent).toContain('proxy-dns.json is missing')
    expect(renderErrors.map((e) => e.message)).toEqual([])
    cleanup()
  })

  it('a rule the edge applied gets no "Not applied yet" chip', async () => {
    const { container, cleanup } = renderPage('/')
    await settle()
    await click(buttonNamed('Add a rule', container))
    await typeInto(document.querySelector('#add-rule-domain'), 'tunnel.example')
    await click(document.querySelector('#rule-type-sni'))
    await click(buttonNamed('Save rule'))
    await settle(10)
    expect(container.querySelector('tbody')?.textContent).toContain('tunnel.example')
    expect(container.textContent).not.toContain('Not applied yet')
    cleanup()
  })
})
