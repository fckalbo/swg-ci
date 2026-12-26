// @vitest-environment happy-dom
// W10 A9 (B-124, founder decision 8): only a superadmin sees Stage / Switch / Discard for the CA;
// anyone else sees the existing superadmin role label where they would be (the server answers 403).
// W10 A33 (B-123): renewing the gateway certificate posts the typed names split into dns_sans and
// ip_sans (the server refuses unknown fields).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import CertificatesPanels from './CertificatesPanels.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const authState = { isAdmin: true, isSuperadmin: false }
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => authState }))

const CA_BUTTONS = [/^stage new root$/i, /^switch gateways$/i, /^discard stage$/i]

function idle() {
  return { isPending: false, isError: false, error: null, mutate: vi.fn(), mutateAsync: vi.fn() }
}

function renderPanels({ rotateLeaf = idle() } = {}) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const statusQ = {
    isPending: false,
    isError: false,
    data: { leaf: { days_left: 30 }, ca: {}, ca_rotation: { status: 'pending_confirm', subject_cn: 'Next CA' } },
  }
  const trustQ = { isPending: false, isError: false, data: { endpoints: { stale: 0, unknown: 0, current: 3 } } }
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <CertificatesPanels
              statusQ={statusQ}
              trustQ={trustQ}
              rotateLeaf={rotateLeaf}
              startCa={idle()}
              confirmCa={idle()}
              abortCa={idle()}
              onToast={vi.fn()}
            />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}

function buttonTexts(container) {
  return [...container.querySelectorAll('button')].map((b) => (b.textContent || '').trim())
}

function setInputValue(el, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
  act(() => {
    setter.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
    el.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

function renewWith(typed) {
  const rotateLeaf = idle()
  const { container, cleanup } = renderPanels({ rotateLeaf })
  setInputValue(container.querySelector('#leaf-sans'), typed)
  const form = container.querySelector('#leaf-sans').closest('form')
  act(() => {
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
  })
  cleanup()
  expect(rotateLeaf.mutate).toHaveBeenCalledTimes(1)
  return rotateLeaf.mutate.mock.calls[0][0]
}

describe('CA rotation buttons are for a superadmin only (A9)', () => {
  beforeEach(() => {
    authState.isAdmin = true
    authState.isSuperadmin = false
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('an admin sees no CA buttons and sees the superadmin label', () => {
    const { container, cleanup } = renderPanels()
    const texts = buttonTexts(container)
    for (const re of CA_BUTTONS) {
      expect(texts.some((t) => re.test(t)), `${re} must be hidden for an admin`).toBe(false)
    }
    const label = container.querySelector('[data-testid="ca-superadmin-only"]')
    expect(label?.textContent).toBe('Super admin')
    // The gateway renew stays available to an admin.
    expect(texts.some((t) => /^issue new gateway certificate$/i.test(t))).toBe(true)
    cleanup()
  })

  it('a superadmin sees the three CA buttons and no label', () => {
    authState.isSuperadmin = true
    const { container, cleanup } = renderPanels()
    const texts = buttonTexts(container)
    for (const re of CA_BUTTONS) {
      expect(texts.some((t) => re.test(t)), `${re} must be shown to a superadmin`).toBe(true)
    }
    expect(container.querySelector('[data-testid="ca-superadmin-only"]')).toBeNull()
    cleanup()
  })
})

describe('Renew gateway certificate posts the names split (A33)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('sends DNS names as dns_sans and IPv4/IPv6 literals as ip_sans', () => {
    const payload = renewWith('gateway.example.com, 10.0.0.5; fd00::1, proxy.example.com')
    expect(payload).toEqual({
      dns_sans: ['gateway.example.com', 'proxy.example.com'],
      ip_sans: ['10.0.0.5', 'fd00::1'],
      validity_days: 90,
    })
    expect(payload).not.toHaveProperty('sans')
  })

  it('sends an address-shaped entry as ip_sans so a bad address is refused, not issued as a name', () => {
    const payload = renewWith('10.0.0.300')
    expect(payload.ip_sans).toEqual(['10.0.0.300'])
    expect(payload.dns_sans).toEqual([])
  })
})
