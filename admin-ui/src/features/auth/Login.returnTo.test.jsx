// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({
  loginImpl: null,
  applySessionLogin: vi.fn(),
}))

vi.mock('./signInApi.js', () => ({
  passwordLoginRequest: (...args) => hoisted.loginImpl(...args),
  totpEnrollRequest: vi.fn(),
  totpConfirmEnrollmentRequest: vi.fn(),
  totpCompleteEnrollmentRequest: vi.fn(),
  totpRegenerateRecoveryRequest: vi.fn(),
  forcedPasswordChangeRequest: vi.fn(),
  ssoSessionRequest: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    applySessionLogin: hoisted.applySessionLogin,
    isAuthenticated: false,
    hydrated: true,
    beginOidcLogin: vi.fn(),
    oidcEnabled: false,
    signOut: vi.fn(),
    user: null,
  }),
}))

const { default: LoginFeature } = await import('./Login.jsx')

function LocationProbe() {
  const loc = useLocation()
  return <div data-testid="loc">{loc.pathname}</div>
}

function setInputValue(el, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
  act(() => {
    setter.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
    el.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

describe('Login return-to (F-193)', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    hoisted.applySessionLogin.mockReset()
    hoisted.loginImpl = vi.fn(async () => ({
      session: true,
      user: { username: 'alice', roles: ['admin'], tenant_id: 'global' },
    }))
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  async function submit() {
    setInputValue(host.querySelector('#swg-user'), 'alice')
    setInputValue(host.querySelector('#swg-pass'), 'twelve-char!!')
    await act(async () => {
      host.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    })
    await act(async () => {
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
    })
  }

  it('returns to the same-origin page that sent the user to sign-in', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={[{ pathname: '/login', state: { from: { pathname: '/admins' } } }]}>
            <Routes>
              <Route path="/login" element={<LoginFeature />} />
              <Route path="/admins" element={<LocationProbe />} />
              <Route path="/" element={<LocationProbe />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    await submit()
    expect(host.querySelector('[data-testid="loc"]')?.textContent).toBe('/admins')
  })

  it('rejects a crafted other-origin return path', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter
            initialEntries={[{ pathname: '/login', state: { from: { pathname: '//evil.example/phish' } } }]}
          >
            <Routes>
              <Route path="/login" element={<LoginFeature />} />
              <Route path="/" element={<LocationProbe />} />
              <Route path="*" element={<div data-testid="other">other</div>} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    await submit()
    expect(host.querySelector('[data-testid="loc"]')?.textContent).toBe('/')
    expect(host.textContent).not.toMatch(/evil/)
  })
})
