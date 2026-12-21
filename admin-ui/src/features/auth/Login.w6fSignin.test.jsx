// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

function setInputValue(el, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
  act(() => {
    setter.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
    el.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

const hoisted = vi.hoisted(() => ({
  loginImpl: null,
  applySessionLogin: vi.fn(),
  identityStarting: false,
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
    identityStarting: hoisted.identityStarting,
    hostSsoEnabled: hoisted.identityStarting,
    signOut: vi.fn(),
    user: null,
  }),
}))

const { default: LoginFeature } = await import('./Login.jsx')
const { default: i18n } = await import('@/i18n/index.js')

function httpErr(status, data, headers = {}) {
  const err = new Error('http')
  err.response = { status, data, headers }
  return err
}

/**
 * W6F-LABA-SIGNIN
 * - LABA-14 (S08): a refused one-time code says when the appliance clock is not synchronised.
 * - LABA-09 (S43): the sign-in page says company sign-in is "not answering", not "starting",
 *   when the identity service does not answer (it may be stopped).
 */
describe('Login: clock hint and identity notice (W6F-LABA-SIGNIN)', () => {
  let host
  let root

  beforeEach(async () => {
    await i18n.changeLanguage('en-US')
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    hoisted.applySessionLogin.mockReset()
    hoisted.loginImpl = vi.fn()
    hoisted.identityStarting = false
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    vi.restoreAllMocks()
  })

  function renderLogin() {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={['/login']}>
            <Routes>
              <Route path="/login" element={<LoginFeature />} />
              <Route path="/" element={<div data-testid="home">home</div>} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
  }

  async function submit() {
    await act(async () => {
      host.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    })
  }

  async function refusedCode(data) {
    hoisted.loginImpl.mockRejectedValueOnce(httpErr(401, { detail: 'totp_required' }))
    renderLogin()
    setInputValue(host.querySelector('#swg-user'), 'karim')
    setInputValue(host.querySelector('#swg-pass'), 'twelve-char!!')
    await submit()
    hoisted.loginImpl.mockRejectedValueOnce(httpErr(401, data))
    setInputValue(host.querySelector('#swg-one-time') || host.querySelector('[name="totp_code"]'), '123456')
    await submit()
  }

  it('says the appliance clock is not synchronised when the server reports it', async () => {
    await refusedCode({ detail: 'Invalid one-time code', clock_synchronised: false })
    const text = host.textContent
    expect(text).toContain(i18n.t('signIn.invalidCodeClock'))
    expect(text.toLowerCase()).toMatch(/clock is not synchronised/)
  })

  it('says nothing about the clock when the server does not report it', async () => {
    await refusedCode({ detail: 'Invalid one-time code' })
    expect(host.textContent).toContain(i18n.t('signIn.invalidCode'))
    expect(host.textContent.toLowerCase()).not.toMatch(/clock/)
  })

  it('says company sign-in is not answering (it may be stopped), not that it is starting', async () => {
    hoisted.identityStarting = true
    renderLogin()
    const notice = host.querySelector('[data-testid="identity-starting"]')
    expect(notice).toBeTruthy()
    expect(notice.textContent).toContain('Company sign-in is not answering')
    expect(notice.textContent.toLowerCase()).toContain('local appliance account')
    expect(notice.textContent.toLowerCase()).not.toMatch(/is starting/)
  })
})
