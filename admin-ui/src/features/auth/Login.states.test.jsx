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

function httpErr(status, data, headers = {}) {
  const err = new Error('http')
  err.response = { status, data, headers }
  return err
}

describe('Login feature states (W2-F)', () => {
  let host
  let root
  let setItemSpy

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    hoisted.applySessionLogin.mockReset()
    hoisted.loginImpl = vi.fn()
    setItemSpy = vi.spyOn(Storage.prototype, 'setItem')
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

  async function submitPassword(user = 'alice', pass = 'twelve-char!!') {
    const userInput = host.querySelector('#swg-user')
    const passInput = host.querySelector('#swg-pass')
    setInputValue(userInput, user)
    setInputValue(passInput, pass)
    await act(async () => {
      host.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    })
  }

  it('moves to the one-time code step when the API asks for it', async () => {
    hoisted.loginImpl.mockRejectedValueOnce(httpErr(401, { detail: 'totp_required' }))
    renderLogin()
    await submitPassword()
    expect(host.textContent).toMatch(/one-time code|código|code|رمز|コード|代码/i)
    expect(host.querySelector('#swg-one-time') || host.querySelector('[name="totp_code"]')).toBeTruthy()
  })

  it('does not show the sign-in failure banner on the code step before a code attempt fails', async () => {
    hoisted.loginImpl.mockRejectedValueOnce(httpErr(401, { detail: 'totp_required' }))
    renderLogin()
    await submitPassword()
    expect(host.textContent).not.toMatch(/could not sign in|no se pudo iniciar|connexion impossible|anmeldung fehlgeschlagen/i)
    hoisted.loginImpl.mockRejectedValueOnce(httpErr(401, { detail: 'Invalid one-time code' }))
    const codeInput = host.querySelector('#swg-one-time') || host.querySelector('[name="totp_code"]')
    setInputValue(codeInput, '000000')
    await act(async () => {
      host.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    })
    expect(host.textContent).toMatch(/could not sign in|invalid|incorrect|رمز|コード/i)
  })

  it('shows the wait from Retry-After when throttled', async () => {
    hoisted.loginImpl.mockRejectedValueOnce(
      httpErr(429, { detail: 'Too many failed sign-ins from this address; try again later' }, { 'retry-after': '42' }),
    )
    renderLogin()
    await submitPassword()
    expect(host.textContent).toContain('42s')
  })

  it('opens enrolment when totp_enrollment_required returns a token (token not stored)', async () => {
    hoisted.loginImpl.mockRejectedValueOnce(
      httpErr(401, { detail: 'totp_enrollment_required', enrollment_token: 'enrol-secret-token' }),
    )
    const { totpEnrollRequest } = await import('./signInApi.js')
    totpEnrollRequest.mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXP',
      otpauth_uri: 'otpauth://totp/Amastan:alice?secret=JBSWY3DPEHPK3PXP',
    })
    renderLogin()
    await submitPassword()
    // enrolment panel loading or secret
    expect(host.textContent.toLowerCase()).toMatch(/two-step|deux|zwei|dois|二|خطوتين|enrol|set up|configur/i)
    for (const call of setItemSpy.mock.calls) {
      expect(call.map(String).join(' ')).not.toContain('enrol-secret-token')
      expect(call.map(String).join(' ')).not.toContain('JBSWY3DPEHPK3PXP')
    }
  })

  it('opens forced password change on password_change_required', async () => {
    hoisted.loginImpl.mockRejectedValueOnce(httpErr(403, { detail: 'password_change_required' }))
    renderLogin()
    await submitPassword()
    expect(host.querySelector('[data-testid="forced-password-change"]')).toBeTruthy()
  })
})
