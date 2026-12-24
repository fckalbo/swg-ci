// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

// W9-4 §2 step 5: "Sign in with <display name>" when the company provider is enabled and applied
// (GET /api/auth/broker-sign-in). The button hands the sidecar's `authorize` to beginOidcLogin
// unchanged. Local sign-in stays on the page whatever the provider does.

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({
  state: null,
  stateError: null,
  stateCalls: 0,
  beginOidcLogin: vi.fn(async () => {}),
  oidcEnabled: true,
}))

vi.mock('./brokerSignIn.js', async (importOriginal) => {
  const real = await importOriginal()
  return {
    ...real,
    getBrokerSignInState: async () => {
      hoisted.stateCalls += 1
      if (hoisted.stateError) throw hoisted.stateError
      return hoisted.state
    },
  }
})

vi.mock('./signInApi.js', () => ({
  passwordLoginRequest: vi.fn(),
  totpEnrollRequest: vi.fn(),
  totpConfirmEnrollmentRequest: vi.fn(),
  totpCompleteEnrollmentRequest: vi.fn(),
  totpRegenerateRecoveryRequest: vi.fn(),
  forcedPasswordChangeRequest: vi.fn(),
  ssoSessionRequest: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    applySessionLogin: vi.fn(),
    isAuthenticated: false,
    hydrated: true,
    beginOidcLogin: hoisted.beginOidcLogin,
    oidcEnabled: hoisted.oidcEnabled,
    identityStarting: false,
    identityFailed: false,
    hostSsoEnabled: hoisted.oidcEnabled,
    ssoUnknown: false,
    signOut: vi.fn(),
    user: null,
  }),
}))

const { default: LoginFeature } = await import('./Login.jsx')

const ENABLED = {
  enabled: true,
  display_name: 'Corp',
  alias: 'corp-idp',
  reachable: true,
  reachable_source: 'last_test',
  local_sign_in: true,
  authorize: { kc_idp_hint: 'corp-idp', max_age: 3600 },
}

async function flush(n = 10) {
  for (let i = 0; i < n; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

describe('Login: company sign-in button (W9-4)', () => {
  let host
  let root

  beforeEach(() => {
    hoisted.state = null
    hoisted.stateError = null
    hoisted.stateCalls = 0
    hoisted.oidcEnabled = true
    hoisted.beginOidcLogin.mockClear()
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  async function render() {
    await act(async () => {
      root.render(
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <MemoryRouter initialEntries={['/login']}>
            <Routes>
              <Route path="/login" element={<LoginFeature />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    await flush()
  }

  const button = () => host.querySelector('[data-testid="broker-sign-in"]')

  it('offers the provider by name and passes authorize unchanged', async () => {
    hoisted.state = ENABLED
    await render()
    expect(button()).toBeTruthy()
    expect(button().textContent).toContain('Corp')
    await act(async () => {
      button().click()
    })
    expect(hoisted.beginOidcLogin).toHaveBeenCalledWith({ kc_idp_hint: 'corp-idp', max_age: 3600 })
    expect(host.querySelector('[data-testid="login-form"]')).toBeTruthy()
  })

  it('says when the last Test did not reach the provider, and still offers it', async () => {
    hoisted.state = { ...ENABLED, reachable: false }
    await render()
    expect(button()).toBeTruthy()
    expect(host.querySelector('[data-testid="broker-unreached"]')).toBeTruthy()
  })

  it.each([
    ['disabled', { ...ENABLED, enabled: false, authorize: null }],
    ['no authorize', { ...ENABLED, authorize: null }],
  ])('no button when %s', async (_name, state) => {
    hoisted.state = state
    await render()
    expect(button()).toBeNull()
    expect(host.querySelector('[data-testid="login-form"]')).toBeTruthy()
  })

  it('no button when the state cannot be read', async () => {
    hoisted.stateError = new Error('network')
    await render()
    expect(button()).toBeNull()
    expect(host.querySelector('[data-testid="login-form"]')).toBeTruthy()
  })

  it('single sign-on off: the state is not even asked for', async () => {
    hoisted.oidcEnabled = false
    hoisted.state = ENABLED
    await render()
    expect(hoisted.stateCalls).toBe(0)
    expect(button()).toBeNull()
  })
})
