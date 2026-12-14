// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const hoisted = vi.hoisted(() => ({
  loadSignInOptions: vi.fn(),
  resolveOidcAuthority: vi.fn(),
  fetchCalls: [],
}))

vi.mock('@/shared/config/oidc.js', () => ({
  OIDC_ENABLED: true,
  getInitialOidcAuthorityState: () => ({ authority: null }),
  resolveOidcAuthority: (...a) => hoisted.resolveOidcAuthority(...a),
  buildOidcUserManagerSettings: () => ({
    authority: 'https://idp.test/realms/ai-swg',
    client_id: 'admin-ui',
    redirect_uri: 'https://x/callback',
    post_logout_redirect_uri: 'https://x/login',
    response_type: 'code',
    scope: 'openid',
    automaticSilentRenew: false,
    loadUserInfo: false,
  }),
  loadSignInOptions: (...a) => hoisted.loadSignInOptions(...a),
  setRuntimeSsoEnabled: () => {},
  getRuntimeSsoEnabled: () => true,
}))

vi.mock('oidc-client-ts', () => {
  class UserManager {
    async getUser() {
      return null
    }
    async removeUser() {}
    async signinRedirect() {}
    async signoutRedirect() {}
  }
  class InMemoryWebStorage {}
  class WebStorageStateStore {}
  return { UserManager, InMemoryWebStorage, WebStorageStateStore }
})

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => {
      const err = new Error('401')
      err.response = { status: 401 }
      throw err
    }),
  },
  configureApiAuth: () => {},
  configureApiUnauthorized: () => {},
}))

vi.mock('@/shared/lib/authApi.js', () => ({
  logoutRequest: vi.fn(async () => ({})),
}))

const { AuthProvider, useAuth } = await import('./AuthContext.jsx')

let state = null
function Probe() {
  state = useAuth()
  return <div data-testid="probe" />
}

async function flush(n = 15) {
  for (let i = 0; i < n; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

describe('AuthContext SSO discovery states (W2-L re-review)', () => {
  let root
  let container

  beforeEach(() => {
    state = null
    hoisted.loadSignInOptions.mockReset()
    hoisted.resolveOidcAuthority.mockReset()
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    vi.useFakeTimers({ shouldAdvanceTime: true })
  })

  afterEach(() => {
    act(() => root.unmount())
    document.body.innerHTML = ''
    vi.useRealTimers()
  })

  async function renderAuth() {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <AuthProvider>
            <MemoryRouter>
              <Probe />
            </MemoryRouter>
          </AuthProvider>
        </QueryClientProvider>,
      )
    })
    await flush()
  }

  it('off: no authority resolve traffic beyond sign-in-options', async () => {
    hoisted.loadSignInOptions.mockResolvedValue({ sso_enabled: false, sso_unknown: false })
    hoisted.resolveOidcAuthority.mockResolvedValue('https://should-not-run')
    await renderAuth()
    expect(state.hostSsoEnabled).toBe(false)
    expect(state.oidcEnabled).toBe(false)
    expect(state.identityStarting).toBe(false)
    expect(hoisted.resolveOidcAuthority).not.toHaveBeenCalled()
  })

  it('on and found: SSO button ready', async () => {
    hoisted.loadSignInOptions.mockResolvedValue({ sso_enabled: true, sso_unknown: false })
    hoisted.resolveOidcAuthority.mockResolvedValue('https://idp.test/realms/ai-swg')
    await renderAuth()
    expect(state.oidcEnabled).toBe(true)
    expect(state.identityStarting).toBe(false)
    expect(state.identityFailed).toBe(false)
  })

  it('on and starting: discovery empty keeps local-only until found', async () => {
    hoisted.loadSignInOptions.mockResolvedValue({ sso_enabled: true, sso_unknown: false })
    hoisted.resolveOidcAuthority.mockResolvedValue('')
    await renderAuth()
    expect(state.oidcEnabled).toBe(false)
    expect(state.identityStarting).toBe(true)
    expect(state.identityFailed).toBe(false)
  })

  it('on and failed after 3 minutes', async () => {
    hoisted.loadSignInOptions.mockResolvedValue({ sso_enabled: true, sso_unknown: false })
    hoisted.resolveOidcAuthority.mockResolvedValue('')
    await renderAuth()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3 * 60 * 1000 + 1000)
    })
    await flush(5)
    expect(state.identityFailed).toBe(true)
    expect(state.oidcEnabled).toBe(false)
  })
})
