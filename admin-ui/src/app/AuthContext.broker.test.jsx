// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// W9-4 §4.1 (ruling R2d): beginOidcLogin(authorize) hands the sidecar's `authorize`
// ({kc_idp_hint, max_age}) to signinRedirect unchanged; without it the plain SSO sign-in is as before.

const hoisted = vi.hoisted(() => ({ redirects: [] }))

vi.mock('@/shared/config/oidc.js', () => ({
  OIDC_ENABLED: true,
  getInitialOidcAuthorityState: () => ({ authority: null }),
  resolveOidcAuthority: async () => 'https://idp.test/realms/ai-swg',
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
  loadSignInOptions: async () => ({ sso_enabled: true, sso_unknown: false }),
  setRuntimeSsoEnabled: () => {},
  getRuntimeSsoEnabled: () => true,
}))

vi.mock('oidc-client-ts', () => {
  class UserManager {
    async getUser() {
      return null
    }
    async removeUser() {}
    async signinRedirect(args) {
      hoisted.redirects.push(args)
    }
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
  return null
}

async function flush(n = 10) {
  for (let i = 0; i < n; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

describe('AuthContext brokered sign-in pass-through (W9-4)', () => {
  let root
  let container

  beforeEach(async () => {
    hoisted.redirects.length = 0
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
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
  })

  afterEach(() => {
    act(() => root.unmount())
    document.body.innerHTML = ''
  })

  it('plain SSO sign-in sends no broker parameter', async () => {
    await act(async () => {
      await state.beginOidcLogin()
    })
    expect(hoisted.redirects).toHaveLength(1)
    expect(hoisted.redirects[0]).toEqual({ redirect_uri: `${window.location.origin}/callback` })
  })

  it('company sign-in passes kc_idp_hint and max_age unchanged', async () => {
    await act(async () => {
      await state.beginOidcLogin({ kc_idp_hint: 'corp-idp', max_age: 3600 })
    })
    expect(hoisted.redirects).toEqual([
      {
        redirect_uri: `${window.location.origin}/callback`,
        extraQueryParams: { kc_idp_hint: 'corp-idp' },
        max_age: 3600,
      },
    ])
  })

  it('a malformed authorize starts nothing', async () => {
    let failed = null
    await act(async () => {
      try {
        await state.beginOidcLogin({ kc_idp_hint: 'corp-idp' })
      } catch (err) {
        failed = err
      }
    })
    expect(failed).toBeTruthy()
    expect(hoisted.redirects).toHaveLength(0)
  })
})
