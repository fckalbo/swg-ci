// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

// W2-E F-081: after the OIDC redirect the console exchanges the access token once for the
// HttpOnly session cookie (POST /api/auth/sso-session) and keeps no bearer token.
const ACCESS_TOKEN = 'oidc-access-token-under-test'
const REFRESH_TOKEN = 'oidc-refresh-token-under-test'

const hoisted = vi.hoisted(() => ({
  posts: [],
  apiModes: [],
  removeUser: vi.fn(async () => {}),
  loaded: [],
}))

vi.mock('axios', () => {
  const instance = () => ({
    post: vi.fn(async (url, body) => {
      hoisted.posts.push({ url, body })
      if (url === '/api/auth/sso-session') {
        return {
          data: {
            session: true,
            expires_in: 28800,
            user: {
              user_id: 'kc-uuid',
              username: 'kc-super',
              roles: ['superadmin'],
              tenant_id: 'global',
              method: 'sso',
            },
          },
        }
      }
      return { data: {} }
    }),
    get: vi.fn(async () => ({ data: {} })),
    interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
  })
  return { default: { create: vi.fn(instance) } }
})

vi.mock('oidc-client-ts', () => {
  class UserManager {
    constructor() {
      this.events = {
        addUserLoaded: (fn) => hoisted.loaded.push(fn),
        removeUserLoaded: () => {},
        addUserUnloaded: () => {},
        removeUserUnloaded: () => {},
        addAccessTokenExpiring: () => {},
        removeAccessTokenExpiring: () => {},
      }
    }
    async signinRedirectCallback() {
      const user = {
        access_token: ACCESS_TOKEN,
        refresh_token: REFRESH_TOKEN,
        profile: { sub: 'kc-uuid', preferred_username: 'kc-super' },
      }
      // Like the library: listeners hear about the new user before the promise resolves.
      hoisted.loaded.forEach((fn) => fn(user))
      return user
    }
    async getUser() {
      return null
    }
    async removeUser() {
      return hoisted.removeUser()
    }
    async signoutRedirect() {}
  }
  class InMemoryWebStorage {}
  class WebStorageStateStore {}
  return { UserManager, InMemoryWebStorage, WebStorageStateStore }
})

vi.mock('@/shared/config/oidc.js', () => ({
  OIDC_ENABLED: true,
  getInitialOidcAuthorityState: () => ({ authority: 'https://idp.test/realms/ai-swg' }),
  resolveOidcAuthority: async () => 'https://idp.test/realms/ai-swg',
  buildOidcUserManagerSettings: () => ({}),
  loadSignInOptions: async () => ({
    sso_enabled: true,
    oidc_configured: true,
    host_setting: 'SWG_SSO_ENABLED',
    change_via: 'amastan-priv runtime-set SWG_SSO_ENABLED=1 && amastan-priv stack-restart',
  }),
  setRuntimeSsoEnabled: () => {},
  getRuntimeSsoEnabled: () => true,
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => {
      const err = new Error('401')
      err.response = { status: 401 }
      throw err
    }),
    post: vi.fn(async () => ({ data: {} })),
  },
  configureApiAuth: (opts) => {
    hoisted.apiModes.push({ mode: opts?.mode, token: opts?.getToken ? opts.getToken() : '' })
  },
  configureApiUnauthorized: () => {},
}))

vi.mock('@/shared/lib/authApi.js', () => ({
  logoutRequest: vi.fn(async () => ({})),
  loginRequest: vi.fn(async () => ({})),
}))

vi.mock('@/features/people/sign-in/SignInLayout.jsx', () => ({
  SignInLayout: ({ children }) => <div>{children}</div>,
}))

const { AuthProvider, useAuth } = await import('@/app/AuthContext.jsx')
const { default: CallbackFeature } = await import('./Callback.jsx')

let state = null
function Probe() {
  state = useAuth()
  return <div data-testid="home">home</div>
}

async function flush() {
  for (let i = 0; i < 20; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

describe('OIDC callback exchanges the token for the session cookie (F-081)', () => {
  let root
  let container

  beforeEach(() => {
    hoisted.posts.length = 0
    hoisted.apiModes.length = 0
    hoisted.loaded.length = 0
    hoisted.removeUser.mockClear()
    state = null
    window.sessionStorage.clear()
    window.localStorage.clear()
    window.history.replaceState(null, '', '/callback?code=abc&state=xyz')
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
  })

  afterEach(() => {
    act(() => root.unmount())
    document.body.innerHTML = ''
  })

  it('posts the access token to /api/auth/sso-session and keeps no bearer token', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <AuthProvider>
            <MemoryRouter initialEntries={['/callback?code=abc&state=xyz']}>
              <Routes>
                <Route path="/callback" element={<CallbackFeature />} />
                <Route path="/" element={<Probe />} />
                <Route path="/login" element={<div data-testid="login">login</div>} />
              </Routes>
            </MemoryRouter>
          </AuthProvider>
        </QueryClientProvider>,
      )
    })
    await flush()

    const exchange = hoisted.posts.filter((p) => p.url === '/api/auth/sso-session')
    expect(exchange).toHaveLength(1)
    // Fix round 1 (review P2-3): the refresh token goes to the sidecar once, for the 5-minute re-check.
    expect(exchange[0].body).toEqual({ access_token: ACCESS_TOKEN, refresh_token: REFRESH_TOKEN })

    // Landed on the console as a cookie session.
    expect(container.querySelector('[data-testid="home"]')).not.toBeNull()
    expect(state.authSource).toBe('session')
    expect(state.accessToken).toBe('')
    expect(state.user?.roles).toEqual(['superadmin'])
    // Review P4-3: the id is the subject, as after a reload (auth-check), not the display name.
    expect(state.user?.id).toBe('kc-uuid')
    expect(state.user?.name).toBe('kc-super')

    // The API client never ran in bearer mode with the OIDC token.
    expect(hoisted.apiModes.some((m) => m.mode === 'bearer')).toBe(false)
    expect(hoisted.apiModes.some((m) => m.token === ACCESS_TOKEN)).toBe(false)
    expect(hoisted.apiModes.at(-1)).toEqual({ mode: 'session', token: '' })

    // The OIDC user (with its tokens) is dropped, and nothing token-like is left in storage.
    expect(hoisted.removeUser).toHaveBeenCalled()
    const stored = JSON.stringify({ ...window.sessionStorage }) + JSON.stringify({ ...window.localStorage })
    expect(stored).not.toContain(ACCESS_TOKEN)
    expect(stored).not.toContain(REFRESH_TOKEN)
  })
})
