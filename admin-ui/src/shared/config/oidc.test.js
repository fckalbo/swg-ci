// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  buildOidcUserManagerSettings,
  getRuntimeSsoEnabled,
  loadRuntimeOidcConfig,
  loadSignInOptions,
  resetOidcRuntimeConfigForTests,
  resolveOidcAuthority,
  sameOriginOidcAuthority,
  setRuntimeSsoEnabled,
} from './oidc.js'

function stubWindow(origin, hostname) {
  vi.stubGlobal(
    'window',
    Object.freeze({
      location: Object.freeze({
        origin,
        hostname,
        protocol: origin.startsWith('https') ? 'https:' : 'http:',
      }),
      history: { pushState: vi.fn() },
    })
  )
}

describe('oidc authority resolution', () => {
  beforeEach(() => {
    resetOidcRuntimeConfigForTests()
    vi.stubGlobal('fetch', vi.fn())
    stubWindow('https://swg-admin.example:8443', 'swg-admin.example')
  })

  afterEach(() => {
    resetOidcRuntimeConfigForTests()
    vi.unstubAllGlobals()
  })

  it('defaults to same-origin issuer path on the appliance host', () => {
    expect(sameOriginOidcAuthority()).toBe('https://swg-admin.example:8443/realms/ai-swg')
  })

  it('uses /config.json oidcAuthority when discovery succeeds', async () => {
    const override = 'https://mgmt.local:8443/realms/ai-swg'
    fetch.mockImplementation(async (url) => {
      if (String(url).endsWith('/config.json')) {
        return {
          ok: true,
          headers: { get: () => 'application/json' },
          json: async () => ({ oidcAuthority: override }),
        }
      }
      return {
        ok: true,
        headers: { get: () => 'application/json' },
        json: async () => ({
          issuer: override,
          authorization_endpoint: `${override}/protocol/openid-connect/auth`,
          token_endpoint: `${override}/protocol/openid-connect/token`,
        }),
      }
    })
    await loadRuntimeOidcConfig()
    const authority = await resolveOidcAuthority()
    expect(authority).toBe(override)
  })

  it('resolves same-origin issuer when /config.json is absent', async () => {
    const issuer = 'https://swg-admin.example:8443/realms/ai-swg'
    fetch.mockImplementation(async (url) => {
      const u = String(url)
      if (u.endsWith('/config.json')) {
        return { ok: false, headers: { get: () => '' } }
      }
      if (u.includes('/.well-known/openid-configuration')) {
        return {
          ok: true,
          headers: { get: () => 'application/json' },
          json: async () => ({
            issuer,
            authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
            token_endpoint: `${issuer}/protocol/openid-connect/token`,
          }),
        }
      }
      return { ok: false, headers: { get: () => '' } }
    })
    const authority = await resolveOidcAuthority()
    expect(authority).toBe(issuer)
  })

  it('falls back to localhost dev probe ports when on vite localhost', async () => {
    resetOidcRuntimeConfigForTests()
    vi.stubGlobal('fetch', vi.fn())
    stubWindow('http://localhost:5173', 'localhost')
    const devIssuer = 'http://localhost:8090/realms/ai-swg'
    fetch.mockImplementation(async (url) => {
      const u = String(url)
      if (u.includes('/config.json')) {
        return { ok: false, headers: { get: () => '' } }
      }
      if (u.includes('/__oidc_probe/8090')) {
        return {
          ok: true,
          headers: { get: () => 'application/json' },
          json: async () => ({
            issuer: devIssuer,
            authorization_endpoint: `${devIssuer}/protocol/openid-connect/auth`,
            token_endpoint: `${devIssuer}/protocol/openid-connect/token`,
          }),
        }
      }
      return { ok: false, headers: { get: () => '' } }
    })
    const authority = await resolveOidcAuthority()
    expect(authority).toBe(devIssuer)
  })
})

describe('OIDC tokens stay out of browser storage (W2-E F-081)', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('keeps the OIDC user in memory only and does not renew it', async () => {
    const sessionStorage = { getItem: vi.fn(), setItem: vi.fn(), removeItem: vi.fn(), key: vi.fn(), length: 0 }
    vi.stubGlobal('window', {
      location: { origin: 'https://swg-admin.example:8443', hostname: 'swg-admin.example', protocol: 'https:' },
      sessionStorage,
    })
    const settings = buildOidcUserManagerSettings('https://swg-admin.example:8443/realms/ai-swg')
    expect(settings.automaticSilentRenew).toBe(false)
    expect(settings.userStore).toBeTruthy()
    await settings.userStore.set('user:test', 'value')
    expect(sessionStorage.setItem).not.toHaveBeenCalled()
  })
})


describe('runtime SSO gate (W2-L)', () => {
  beforeEach(() => {
    resetOidcRuntimeConfigForTests()
    vi.stubGlobal('fetch', vi.fn())
    stubWindow('https://swg-admin.example:8443', 'swg-admin.example')
  })

  afterEach(() => {
    resetOidcRuntimeConfigForTests()
    vi.unstubAllGlobals()
  })

  it('does not probe realms when runtime SSO is off', async () => {
    setRuntimeSsoEnabled(false)
    const authority = await resolveOidcAuthority()
    expect(authority).toBe('')
    expect(fetch).not.toHaveBeenCalled()
  })

  it('does not fall back to baked :8090 when discovery fails and SSO is on', async () => {
    setRuntimeSsoEnabled(true)
    fetch.mockImplementation(async () => ({ ok: false, headers: { get: () => '' } }))
    const authority = await resolveOidcAuthority()
    expect(authority).toBe('')
  })

  it('loadSignInOptions fails closed to SSO off', async () => {
    fetch.mockImplementation(async () => {
      throw new Error('network')
    })
    const opts = await loadSignInOptions()
    expect(opts.sso_enabled).toBe(false)
    expect(getRuntimeSsoEnabled()).toBe(false)
  })
})
