import { describe, expect, it } from 'vitest'
import { spaProxyBypass } from './vite-spa-proxy-bypass.js'

function req({ url, method = 'GET', accept = 'text/html' } = {}) {
  return {
    url,
    method,
    headers: accept != null ? { accept } : {},
  }
}

describe('spaProxyBypass', () => {
  const bypass = spaProxyBypass(['/admin', '/admins', '/admin-changes', '/administration', '/appeals'])

  it('serves index.html for exact SPA paths on HTML navigation', () => {
    expect(bypass(req({ url: '/admin' }))).toBe('/index.html')
    expect(bypass(req({ url: '/appeals' }))).toBe('/index.html')
  })

  it('serves index.html for SPA sub-routes on HTML navigation', () => {
    expect(bypass(req({ url: '/admin/settings' }))).toBe('/index.html')
    expect(bypass(req({ url: '/appeals/pending' }))).toBe('/index.html')
  })

  it('does not treat unrelated prefixes as SPA routes', () => {
    expect(bypass(req({ url: '/administrator' }))).toBeUndefined()
    expect(bypass(req({ url: '/appeal' }))).toBeUndefined()
  })

  it('serves index.html for Ksar admin word routes that share the /admin proxy prefix', () => {
    expect(bypass(req({ url: '/admins' }))).toBe('/index.html')
    expect(bypass(req({ url: '/admin-changes' }))).toBe('/index.html')
    expect(bypass(req({ url: '/administration/users' }))).toBe('/index.html')
  })

  it('proxies sidecar API paths when Accept is JSON', () => {
    expect(bypass(req({ url: '/admin/users', accept: 'application/json' }))).toBeUndefined()
    expect(bypass(req({ url: '/admin/network/status', accept: 'application/json' }))).toBeUndefined()
  })

  it('does not bypass non-GET requests', () => {
    expect(bypass(req({ url: '/admin', method: 'POST' }))).toBeUndefined()
    expect(bypass(req({ url: '/admin/users', method: 'DELETE', accept: 'application/json' }))).toBeUndefined()
  })
})
