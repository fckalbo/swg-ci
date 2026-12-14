import { describe, expect, it } from 'vitest'
import {
  CLASSIFY_DATAPLANE_PATH,
  TEST_URL_CANARY_PATH,
  buildTestUrlCanaryRequest,
  normalizeTestUrl,
} from './testUrlCanary.js'

describe('normalizeTestUrl', () => {
  it('rejects empty and whitespace (old client-side guard)', () => {
    expect(normalizeTestUrl('')).toBe('')
    expect(normalizeTestUrl('   ')).toBe('')
  })

  it('keeps an explicit http(s) scheme', () => {
    expect(normalizeTestUrl('https://example.com/path')).toBe('https://example.com/path')
    expect(normalizeTestUrl('http://intranet.local')).toBe('http://intranet.local')
  })

  it('adds https when the operator types a hostname only', () => {
    expect(normalizeTestUrl('example.com')).toBe('https://example.com')
  })
})

describe('buildTestUrlCanaryRequest', () => {
  it('refuses an empty URL before any network call', () => {
    expect(buildTestUrlCanaryRequest({ urlInput: '', isAuthenticated: true })).toEqual({
      ok: false,
      error: 'empty',
    })
  })

  it('refuses a signed-out session (old sign-in guard)', () => {
    expect(
      buildTestUrlCanaryRequest({ urlInput: 'example.com', isAuthenticated: false }),
    ).toEqual({ ok: false, error: 'auth' })
  })

  it('routes a signed-in admin to GET /admin/classify/test-canary', () => {
    const req = buildTestUrlCanaryRequest({
      urlInput: 'example.com',
      isAuthenticated: true,
    })
    expect(req.ok).toBe(true)
    expect(req.method).toBe('GET')
    expect(req.path).toBe(TEST_URL_CANARY_PATH)
    expect(req.displayUrl).toBe('https://example.com')
    expect(req.path).toBe('/admin/classify/test-canary')
    expect(req.path.endsWith(CLASSIFY_DATAPLANE_PATH)).toBe(false)
    expect(req).not.toHaveProperty('jwt_token')
    expect(req.method).not.toBe('POST')
  })
})
