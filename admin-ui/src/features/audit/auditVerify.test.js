import { describe, expect, it } from 'vitest'
import {
  AUDIT_VERIFY_LEGACY_PATH,
  AUDIT_VERIFY_PATH,
  buildAuditVerifyRequest,
  mapAuditVerifyFailure,
} from './auditVerify.js'

describe('buildAuditVerifyRequest', () => {
  it('routes a signed-in admin to GET /admin/audit/verify', () => {
    const req = buildAuditVerifyRequest({ isAuthenticated: true })
    expect(req.ok).toBe(true)
    expect(req.method).toBe('GET')
    expect(req.path).toBe(AUDIT_VERIFY_PATH)
    expect(req.path).toBe('/admin/audit/verify')
    expect(req.path).not.toBe(AUDIT_VERIFY_LEGACY_PATH)
    expect(req.path).not.toContain('/api/admin/audit/verify')
  })

  it('refuses a signed-out session before any network call', () => {
    expect(buildAuditVerifyRequest({ isAuthenticated: false })).toEqual({
      ok: false,
      error: 'auth',
    })
  })
})

describe('mapAuditVerifyFailure', () => {
  it('maps 401 to auth', () => {
    const mapped = mapAuditVerifyFailure({ response: { status: 401 }, message: 'Unauthorized' })
    expect(mapped.ok).toBe(false)
    expect(mapped.error).toBe('auth')
  })

  it('maps 404 (legacy path) to not_found', () => {
    const mapped = mapAuditVerifyFailure({ response: { status: 404 }, message: 'Not Found' })
    expect(mapped.ok).toBe(false)
    expect(mapped.error).toBe('not_found')
  })

  it('maps network errors to issues', () => {
    const mapped = mapAuditVerifyFailure({ message: 'Network Error' })
    expect(mapped.ok).toBe(false)
    expect(mapped.issues[0].message).toBe('Network Error')
  })
})
