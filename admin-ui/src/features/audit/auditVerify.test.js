import { describe, expect, it } from 'vitest'
import {
  AUDIT_VERIFY_LEGACY_PATH,
  AUDIT_VERIFY_PATH,
  buildAuditVerifyRequest,
  mapAuditVerifyFailure,
  summariseAuditVerify,
} from './auditVerify.js'

// W6-R item 1 (founder ruling 2026-12-20, ledger L3141): an unsigned trail cannot be verified.
describe('summariseAuditVerify: an unsigned trail is never ok', () => {
  it('reports the sidecar answer for an unsigned trail as not ok, with its status', () => {
    expect(summariseAuditVerify({ ok: false, status: 'unsigned', issues: [] })).toMatchObject({
      ok: false,
      status: 'unsigned',
    })
  })

  it('never turns unsigned into ok, even when an older sidecar said ok: true', () => {
    expect(summariseAuditVerify({ ok: true, status: 'unsigned' })).toMatchObject({ ok: false, status: 'unsigned' })
    expect(
      summariseAuditVerify({ ok: true, issues: [{ reason: '_status', status: 'unsigned' }] }),
    ).toMatchObject({ ok: false, status: 'unsigned' })
  })

  it('keeps intact and empty ok (a box with a key)', () => {
    expect(summariseAuditVerify({ ok: true, status: 'intact' })).toMatchObject({ ok: true, status: 'intact' })
    expect(summariseAuditVerify({ ok: true, status: 'empty' })).toMatchObject({ ok: true, status: 'empty' })
    expect(
      summariseAuditVerify({ ok: true, issues: [{ reason: '_status', status: 'intact' }] }),
    ).toMatchObject({ ok: true, status: 'intact' })
  })

  it('keeps every failing status not ok, and an answer it cannot read not ok', () => {
    for (const status of ['key_missing', 'tampered', 'other_key', 'head_lagging', 'incomplete']) {
      expect(summariseAuditVerify({ ok: false, status }).ok, status).toBe(false)
    }
    expect(summariseAuditVerify(null).ok).toBe(false)
    expect(summariseAuditVerify({ ok: 'yes', status: 'intact' }).ok).toBe(false)
  })
})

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
