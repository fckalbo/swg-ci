import { describe, expect, it } from 'vitest'
import { classifyAuthError, formatRetryAfter } from './parseAuthError.js'

function httpErr(status, data, headers = {}) {
  const err = new Error('http')
  err.response = { status, data, headers }
  return err
}

describe('classifyAuthError', () => {
  it('detects totp_required, enrolment, and password_change_required', () => {
    expect(classifyAuthError(httpErr(401, { detail: 'totp_required' })).kind).toBe('totp_required')
    const enrol = classifyAuthError(
      httpErr(401, { detail: 'totp_enrollment_required', enrollment_token: 'tok-1' }),
    )
    expect(enrol.kind).toBe('totp_enrollment_required')
    expect(enrol.enrollmentToken).toBe('tok-1')
    expect(classifyAuthError(httpErr(403, { detail: 'password_change_required' })).kind).toBe(
      'password_change_required',
    )
  })

  it('reads Retry-After for throttling', () => {
    const c = classifyAuthError(
      httpErr(429, { detail: 'Too many failed sign-ins from this address; try again later' }, { 'retry-after': '45' }),
    )
    expect(c.kind).toBe('throttled')
    expect(c.retryAfterSeconds).toBe(45)
    expect(formatRetryAfter(45)).toBe('45s')
    expect(formatRetryAfter(90)).toBe('1m 30s')
  })

  it('maps the second-step decrypt 503 and account-store 503', () => {
    expect(
      classifyAuthError(
        httpErr(503, {
          detail:
            'The second step cannot be checked on this appliance (authenticator secrets cannot be unwrapped).',
        }),
      ).kind,
    ).toBe('second_step_unavailable')
    expect(
      classifyAuthError(httpErr(503, { detail: 'Authentication store temporarily unavailable' })).kind,
    ).toBe('account_store_unavailable')
  })
})
