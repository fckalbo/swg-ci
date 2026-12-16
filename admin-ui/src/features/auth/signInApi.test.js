// @vitest-environment node
import { describe, expect, it, vi } from 'vitest'

const created = vi.hoisted(() => ({ configs: [], posts: [], puts: [] }))

vi.mock('axios', () => ({
  default: {
    create: vi.fn((cfg) => {
      created.configs.push(cfg)
      return {
        post: vi.fn(async (url, body) => {
          created.posts.push({ url, body })
          return { data: { session: true } }
        }),
        put: vi.fn(async (url, body) => {
          created.puts.push({ url, body })
          return { data: { ok: true } }
        }),
      }
    }),
  },
}))

const {
  passwordLoginRequest,
  ssoSessionRequest,
  totpEnrollRequest,
  totpConfirmEnrollmentRequest,
  totpCompleteEnrollmentRequest,
  totpRegenerateRecoveryRequest,
  forcedPasswordChangeRequest,
} = await import('./signInApi.js')

describe('console sign-in requests (W2-E / W2-F)', () => {
  it('outlast the 30 s per-account delay so a throttled account can still sign in (F-035)', () => {
    expect(created.configs).toHaveLength(1)
    expect(created.configs[0].timeout).toBeGreaterThan(30_000 + 5_000)
    expect(created.configs[0].withCredentials).toBe(true)
    expect(created.configs[0].headers?.Authorization).toBeUndefined()
  })

  it('posts password sign-in, enrolment, forced change and the one-time SSO exchange', async () => {
    created.posts.length = 0
    await passwordLoginRequest({ username: 'u', password: 'p', totp_code: '123456' })
    await passwordLoginRequest({ username: 'u', password: 'p', recovery_code: 'AAAA-BBBB' })
    await totpEnrollRequest({ enrollment_token: 'tok' })
    await totpConfirmEnrollmentRequest({ enrollment_token: 'tok', totp_code: '123456' })
    await totpCompleteEnrollmentRequest({ completion_token: 'done' })
    await totpRegenerateRecoveryRequest({ totp_code: '123456' })
    await forcedPasswordChangeRequest({
      username: 'u',
      current_password: 'temp-password1',
      new_password: 'new-strong-pass',
    })
    await ssoSessionRequest('tok', 'rt')
    await ssoSessionRequest('tok2')
    expect(created.posts.map((p) => p.url)).toEqual([
      '/api/auth/login',
      '/api/auth/login',
      '/api/auth/totp/enroll',
      '/api/auth/totp/confirm-enrollment',
      '/api/auth/totp/complete-enrollment',
      '/api/auth/totp/regenerate-recovery-codes',
      '/api/auth/forced-password-change',
      '/api/auth/sso-session',
      '/api/auth/sso-session',
    ])
    expect(created.posts[0].body).toEqual({ username: 'u', password: 'p', totp_code: '123456' })
    expect(created.posts[1].body).toEqual({ username: 'u', password: 'p', recovery_code: 'AAAA-BBBB' })
    // The one-time SSO exchange: with a refresh token, and without one (no refresh_token key at all).
    expect(created.posts[7].body).toStrictEqual({ access_token: 'tok', refresh_token: 'rt' })
    expect(created.posts[8].body).toStrictEqual({ access_token: 'tok2' })
  })
})
