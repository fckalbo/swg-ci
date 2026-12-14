import { describe, expect, it } from 'vitest'
import { apiErrorHonesty, formatApiError } from './formatApiError.js'

describe('formatApiError', () => {
  it('returns string response bodies', () => {
    expect(formatApiError({ response: { data: 'Forbidden' } })).toBe('Forbidden')
  })

  it('returns detail string from FastAPI', () => {
    expect(formatApiError({ response: { data: { detail: 'Not found' } } })).toBe('Not found')
  })

  it('joins validation detail array', () => {
    const err = {
      response: {
        data: { detail: [{ msg: 'field required' }, { msg: 'invalid email' }] },
      },
    }
    expect(formatApiError(err)).toBe('field required, invalid email')
  })

  it('renders honesty object instead of [object Object]', () => {
    const err = {
      response: {
        data: {
          detail: {
            error: 'not_configured',
            honesty: 'FF off — pack not accepted.',
          },
        },
      },
    }
    expect(formatApiError(err)).toBe('not_configured: FF off — pack not accepted.')
    expect(formatApiError(err)).not.toContain('[object Object]')
  })

  it('falls back to message then generic', () => {
    expect(formatApiError({ message: 'Network Error' })).toBe('Network Error')
    expect(formatApiError({})).toBe('Request failed')
  })
})

describe('apiErrorHonesty', () => {
  it('maps not_configured to warn tone', () => {
    const h = apiErrorHonesty({
      response: { data: { detail: { error: 'not_configured', honesty: 'idle' } } },
    })
    expect(h).toEqual({ code: 'not_configured', honesty: 'idle', tone: 'warn' })
  })

  it('maps other codes to bad tone', () => {
    const h = apiErrorHonesty({
      response: { data: { detail: { error: 'forbidden', honesty: 'no role' } } },
    })
    expect(h?.tone).toBe('bad')
  })

  it('returns null for string detail', () => {
    expect(apiErrorHonesty({ response: { data: { detail: 'nope' } } })).toBeNull()
  })
})
