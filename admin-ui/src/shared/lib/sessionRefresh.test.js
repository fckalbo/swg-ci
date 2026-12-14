import { describe, expect, it } from 'vitest'
import { buildSessionRefreshBody } from './sessionRefresh.js'

describe('buildSessionRefreshBody', () => {
  it('refreshes a present admin jwt', () => {
    expect(buildSessionRefreshBody({ existingJwt: 'aaa.bbb.ccc' })).toEqual({
      ok: true,
      body: { existing_jwt: 'aaa.bbb.ccc' },
    })
  })

  it('rejects missing and classify-audience tokens', () => {
    expect(buildSessionRefreshBody({ existingJwt: '' })).toEqual({ ok: false, error: 'missing' })
    expect(buildSessionRefreshBody({ existingJwt: 'x', audience: 'swg-classify' })).toEqual({
      ok: false,
      error: 'classify_audience',
    })
  })
})
