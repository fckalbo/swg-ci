/**
 * C-01 (broken-hunt 2026-12-21): Email links › Test called the setup-wizard canary, which always
 * answers "allow". Each link must go through the real dry-run decision, and a missing verdict or a
 * failed call must show as an error, never as a verdict.
 */
import { describe, expect, it, vi } from 'vitest'
import { checkEmailLinks, EMAIL_LINK_TEST_MAX, EMAIL_LINK_TEST_PATH } from './checkEmailLinks.js'

const fmt = (err) => `ERR:${err?.message ?? 'x'}`

describe('checkEmailLinks', () => {
  it('posts each link to the real dry-run decision, never the canary', async () => {
    const post = vi.fn(async (_path, body) => ({
      data: { verdict: body.url.includes('phish') ? 'block' : 'allow', decided_by: 'block_list', score: 0.9, status: 'ok' },
    }))
    const rows = await checkEmailLinks(['https://phish.test/login', 'https://ok.test/'], { post, formatError: fmt })
    expect(EMAIL_LINK_TEST_PATH).toBe('/admin/classify/test')
    expect(post).toHaveBeenCalledTimes(2)
    for (const call of post.mock.calls) {
      expect(call[0]).toBe('/admin/classify/test')
      expect(call[0]).not.toMatch(/canary/)
    }
    expect(post.mock.calls[0][1]).toEqual({ url: 'https://phish.test/login' })
    expect(rows[0]).toMatchObject({ url: 'https://phish.test/login', verdict: 'block', decidedBy: 'block_list', error: null })
    expect(rows[1]).toMatchObject({ url: 'https://ok.test/', verdict: 'allow', error: null })
  })

  it('shows a failed call as an error, not as a verdict', async () => {
    const post = vi.fn(async () => {
      throw new Error('429 Admin write rate limit exceeded')
    })
    const [row] = await checkEmailLinks(['https://a.test/'], { post, formatError: fmt })
    expect(row.verdict).toBeNull()
    expect(row.error).toEqual({ kind: 'request', message: 'ERR:429 Admin write rate limit exceeded' })
  })

  it('shows an answer without a verdict as an error, never as allow', async () => {
    const post = vi.fn(async () => ({ data: { status: 'ok', score: 0 } }))
    const [row] = await checkEmailLinks(['https://a.test/'], { post, formatError: fmt })
    expect(row.verdict).toBeNull()
    expect(row.error).toEqual({ kind: 'no_verdict' })
  })

  it('keeps "would be checked by the AI" as its own verdict', async () => {
    const post = vi.fn(async () => ({
      data: { verdict: 'would_be_checked_by_ai', decided_by: 'would_be_checked_by_ai', status: 'ok' },
    }))
    const [row] = await checkEmailLinks(['https://new.test/'], { post, formatError: fmt })
    expect(row).toMatchObject({ verdict: 'would_be_checked_by_ai', error: null })
  })

  it(`tests at most ${10} links per message`, async () => {
    const post = vi.fn(async () => ({ data: { verdict: 'allow', status: 'ok' } }))
    const urls = Array.from({ length: 14 }, (_, i) => `https://h${i}.test/`)
    const rows = await checkEmailLinks(urls, { post, formatError: fmt })
    expect(EMAIL_LINK_TEST_MAX).toBe(10)
    expect(rows).toHaveLength(10)
    expect(post).toHaveBeenCalledTimes(10)
  })
})
