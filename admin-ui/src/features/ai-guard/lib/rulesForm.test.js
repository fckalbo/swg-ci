import { describe, expect, it } from 'vitest'
import { allowedActions, exceptionDaysError, previewOver, resultKey, rulesErrorKey, validatePhrases } from './rulesForm.js'

const AF = {
  card_number: ['allow', 'warn', 'block'],
  business_id: ['allow', 'warn'],
  classification: ['allow', 'warn'],
}

describe('rulesForm', () => {
  it('company registration numbers offer allow and warn only', () =>
    expect(allowedActions('business_id', AF)).toEqual(['allow', 'warn']))
  it('an unknown type offers nothing', () => expect(allowedActions('nope', AF)).toEqual([]))
  it.each([
    ['', 'none'],
    ['  \n  ', 'none'],
    ['a', 'too_short'],
    ['x'.repeat(65), 'too_long'],
    [Array(21).fill('ok').join('\n'), 'too_many'],
    ['ok\n  fine phrase  \n\n', ''],
  ])('phrases %j -> %s', (text, error) => expect(validatePhrases(text).error).toBe(error))
  it('trims phrases and drops blank lines', () =>
    expect(validatePhrases(' one \n\n two ').phrases).toEqual(['one', 'two']))
  it.each([[0, 'range'], [91, 'range'], [1.5, 'range'], ['x', 'range'], [1, ''], [90, ''], [30, '']])(
    'exception days %j -> %j', (d, e) => expect(exceptionDaysError(d)).toBe(e))
  it('preview over follows preview_since, falling back to created_at', () => {
    const now = Date.now()
    const day = 86400
    const at = (d) => now / 1000 - d * day
    expect(previewOver({ state: 'preview', created_at: at(20), preview_since: at(1) }, now)).toBe(false)
    expect(previewOver({ state: 'preview', created_at: at(1), preview_since: at(9) }, now)).toBe(true)
    expect(previewOver({ state: 'preview', created_at: at(9) }, now)).toBe(true)
    expect(previewOver({ state: 'enforce', created_at: at(20), preview_since: at(20) }, now)).toBe(false)
  })
  it('maps server error codes to message keys', () => {
    const err = (status, code, extra = {}) => ({ response: { status, data: { detail: { code, ...extra } } } })
    expect(rulesErrorKey(err(422, 'too_many_rules', { limit: 200 }))).toEqual({ key: 'ai.rules.errors.too_many_rules', params: { limit: 200 } })
    expect(rulesErrorKey(err(503, 'directory_unreadable')).key).toBe('ai.rules.errors.directory_unreadable')
    expect(rulesErrorKey(err(409, 'stale_revision')).key).toBe('ai.tools.stale')
    expect(rulesErrorKey(err(500, 'weird'))).toBeNull()
  })
})

describe('resultKey (row 48, m8)', () => {
  const now = 1_800_000_000_000
  const at = (days) => now / 1000 - days * 86400
  it('names the preview start when it is less than 7 days old', () => {
    expect(resultKey({ state: 'preview', created_at: at(20), preview_since: at(1) }, now)).toBe('resultSincePreview')
    expect(resultKey({ state: 'preview', created_at: at(20), preview_since: at(9) }, now)).toBe('result')
    expect(resultKey({ state: 'preview', created_at: at(2) }, now)).toBe('resultSincePreview')
  })
  it('an enforced rule reads what it did, since it was enforced', () => {
    expect(resultKey({ state: 'enforce', created_at: at(20), preview_since: at(20), enforced_at: at(1) }, now))
      .toBe('resultEnforcedSince')
    expect(resultKey({ state: 'enforce', created_at: at(20), preview_since: at(20), enforced_at: at(9) }, now))
      .toBe('resultEnforced')
    expect(resultKey({ state: 'enforce', created_at: at(20), preview_since: at(20), enforced_at: null }, now)).toBe('result')
  })
})
