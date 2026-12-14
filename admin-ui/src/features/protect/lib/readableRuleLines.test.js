import { describe, expect, it } from 'vitest'
import { buildReadablePreviewLines } from './readableRuleLines.js'

describe('readableRuleLines', () => {
  it('builds block and allow sentences', () => {
    const lines = buildReadablePreviewLines(
      { block: ['evil.example'], allow: ['slack.com'] },
      (key, opts) => `${key}:${opts?.host || ''}`,
    )
    expect(lines).toContain('readableRules.lineBlock:evil.example')
    expect(lines).toContain('readableRules.lineAllow:slack.com')
  })
})
