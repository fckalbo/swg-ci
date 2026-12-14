import { describe, expect, it } from 'vitest'
import { casbActionLabelKey, casbRuleAction, validateRuleHost } from './casbRuleForm.js'

describe('validateRuleHost', () => {
  it('rejects empty and invalid hosts', () => {
    expect(validateRuleHost('').ok).toBe(false)
    expect(validateRuleHost('bad host').ok).toBe(false)
    expect(validateRuleHost('drive.google.com').ok).toBe(true)
  })
})

describe('casbRuleAction', () => {
  it('maps scope and decision to API enums', () => {
    expect(casbRuleAction('uploads', 'block')).toBe('block_download')
    expect(casbRuleAction('everything', 'block')).toBe('block')
    expect(casbRuleAction('everything', 'allow')).toBe('allow_view')
  })
})

describe('casbActionLabelKey', () => {
  it('maps monitor to watch-only copy key', () => {
    expect(casbActionLabelKey('monitor')).toBe('decisionWatch')
  })
})
