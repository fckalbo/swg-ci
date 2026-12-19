import { describe, expect, it } from 'vitest'
import { defaultGroupsDn, deriveAdLdap } from './adLdap.js'

describe('defaultGroupsDn (F4)', () => {
  it('searches the whole domain above the users DN', () => {
    expect(defaultGroupsDn('CN=Users,DC=corp,DC=example')).toBe('DC=corp,DC=example')
    expect(defaultGroupsDn('OU=Staff, OU=Paris ,DC=branch,DC=example')).toBe('DC=branch,DC=example')
    expect(defaultGroupsDn('DC=corp,DC=example')).toBe('DC=corp,DC=example')
  })

  it('takes only the trailing DC= parts, an ancestor of the users DN', () => {
    expect(defaultGroupsDn('DC=x,OU=Staff,DC=corp,DC=example')).toBe('DC=corp,DC=example')
  })

  it('falls back to the users DN without DC= parts, and to nothing without a users DN', () => {
    expect(defaultGroupsDn('o=example')).toBe('o=example')
    expect(defaultGroupsDn('')).toBe('')
    expect(defaultGroupsDn(undefined)).toBe('')
  })

  it('is the domain the simple form derives', () => {
    const d = deriveAdLdap({ domain: 'corp.example', adminUser: 'Administrator' })
    expect(defaultGroupsDn(d.users_dn)).toBe('DC=corp,DC=example')
  })
})
