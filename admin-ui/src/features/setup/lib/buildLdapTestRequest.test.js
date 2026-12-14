import { describe, expect, it } from 'vitest'
import { buildLdapTestRequest, ldapShowsWizardTestForm } from './buildLdapTestRequest.js'

describe('buildLdapTestRequest', () => {
  it('posts bind_password and wizard fields', () => {
    expect(
      buildLdapTestRequest({
        url: ' ldaps://dc.example ',
        base: ' dc=example,dc=com ',
        bindDn: ' cn=reader ',
        password: 'secret',
      }),
    ).toEqual({
      connection_url: 'ldaps://dc.example',
      users_dn: 'dc=example,dc=com',
      bind_dn: 'cn=reader',
      bind_password: 'secret',
    })
  })

  it('shows test form when federation object is not configured', () => {
    expect(ldapShowsWizardTestForm({ configured: false })).toBe(true)
    expect(ldapShowsWizardTestForm({ configured: true })).toBe(false)
    expect(ldapShowsWizardTestForm({})).toBe(true)
  })
})
