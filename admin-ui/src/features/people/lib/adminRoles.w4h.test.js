import { describe, expect, it } from 'vitest'
import { ROLE_OPTIONS, adminRoleLabels } from './adminRoles.js'

describe('adminRoles (W4-H helpdesk)', () => {
  it('includes helpdesk in the role picker', () => {
    expect(ROLE_OPTIONS).toContain('helpdesk')
  })

  it('describes helpdesk without policy/list/settings/user/key rights', () => {
    const labels = adminRoleLabels((k, opts) => opts?.defaultValue || k)
    expect(labels.helpdesk).toMatch(/search|Activity|person|PC|IP/i)
    expect(labels.helpdesk).toMatch(/no policy|changes no|no rules|no settings|no user/i)
  })
})
