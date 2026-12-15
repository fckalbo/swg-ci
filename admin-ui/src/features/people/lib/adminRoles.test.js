import { describe, expect, it } from 'vitest'
import { ROLE_OPTIONS, adminRoleLabels } from './adminRoles.js'

describe('adminRoles (W4-R)', () => {
  it('includes soc_analyst in the role picker', () => {
    expect(ROLE_OPTIONS).toContain('soc_analyst')
  })

  it('describes SOC analyst and keeps auditor key for W4-HONEST-UI', () => {
    const t = (key, opts) => opts?.defaultValue || key
    const labels = adminRoleLabels(t)
    expect(labels.soc_analyst).toMatch(/Activity|Logs|Cases|Data leaks|Safe browser/i)
    expect(labels.soc_analyst).toMatch(/no rules|changes no/i)
    // A17: auditor key stays owned by W4-HONEST-UI; do not invent a new key here.
    expect(labels.auditor).toBeTruthy()
  })
})
