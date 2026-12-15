import { describe, expect, it } from 'vitest'
import { roleFlagsFromRoles } from './consoleRoles.js'

describe('roleFlagsFromRoles (W4-R R3)', () => {
  it('gives soc_analyst soc/safe-browser/case flags without canAuditRead', () => {
    const f = roleFlagsFromRoles(['soc_analyst'])
    expect(f.isSocAnalyst).toBe(true)
    expect(f.canAuditRead).toBe(false)
    expect(f.canSocRead).toBe(true)
    expect(f.canSafeBrowserRead).toBe(true)
    expect(f.canCaseAct).toBe(true)
    expect(f.canPolicyEdit).toBe(false)
    expect(f.isAdmin).toBe(false)
    expect(f.isSuperadmin).toBe(false)
  })

  it('keeps auditor audit-only (no safe-browser / case act)', () => {
    const f = roleFlagsFromRoles(['auditor'])
    expect(f.canAuditRead).toBe(true)
    expect(f.canSocRead).toBe(true)
    expect(f.canSafeBrowserRead).toBe(false)
    expect(f.canCaseAct).toBe(false)
    expect(f.isSocAnalyst).toBe(false)
  })

  it('admin gets every console flag', () => {
    const f = roleFlagsFromRoles(['admin'])
    expect(f.isAdmin).toBe(true)
    expect(f.canAuditRead).toBe(true)
    expect(f.canSocRead).toBe(true)
    expect(f.canSafeBrowserRead).toBe(true)
    expect(f.canCaseAct).toBe(true)
    expect(f.canPolicyEdit).toBe(true)
  })
})
