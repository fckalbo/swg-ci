/**
 * W4-H: nav shows exactly what the server allows for helpdesk —
 * Activity, Computers, Access requests — no hidden-but-allowed / shown-but-refused.
 */
import { describe, expect, it } from 'vitest'
import { NAV_SECTIONS, visibleItems } from './navConfig.js'

const helpdeskAccess = {
  isSuperadmin: false,
  isAdmin: false,
  canAuditRead: false,
  canPolicyEdit: false,
  isSocAnalyst: false,
  canSafeBrowserRead: false,
  canSocRead: false,
  isHelpdesk: true,
  canHelpdesk: true,
  isModuleOn: () => true,
  moduleState: () => 'on',
}

describe('helpdesk nav (W4-H)', () => {
  it('shows Activity, Computers, Access requests', () => {
    const paths = NAV_SECTIONS.flatMap((section) =>
      visibleItems(section.items, helpdeskAccess, { advanced: true }).map((item) => item.to),
    )
    expect(paths).toContain('/activity')
    expect(paths).toContain('/computers')
    expect(paths).toContain('/access-requests')
  })

  it('does not show policy / settings / users surfaces the server refuses', () => {
    const paths = NAV_SECTIONS.flatMap((section) =>
      visibleItems(section.items, helpdeskAccess, { advanced: true }).map((item) => item.to),
    )
    expect(paths).not.toContain('/rules')
    expect(paths).not.toContain('/test-site')
    expect(paths).not.toContain('/categories')
    expect(paths).not.toContain('/admin-changes')
    expect(paths).not.toContain('/cases')
  })
})
