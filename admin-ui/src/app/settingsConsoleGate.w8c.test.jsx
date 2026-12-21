// @vitest-environment happy-dom
import { Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'
import { NAV_SECTIONS, visibleItems } from './navConfig.js'
import { roleFlagsFromRoles } from './consoleRoles.js'

/**
 * W8C-4 round 3, item 5: Settings › Appearance reads and saves GET/PUT /api/user/preferences,
 * require_role("console") (sidecar/app/user_prefs.py:92). The map follows the code: every console role
 * (soc_analyst and helpdesk included) gets the Settings entry and the page; a non-console session does not.
 * The admin-only settings pages stay admin.
 */
const h = vi.hoisted(() => ({ roles: ['soc_analyst'] }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return { useAuth: () => ({ hydrated: true, isAuthenticated: true, roles: h.roles, ...flags(h.roles) }) }
})
vi.mock('./routes/lazy.jsx', () => ({ lazyPage: () => () => <div data-page-ok /> }))

const { systemRoutes } = await import('./routes/system.jsx')

afterEach(() => {
  document.body.innerHTML = ''
})

async function opens(roles, path) {
  h.roles = roles
  const m = await mountForTest(<Routes>{systemRoutes}</Routes>, { path })
  await settle(3)
  const ok = Boolean(m.host.querySelector('[data-page-ok]'))
  await m.unmount()
  return ok
}

const navFor = (roles) =>
  NAV_SECTIONS.flatMap((s) => visibleItems(s.items, { ...roleFlagsFromRoles(roles), roles }, { advanced: true }).map((i) => i.to))

describe('Settings follows the console gate of the preferences read', () => {
  for (const role of ['soc_analyst', 'helpdesk', 'auditor', 'policy_editor', 'admin']) {
    it(`${role}: Settings in the nav and Appearance opens`, async () => {
      expect(navFor([role])).toContain('/settings')
      expect(await opens([role], '/settings/appearance')).toBe(true)
    })
  }

  it('a non-console session gets neither', async () => {
    expect(navFor(['viewer'])).not.toContain('/settings')
    expect(await opens(['viewer'], '/settings/appearance')).toBe(false)
  })

  it('admin-only settings pages stay admin', async () => {
    expect(await opens(['soc_analyst'], '/settings/licence')).toBe(false)
    expect(await opens(['helpdesk'], '/settings/email')).toBe(false)
    expect(await opens(['admin'], '/settings/licence')).toBe(true)
  })
})
