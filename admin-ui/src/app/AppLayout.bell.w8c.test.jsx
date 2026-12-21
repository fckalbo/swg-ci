// @vitest-environment happy-dom
import { act } from 'react'
import { Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'
import { mountForTest } from '@/shared/lib/mountForTest.jsx'

/** W8C-4 round 3: the top bar mounts the W8 ConsoleBell, gated by #322's shared console gate. */
const hoisted = vi.hoisted(() => ({ roles: ['admin'] }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return {
    useAuth: () => ({
      user: { username: 'alice', roles: hoisted.roles, method: 'local' },
      signOut: vi.fn(),
      secondStepEnrolled: false,
      mustAcknowledgeRecovery: false,
      ...flags(hoisted.roles),
    }),
  }
})
vi.mock('@/app/EditionContext.jsx', () => ({ useEdition: () => ({ ready: true, isModuleOn: () => true, moduleState: () => 'on' }) }))
vi.mock('next-themes', () => ({ useTheme: () => ({ theme: 'light', setTheme: vi.fn() }) }))
vi.mock('@/shared/lib/api.js', () => ({ api: { get: vi.fn(async () => ({ data: {} })), put: vi.fn(async () => ({ data: {} })) } }))
vi.mock('@/app/SidebarNav.jsx', () => ({ default: () => null }))
vi.mock('@/app/ShellSearch.jsx', () => ({ default: () => null }))
vi.mock('@/app/GatewaySyncStatus.jsx', () => ({ default: () => null }))
vi.mock('@/features/tasks/TasksButton.jsx', () => ({ default: () => null }))
vi.mock('@/features/alerts/bell/ConsoleBell.jsx', () => ({ default: () => <span data-console-bell /> }))
vi.mock('@/features/system/alerts/NotificationBell.jsx', () => ({ default: () => <span data-old-bell /> }))
vi.mock('@/components/LocaleSwitcher.jsx', () => ({ LocaleSwitcher: () => null, I18nSync: () => null }))
vi.mock('@/app/ThemeSync.jsx', () => ({ ThemeSync: () => null }))
vi.mock('@/components/BrandLogo.jsx', () => ({ BrandMark: () => null }))
vi.mock('@/features/auth/ChangePasswordDialog.jsx', () => ({ ChangePasswordDialog: () => null }))
vi.mock('@/features/auth/RegenerateRecoveryDialog.jsx', () => ({ RegenerateRecoveryDialog: () => null }))

const { default: AppLayout } = await import('./AppLayout.jsx')

afterEach(() => {
  document.body.innerHTML = ''
})

async function bellsFor(roles) {
  hoisted.roles = roles
  const m = await mountForTest(
    <Routes>
      <Route element={<AppLayout />}>
        <Route path="/" element={<div>home</div>} />
      </Route>
    </Routes>,
  )
  await act(async () => {})
  const out = { console: Boolean(m.host.querySelector('[data-console-bell]')), old: Boolean(m.host.querySelector('[data-old-bell]')) }
  await m.unmount()
  return out
}

describe('top-bar bell', () => {
  for (const role of ['superadmin', 'admin', 'auditor', 'policy_editor', 'soc_analyst', 'helpdesk']) {
    it(`${role}: the W8 ConsoleBell, never the old bell`, async () => {
      expect(roleFlagsFromRoles([role])).toBeTruthy()
      expect(await bellsFor([role])).toEqual({ console: true, old: false })
    })
  }

  it('a session without a console role gets no bell', async () => {
    expect(await bellsFor(['viewer'])).toEqual({ console: false, old: false })
    expect(await bellsFor([])).toEqual({ console: false, old: false })
  })
})
