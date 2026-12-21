// @vitest-environment happy-dom
/**
 * W6F-P4 (review P3): the Latest blocks panel shows for exactly the roles whose Overview query runs
 * (overviewPanelAccess.latestBlocks, server activity_read), so a fetched list is never hidden and a hidden
 * panel never fetches. Server activity_read (rbac.py:57-58) admits every console role; ruling C-2 keeps
 * policy_editor alone off investigate traffic, so every role but policy_editor sees it.
 */
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import i18n from '@/i18n/index.js'
import { MemoryRouter } from 'react-router-dom'
import { roleFlagsFromRoles } from '@/app/consoleRoles.js'
import { overviewPanelAccess } from '@/app/overviewPanelAccess.js'
import { SidePanels } from './SidePanels.jsx'

const authState = { current: {} }

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => authState.current,
}))

const ROLES = ['superadmin', 'admin', 'auditor', 'policy_editor', 'soc_analyst', 'helpdesk']

describe('SidePanels Latest blocks follows overviewPanelAccess.latestBlocks', () => {
  /** @type {ReturnType<typeof createRoot> | null} */
  let root = null

  afterEach(() => {
    act(() => root?.unmount())
    root = null
    document.body.innerHTML = ''
  })

  function render() {
    const container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    act(() => {
      root.render(
        <MemoryRouter>
          <SidePanels
            blocksLoading={false}
            blockRows={[{ domain: 'blocked.example', verdict: 'block', timestamp: '2026-12-01T10:00:00Z' }]}
            blockedLoading={false}
            blockedItems={[]}
            onRefresh={() => {}}
          />
        </MemoryRouter>,
      )
    })
    return container
  }

  for (const role of ROLES) {
    it(`${role}: the panel shows iff the query runs`, () => {
      authState.current = { ...roleFlagsFromRoles([role]), isModuleOn: () => true, moduleState: () => 'on' }
      const runs = overviewPanelAccess(authState.current).latestBlocks
      const el = render()
      const title = i18n.t('side.latestTitle', { ns: 'overview' })
      expect(runs, `${role}: activity_read minus C-2`).toBe(role !== 'policy_editor')
      expect(el.textContent.includes(title), `${role}: query ${runs}`).toBe(runs)
      expect(el.textContent.includes('blocked.example')).toBe(runs)
    })
  }
})
