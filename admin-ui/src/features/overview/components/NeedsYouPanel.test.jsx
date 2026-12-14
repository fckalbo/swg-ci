// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { MemoryRouter } from 'react-router-dom'
import { NeedsYouPanel } from './NeedsYouPanel.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: true, isAdmin: true, canPolicyEdit: true, canAuditRead: true }),
}))

describe('NeedsYouPanel', () => {
  /** @type {ReturnType<typeof createRoot> | null} */
  let root = null

  afterEach(() => {
    act(() => root?.unmount())
    document.body.innerHTML = ''
  })

  function render(props) {
    const container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    act(() => {
      root.render(
        <MemoryRouter>
          <NeedsYouPanel {...props} />
        </MemoryRouter>,
      )
    })
    return container
  }

  it('shows all clear when every source ok and no items', () => {
    const el = render({
      loading: false,
      inbox: { counts: {} },
      appealsPending: 0,
      licenseSeats: { active: 1, max: 50 },
      certDaysLeft: 90,
      sourceStates: { inbox: 'ok', licence: 'ok', cert: 'ok', appeals: 'ok' },
    })
    expect(el.textContent).toMatch(/Nothing needs you/i)
  })

  it('shows check failed line when a source errors', () => {
    const el = render({
      loading: false,
      inbox: { counts: { warning: 2 } },
      appealsPending: null,
      sourceStates: { inbox: 'ok', licence: 'error', cert: 'skipped', appeals: 'ok' },
    })
    expect(el.textContent).toMatch(/Could not check/i)
    expect(el.textContent).toMatch(/licence/i)
  })
})
