// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { MemoryRouter } from 'react-router-dom'
import { TrafficSection } from './TrafficSection.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canAuditRead: true }),
}))

describe('TrafficSection chart', () => {
  /** @type {ReturnType<typeof createRoot> | null} */
  let root = null

  afterEach(() => {
    act(() => root?.unmount())
    document.body.innerHTML = ''
  })

  it('renders one HourBar per hourly row', () => {
    const container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    act(() => {
      root.render(
        <MemoryRouter>
          <TrafficSection
            hours={24}
            onHours={() => {}}
            verdicts={{ allow: 10, block: 1, rbi: 0 }}
            hourly={[
              { hour: '2026-01-01T10:00:00Z', count: 5 },
              { hour: '2026-01-01T11:00:00Z', count: 8 },
              { hour: '2026-01-01T12:00:00Z', count: 2 },
            ]}
          />
        </MemoryRouter>,
      )
    })
    const bars = container.querySelectorAll('[data-testid="hour-bar"]')
    expect(bars.length).toBe(3)
  })
})
