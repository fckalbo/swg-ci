// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { LicensedCloudAppsGate } from './LicensedCloudAppsGate.jsx'

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({ isLoading: false, isShadowItEnabled: false }),
}))

describe('LicensedCloudAppsGate', () => {
  it('A11 shows not-licensed state', () => {
    const el = document.createElement('div')
    document.body.appendChild(el)
    const root = createRoot(el)
    act(() => {
      root.render(
        <MemoryRouter>
          <LicensedCloudAppsGate title="Cloud apps" subtitle="Sub">
            <p data-testid="child">child</p>
          </LicensedCloudAppsGate>
        </MemoryRouter>,
      )
    })
    expect(el.textContent).toMatch(/not in your licence|pas dans votre licence|غير مشمول/i)
    expect(el.querySelector('[data-testid="child"]')).toBeNull()
    root.unmount()
  })
})
