// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import SetupPreview from './SetupPreview.jsx'

vi.mock('@/features/setup/SetupWizardPage.jsx', () => ({
  default: () => <div data-testid="wizard-stub" />,
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: true }),
}))

describe('SetupPreview', () => {
  afterEach(() => {
    document.documentElement.classList.remove('dark')
    document.documentElement.removeAttribute('dir')
    document.body.innerHTML = ''
  })

  it('removes dark class on unmount', () => {
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    const qc = new QueryClient()
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <SetupPreview mode="dark" />
        </QueryClientProvider>,
      )
    })
    expect(document.documentElement.classList.contains('dark')).toBe(true)
    act(() => root.unmount())
    expect(document.documentElement.classList.contains('dark')).toBe(false)
  })
})
