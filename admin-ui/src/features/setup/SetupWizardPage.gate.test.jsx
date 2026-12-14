// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import SetupWizardPage from './SetupWizardPage.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: false }),
}))

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({ status: 'INACTIVE', refetch: vi.fn() }),
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))

vi.mock('@/features/setup/hooks/usePilotReady.js', () => ({
  usePilotReady: () => ({ isReady: false, isLoading: false }),
}))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    activateLicense: vi.fn(),
    getDirectorySyncStatus: vi.fn().mockResolvedValue({}),
    getLdapFederation: vi.fn().mockResolvedValue({ configured: false }),
    getNetworkDesired: vi.fn().mockResolvedValue({}),
    getNetworkIsolation: vi.fn().mockResolvedValue({}),
    getNetworkStatus: vi.fn().mockResolvedValue({ setup_required: true }),
    getClientGatewayProfile: vi.fn().mockResolvedValue({}),
    postLdapTest: vi.fn(),
  }
})

vi.mock('@/features/setup/api/setupApi.js', () => ({
  createEnrollmentCode: vi.fn(),
  fetchClassifyCanary: vi.fn(),
  listLiveEndpoints: vi.fn(),
  listTrafficRequests: vi.fn(),
}))

vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useNavigate: () => vi.fn(),
    Link: ({ children, to }) => <a href={to}>{children}</a>,
  }
})

describe('SetupWizardPage superadmin gate', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('locks the wizard for non-superadmin users', () => {
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <SetupWizardPage />
        </QueryClientProvider>,
      )
    })
    expect(container.textContent).toMatch(/Super admin required/i)
    act(() => root.unmount())
  })
})
