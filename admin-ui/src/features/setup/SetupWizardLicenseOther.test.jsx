// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import SetupWizardPage from './SetupWizardPage.jsx'

vi.mock('@/features/setup/lib/wizardStorage.js', () => ({
  loadWizardProgress: () => ({ stepId: 'licenseOther', summaries: {}, skippedPeople: false }),
  saveWizardProgress: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: true }),
}))

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({
    status: 'INACTIVE',
    license: null,
    refetch: vi.fn(),
    isLoading: false,
  }),
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))

vi.mock('@/features/setup/hooks/usePilotReady.js', () => ({
  usePilotReady: () => ({ isReady: false, isLoading: false }),
}))

vi.mock('@/features/setup/api/setupApi.js', () => ({
  createEnrollmentCode: vi.fn(),
  listLiveEndpoints: vi.fn(),
  listTrafficRequests: vi.fn(),
  fetchClassifyCanary: vi.fn(),
}))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getClientGatewayProfile: vi.fn().mockResolvedValue({}),
    getNetworkDesired: vi.fn().mockResolvedValue({}),
    getNetworkIsolation: vi.fn().mockResolvedValue({}),
    getNetworkStatus: vi.fn().mockResolvedValue({ setup_required: false }),
    getLdapFederation: vi.fn().mockResolvedValue({}),
    getDirectorySyncStatus: vi.fn().mockResolvedValue({}),
    postLdapTest: vi.fn(),
    activateLicense: vi.fn(),
  }
})

vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useNavigate: () => vi.fn(),
    Link: ({ children, to }) => <a href={to}>{children}</a>,
  }
})

describe('SetupWizard S03 licenseOther', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('disables Continue while licence is not ACTIVE|GRACE', async () => {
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
    await vi.waitFor(() => expect(container.textContent).toMatch(/Licence for another appliance/i))
    const continueBtn = [...container.querySelectorAll('button')].find((b) => /continue/i.test(b.textContent || ''))
    expect(continueBtn?.disabled).toBe(true)
    act(() => root.unmount())
  })
})
