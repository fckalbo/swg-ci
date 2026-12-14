// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import SetupWizardPage from './SetupWizardPage.jsx'

const createEnrollmentCode = vi.fn()
const listLiveEndpoints = vi.fn()

vi.mock('@/features/setup/lib/wizardStorage.js', () => ({
  loadWizardProgress: () => ({ stepId: 'firstPc', summaries: {}, skippedPeople: false }),
  saveWizardProgress: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isSuperadmin: true }),
}))

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({
    status: 'ACTIVE',
    license: { pack_type: 'Pilot', max_endpoints: 10 },
    refetch: vi.fn(),
    isLoading: false,
  }),
}))

vi.mock('@/features/network/hooks/useNetworkCapabilities.js', () => ({
  useNetworkCapabilities: () => ({ data: { host_network_manageable: false }, isLoading: false }),
}))

vi.mock('@/features/setup/hooks/usePilotReady.js', () => ({
  usePilotReady: () => ({ isReady: true, isLoading: false }),
}))

vi.mock('@/features/setup/api/setupApi.js', () => ({
  createEnrollmentCode: (...args) => createEnrollmentCode(...args),
  listLiveEndpoints: (...args) => listLiveEndpoints(...args),
  listTrafficRequests: vi.fn().mockResolvedValue({ items: [] }),
  fetchClassifyCanary: vi.fn(),
}))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getClientGatewayProfile: vi.fn().mockResolvedValue({ gateway_host: '10.20.0.5' }),
    getNetworkDesired: vi.fn().mockResolvedValue({ data: { ipv4: { address: '10.20.0.5' } } }),
    getNetworkIsolation: vi.fn().mockResolvedValue({}),
    getNetworkStatus: vi.fn().mockResolvedValue({ setup_required: false, state: 'CONFIGURED' }),
    getLdapFederation: vi.fn().mockResolvedValue({ configured: false }),
    getDirectorySyncStatus: vi.fn().mockResolvedValue({ groups_synced: 3 }),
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

function renderWizard() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  qc.setQueryData(['admin', 'endpoints', 'live', 'setup'], {
    items: [{ device_id: 'pc-old', hostname: 'old-pc' }],
  })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <SetupWizardPage />
      </QueryClientProvider>,
    )
  })
  return { container, root, qc, cleanup: () => act(() => root.unmount()) }
}

describe('SetupWizard S07 first PC baseline', () => {
  beforeEach(() => {
    createEnrollmentCode.mockReset()
    listLiveEndpoints.mockReset()
    createEnrollmentCode.mockResolvedValue({ code: 'ENROLL-1' })
    listLiveEndpoints.mockResolvedValue({ items: [{ device_id: 'pc-old', hostname: 'old-pc' }] })
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('does not tick PCs present at code generation; ticks a new id after snapshot', async () => {
    const { container, qc, cleanup } = renderWizard()
    await vi.waitFor(() => expect(container.textContent).toMatch(/Put one computer on the path/i))

    const generateBtn = [...container.querySelectorAll('button')].find((b) =>
      /generate code/i.test(b.textContent || ''),
    )
    expect(generateBtn).toBeTruthy()
    await act(async () => {
      generateBtn?.click()
    })

    await vi.waitFor(() => expect(container.textContent).toMatch(/ENROLL-1/))
    expect(container.textContent).toMatch(/Waiting for enrolment/i)
    expect(container.textContent).not.toMatch(/old-pc/i)

    await act(async () => {
      qc.setQueryData(['admin', 'endpoints', 'live', 'setup'], {
        items: [
          { device_id: 'pc-old', hostname: 'old-pc' },
          { device_id: 'pc-new', hostname: 'new-pc' },
        ],
      })
    })

    await vi.waitFor(() => expect(container.textContent).toMatch(/new-pc/i), { timeout: 3000 })
    cleanup()
  })
})
