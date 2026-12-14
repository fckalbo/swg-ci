import { useQuery } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { useEntitlements } from '@/features/billing/api/useEntitlements.js'
import { useNetworkCapabilities } from '@/features/network/hooks/useNetworkCapabilities.js'
import { listLiveEndpoints } from '@/features/setup/api/setupApi.js'
import { getNetworkStatus } from '@/shared/lib/adminApi.js'

/**
 * Server-derived setup / pilot-ready gate:
 * licence ACTIVE|GRACE|NOT_REQUIRED (free packs), network not setup_required (when host manageable),
 * and endpoints when a Windows bundle exists (otherwise endpoints are optional).
 */
export function computePilotReady({
  licenseStatus,
  hostManageable,
  networkStatus,
  liveEndpointCount,
  needsLicence = true,
  hasWindowsBundle = true,
}) {
  const licenseOk =
    licenseStatus === 'ACTIVE' ||
    licenseStatus === 'GRACE' ||
    licenseStatus === 'NOT_REQUIRED' ||
    needsLicence === false
  const networkOk = !hostManageable || networkStatus?.setup_required === false
  const endpointsOk = hasWindowsBundle === false ? true : liveEndpointCount >= 1
  return {
    licenseOk,
    networkOk,
    endpointsOk,
    isReady: licenseOk && networkOk && endpointsOk,
  }
}

export function usePilotReady() {
  const { isSuperadmin } = useAuth()
  const { status, licenceNotRequired, isLoading: licenseLoading } = useEntitlements()
  const capsQ = useNetworkCapabilities({ enabled: isSuperadmin })
  const hostManageable = Boolean(capsQ.data?.host_network_manageable)

  const networkQ = useQuery({
    queryKey: ['admin', 'network', 'status'],
    queryFn: () => getNetworkStatus(),
    enabled: isSuperadmin && hostManageable,
    staleTime: 30_000,
  })

  const endpointsQ = useQuery({
    queryKey: ['admin', 'endpoints', 'live', 'pilot-ready'],
    queryFn: () => listLiveEndpoints(),
    enabled: isSuperadmin,
    staleTime: 15_000,
  })

  const windowsAgentQ = useQuery({
    queryKey: ['admin', 'windows-agent', 'pilot-ready'],
    queryFn: async () => {
      const { api } = await import('@/shared/lib/api.js')
      return (await api.get('/admin/endpoints/windows-agent')).data
    },
    enabled: isSuperadmin,
    staleTime: 60_000,
    retry: false,
  })

  const liveRows = endpointsQ.data?.items ?? endpointsQ.data?.endpoints ?? []
  const liveEndpointCount = Array.isArray(liveRows) ? liveRows.length : 0
  const hasWindowsBundle =
    windowsAgentQ.data?.available === true && windowsAgentQ.data?.reason !== 'no_bundle'

  const gates = computePilotReady({
    licenseStatus: status,
    hostManageable,
    networkStatus: networkQ.data,
    liveEndpointCount,
    needsLicence: !licenceNotRequired,
    hasWindowsBundle: windowsAgentQ.isSuccess ? hasWindowsBundle : true,
  })

  const isLoading =
    licenseLoading ||
    (isSuperadmin && capsQ.isLoading) ||
    (hostManageable && networkQ.isLoading) ||
    (isSuperadmin && endpointsQ.isLoading)

  return {
    ...gates,
    isLoading,
    hostManageable,
    status,
    liveEndpointCount,
    setupRequired: networkQ.data?.setup_required,
    networkState: networkQ.data?.state,
  }
}
