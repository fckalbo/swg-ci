import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { getClientGatewayProfile, getNetworkDesired } from '@/shared/lib/adminApi.js'
import { buildControlPlaneUrl, buildEnrolmentUrl } from '../lib/enrollUrls.js'
import { useWindowsAgentInfo } from './useWindowsAgentInfo.js'

/**
 * Data-plane enrolment (:8010) and control (:8443) URLs.
 * First source: `enroll_server_url` from the Windows agent info (auditor and up), built on the
 * appliance from SWG_DATA_IP (F-087). The network intent and the client gateway profile need a
 * superadmin, so other roles do not call them.
 */
export function useApplianceUrls() {
  const { isSuperadmin } = useAuth()
  const agentQ = useWindowsAgentInfo()
  const gatewayQ = useQuery({
    queryKey: ['admin', 'network', 'client-gateway'],
    queryFn: () => getClientGatewayProfile(),
    enabled: Boolean(isSuperadmin),
  })
  const desiredQ = useQuery({
    queryKey: ['admin', 'network', 'desired'],
    queryFn: () => getNetworkDesired(),
    enabled: Boolean(isSuperadmin),
    retry: false,
  })

  return useMemo(() => {
    const network = {
      serverEnrollUrl: agentQ.data?.enroll_server_url,
      desired: desiredQ.data,
      gatewayHost: gatewayQ.data?.gateway_host,
      suggestedGatewayHost: gatewayQ.data?.suggested_gateway_host,
    }
    return {
      enrolmentUrl: buildEnrolmentUrl(network),
      controlPlaneUrl: buildControlPlaneUrl(network),
      isLoading: agentQ.isLoading || gatewayQ.isLoading || desiredQ.isLoading,
    }
  }, [agentQ.data, agentQ.isLoading, desiredQ.data, desiredQ.isLoading, gatewayQ.data, gatewayQ.isLoading])
}
