import { useQuery } from '@tanstack/react-query'
import { getNetworkCapabilities } from '@/shared/lib/adminApi.js'

/**
 * Appliance-mode capability flags (`host_network_manageable`, etc.).
 * @param {{ enabled?: boolean }} [options]
 */
export function useNetworkCapabilities(options = {}) {
  const { enabled = true } = options
  return useQuery({
    queryKey: ['admin', 'network', 'capabilities'],
    queryFn: () => getNetworkCapabilities(),
    enabled,
    staleTime: 60_000,
  })
}
