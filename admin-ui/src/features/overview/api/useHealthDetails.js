import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/** React Query hook for `/api/dashboard/health-details` (web path coloring). */
export function useHealthDetails({ refetchIntervalMs = 15_000, enabled = true } = {}) {
  return useQuery({
    queryKey: ['dashboard', 'health-details'],
    enabled,
    queryFn: async () => {
      const res = await api.get('/api/dashboard/health-details')
      return res.data
    },
    refetchInterval: refetchIntervalMs === false ? false : refetchIntervalMs,
  })
}

/** @deprecated alias */
export const useHealth = useHealthDetails
