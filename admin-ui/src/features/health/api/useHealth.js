import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/** React Query hook for `/api/dashboard/health-details` (topology node coloring). */
export function useHealth({ refetchIntervalMs = 15_000 } = {}) {
  return useQuery({
    queryKey: ['dashboard-health'],
    queryFn: async () => {
      const res = await api.get('/api/dashboard/health-details')
      return res.data
    },
    refetchInterval: refetchIntervalMs === false ? false : refetchIntervalMs,
  })
}
