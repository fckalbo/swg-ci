import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/** React Query hook for `/api/dashboard/system-health` dependency probes. */
export function useSystemHealth({ refetchIntervalMs = 30_000, enabled = true } = {}) {
  return useQuery({
    queryKey: ['dashboard', 'system-health'],
    queryFn: async () => (await api.get('/api/dashboard/system-health')).data,
    enabled,
    refetchInterval: refetchIntervalMs === false || refetchIntervalMs === 0 ? false : refetchIntervalMs,
  })
}
