import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/**
 * @param {{ hours?: number, limit?: number, refetchIntervalMs?: number | false }} opts
 */
export function useTopBlockedDomains({ hours = 24, limit = 10, refetchIntervalMs = 60_000, enabled = true } = {}) {
  return useQuery({
    queryKey: ['dashboard', 'top-blocked-domains', hours, limit],
    enabled,
    queryFn: async () => {
      const { data } = await api.get('/api/dashboard/top-blocked-domains', {
        params: { hours, limit },
      })
      return data
    },
    refetchInterval: refetchIntervalMs === false ? false : refetchIntervalMs,
    staleTime: 30_000,
  })
}
