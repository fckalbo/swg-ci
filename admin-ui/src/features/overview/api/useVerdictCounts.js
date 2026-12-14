import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/**
 * React Query hook for allow/RBI/block verdict counts over a time window.
 * Pass ``hours: 0`` for since-install / lifetime totals (F-095).
 * @param {{ hours?: number, refetchIntervalMs?: number, enabled?: boolean }} [opts]
 */
export function useVerdictCounts({ hours = 24, refetchIntervalMs = 60_000, enabled = true } = {}) {
  return useQuery({
    queryKey: ['dashboard', 'verdict-counts', hours],
    enabled,
    queryFn: async () => {
      const { data } = await api.get('/api/dashboard/verdict-counts', { params: { hours } })
      return data
    },
    refetchInterval: refetchIntervalMs === false || refetchIntervalMs === 0 ? false : refetchIntervalMs,
  })
}
