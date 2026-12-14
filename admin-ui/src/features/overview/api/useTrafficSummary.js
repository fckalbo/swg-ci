import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/**
 * React Query hook for traffic volume, hourly buckets, and top users.
 * Pass ``hours: 0`` for since-install / lifetime totals (no hourly chart; F-095).
 * @param {{ hours?: number, topUsers?: number, excludeNoise?: boolean, refetchIntervalMs?: number, enabled?: boolean }} [opts]
 */
export function useTrafficSummary({
  hours = 24,
  topUsers = 10,
  excludeNoise = false,
  refetchIntervalMs = 60_000,
  enabled = true,
} = {}) {
  return useQuery({
    queryKey: ['dashboard', 'traffic-summary', hours, topUsers, excludeNoise],
    enabled,
    queryFn: async () => {
      const { data } = await api.get('/api/dashboard/traffic-summary', {
        params: { hours, top_users: topUsers, exclude_noise: excludeNoise },
      })
      return data
    },
    refetchInterval: refetchIntervalMs === false || refetchIntervalMs === 0 ? false : refetchIntervalMs,
  })
}
