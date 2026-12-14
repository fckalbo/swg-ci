import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/** React Query hook for recent sidecar/runtime error events. */
export function useRuntimeErrors() {
  return useQuery({
    queryKey: ['dashboard-runtime-errors'],
    queryFn: async () => {
      const res = await api.get('/api/dashboard/runtime-errors')
      return res.data
    },
    refetchInterval: 30_000,
  })
}
