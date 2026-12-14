import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/** React Query hook for `/api/dashboard/operations` snapshot. */
export function useOperations() {
  return useQuery({
    queryKey: ['dashboard-operations'],
    queryFn: async () => {
      const res = await api.get('/api/dashboard/operations')
      return res.data
    },
    refetchInterval: 30_000,
  })
}
