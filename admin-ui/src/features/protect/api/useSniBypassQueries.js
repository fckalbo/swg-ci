import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { addSniBypass, getSniBypassList, removeSniBypass } from '@/shared/lib/adminApi.js'

export function useSniBypassQuery() {
  return useQuery({
    queryKey: ['admin', 'network', 'sni-bypass'],
    queryFn: () => getSniBypassList(),
  })
}

export function useSniBypassMutations() {
  const qc = useQueryClient()
  const invalidate = () => qc.invalidateQueries({ queryKey: ['admin', 'network', 'sni-bypass'] })
  const add = useMutation({
    mutationFn: (domain) => addSniBypass(domain),
    onSuccess: invalidate,
  })
  const remove = useMutation({
    mutationFn: (domain) => removeSniBypass(domain),
    onSuccess: invalidate,
  })
  return { add, remove }
}
