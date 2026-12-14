import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

export function useCertificatesStatus() {
  return useQuery({
    queryKey: ['admin', 'certificates', 'status'],
    queryFn: async () => {
      const { data } = await api.get('/admin/certificates/status')
      return data
    },
    refetchInterval: 60_000,
  })
}

export function useTrustSummary() {
  return useQuery({
    queryKey: ['admin', 'certificates', 'trust-summary'],
    queryFn: async () => {
      const { data } = await api.get('/admin/certificates/trust-summary')
      return data
    },
    refetchInterval: 60_000,
  })
}

export function useCertificateMutations() {
  const qc = useQueryClient()
  const invalidate = () => qc.invalidateQueries({ queryKey: ['admin', 'certificates'] })

  const rotateLeaf = useMutation({
    mutationFn: async (payload) => {
      const { data } = await api.post('/admin/certificates/leaf/rotate', payload)
      return data
    },
    onSuccess: invalidate,
  })

  const startCa = useMutation({
    mutationFn: async (payload) => {
      const { data } = await api.post('/admin/certificates/ca/rotate/start', payload)
      return data
    },
    onSuccess: invalidate,
  })

  const confirmCa = useMutation({
    mutationFn: async () => {
      const { data } = await api.post('/admin/certificates/ca/rotate/confirm', { confirm: true })
      return data
    },
    onSuccess: invalidate,
  })

  const abortCa = useMutation({
    mutationFn: async () => {
      const { data } = await api.post('/admin/certificates/ca/rotate/abort', {})
      return data
    },
    onSuccess: invalidate,
  })

  return { rotateLeaf, startCa, confirmCa, abortCa }
}

export async function downloadCaPem({ staged = false } = {}) {
  const path = staged ? '/admin/certificates/ca/staged.pem' : '/admin/certificates/ca.pem'
  const res = await api.get(path, { responseType: 'blob' })
  const url = URL.createObjectURL(res.data)
  const a = document.createElement('a')
  a.href = url
  a.download = staged ? 'amastan-ca-staged.crt' : 'amastan-ca.crt'
  a.click()
  URL.revokeObjectURL(url)
}

export function splitList(raw) {
  return String(raw || '')
    .split(/[,;\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}
