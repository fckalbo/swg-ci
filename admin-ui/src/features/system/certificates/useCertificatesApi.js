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

// W10 A33 (B-123): a dotted quad or anything with ':' (IPv6) is an address, the rest are DNS names.
// Shape only, so a mistyped address still goes to ip_sans and the server refuses it.
const IP_SHAPE = /^\d+(?:\.\d+){3}$|:/

/** Split the typed names into `dns_sans` and `ip_sans` (the leaf rotate body has no `sans`). */
export function splitSans(raw) {
  const dns_sans = []
  const ip_sans = []
  for (const name of splitList(raw)) (IP_SHAPE.test(name) ? ip_sans : dns_sans).push(name)
  return { dns_sans, ip_sans }
}
