import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/**
 * React Query hook for server-paged admin audit log entries (F-055 / S2 contract).
 * @param {{
 *   tenantId?: string,
 *   limit?: number,
 *   afterSeq?: number | null,
 *   action?: string | null,
 *   admin?: string | null,
 *   target?: string | null,
 * }} params
 */
export function useAuditLogs({ tenantId, limit = 100, afterSeq = null, action = null, admin = null, target = null } = {}) {
  return useQuery({
    queryKey: [
      'admin',
      'audit',
      {
        tenantId: tenantId || null,
        limit,
        afterSeq: afterSeq ?? null,
        action: action || null,
        admin: admin || null,
        target: target || null,
      },
    ],
    queryFn: async () => {
      const params = { limit }
      if (tenantId) params.tenant_id = tenantId
      if (afterSeq != null && afterSeq !== '') params.after_seq = afterSeq
      if (action && action !== '__all__') params.action = action
      if (admin) params.admin = admin
      if (target) params.target = target
      const { data } = await api.get('/admin/audit', { params })
      return data
    },
  })
}
