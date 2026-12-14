import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  addToBlocklist,
  addToWhitelist,
  deleteFromBlocklist,
  deleteFromWhitelist,
  getBlocklist,
  getOverrides,
  getWhitelist,
  removeOverride,
  setOverride,
} from '@/shared/lib/adminApi.js'
import { api } from '@/shared/lib/api.js'
import { apiPageSize, CLIENT_MERGE_CAP, fetchRulePagesUpToCap } from '@/features/protect/lib/rulePagination.js'

/**
 * Add allow/block/override with optional ISO ``expires_at`` via the W3-X exceptions route.
 * @param {{ kind: 'allow'|'block'|'override', domain: string, verdict?: string, expires_at?: string|null }} body
 */
export async function addException(body) {
  const { data } = await api.post('/admin/exceptions/add', body)
  return data
}

/**
 * One server page (page size mapped onto one the API accepts), or with `merge` every page of
 * 1,000 up to CLIENT_MERGE_CAP (F-014). Keys stay under ['admin', kind, tenantId] so the
 * mutations below still invalidate them.
 * @param {'whitelist' | 'blocklist'} kind
 * @param {typeof getWhitelist} fetchList
 * @param {string} tenantId
 * @param {{ page?: number, pageSize?: number, q?: string, merge?: boolean }} pagination
 */
function listQuery(kind, fetchList, tenantId, pagination) {
  const { page = 1, pageSize = 50, q = '', merge = false } = pagination
  if (merge) {
    return {
      queryKey: ['admin', kind, tenantId, 'merged', CLIENT_MERGE_CAP, q],
      queryFn: () => fetchRulePagesUpToCap((p) => fetchList(tenantId, p), { q, cap: CLIENT_MERGE_CAP }),
    }
  }
  const size = apiPageSize(pageSize)
  return {
    queryKey: ['admin', kind, tenantId, page, size, q],
    queryFn: () => fetchList(tenantId, { page, pageSize: size, q }),
  }
}

export function useWhitelistQuery(tenantId = 'global', pagination = {}, queryOptions = {}) {
  return useQuery({ ...listQuery('whitelist', getWhitelist, tenantId, pagination), ...queryOptions })
}

export function useBlocklistQuery(tenantId = 'global', pagination = {}, queryOptions = {}) {
  return useQuery({ ...listQuery('blocklist', getBlocklist, tenantId, pagination), ...queryOptions })
}

export function useOverridesQuery(tenantId = 'global') {
  return useQuery({
    queryKey: ['admin', 'overrides', tenantId],
    queryFn: () => getOverrides(),
  })
}

export function useWhitelistMutations(tenantId = 'global') {
  const qc = useQueryClient()
  const invalidate = () => qc.invalidateQueries({ queryKey: ['admin', 'whitelist', tenantId] })
  const add = useMutation({
    mutationFn: (input) => {
      if (input && typeof input === 'object') {
        const { domain, expires_at: expiresAt, expiresAt: expiresAtCamel } = input
        const expires_at = expiresAt ?? expiresAtCamel ?? null
        if (expires_at) {
          return addException({ kind: 'allow', domain, expires_at })
        }
        return addToWhitelist(domain, tenantId)
      }
      return addToWhitelist(input, tenantId)
    },
    onSuccess: invalidate,
  })
  const remove = useMutation({
    mutationFn: (domain) => deleteFromWhitelist(domain, tenantId),
    onSuccess: invalidate,
  })
  return { add, remove }
}

export function useBlocklistMutations(tenantId = 'global') {
  const qc = useQueryClient()
  const invalidate = () => qc.invalidateQueries({ queryKey: ['admin', 'blocklist', tenantId] })
  const add = useMutation({
    mutationFn: (input) => {
      if (input && typeof input === 'object') {
        const { domain, expires_at: expiresAt, expiresAt: expiresAtCamel } = input
        const expires_at = expiresAt ?? expiresAtCamel ?? null
        return addException({ kind: 'block', domain, expires_at: expires_at || undefined })
      }
      return addToBlocklist(input, tenantId)
    },
    onSuccess: invalidate,
  })
  const remove = useMutation({
    mutationFn: (domain) => deleteFromBlocklist(domain, tenantId),
    onSuccess: invalidate,
  })
  return { add, remove }
}

export function useOverrideMutations(tenantId = 'global') {
  const qc = useQueryClient()
  const invalidate = () => qc.invalidateQueries({ queryKey: ['admin', 'overrides', tenantId] })
  const add = useMutation({
    mutationFn: ({ domain, verdict, expires_at: expiresAt, expiresAt: expiresAtCamel }) => {
      const expires_at = expiresAt ?? expiresAtCamel ?? null
      if (expires_at) {
        return addException({ kind: 'override', domain, verdict, expires_at })
      }
      return setOverride(domain, verdict)
    },
    onSuccess: invalidate,
  })
  const remove = useMutation({
    mutationFn: (urlOrDomain) => removeOverride(urlOrDomain),
    onSuccess: invalidate,
  })
  return { add, remove }
}
