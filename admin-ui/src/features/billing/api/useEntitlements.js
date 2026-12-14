import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'
import { useAuth } from '@/app/AuthContext.jsx'

const FEATURE_CATEGORY = 'category_blocking'
const FEATURE_SHADOW = 'shadow_it_analytics'
const FEATURE_EMAIL = 'email_filtering'
const FEATURE_DLP = 'dlp_scanning'

/**
 * Enterprise license entitlements for nav gating and premium feature screens.
 */
export function useEntitlements() {
  const { canAuditRead, isAdmin, canPolicyEdit } = useAuth()
  const canReadLicense = canAuditRead || isAdmin || canPolicyEdit

  const q = useQuery({
    queryKey: ['admin', 'license', 'status'],
    queryFn: async () => {
      const { data } = await api.get('/admin/license/status')
      return data
    },
    enabled: canReadLicense,
    staleTime: 60_000,
    retry: 1,
    refetchOnWindowFocus: false,
  })

  const features = Array.isArray(q.data?.enabled_features) ? q.data.enabled_features : []
  const status = q.data?.status ?? 'MISSING'
  const isLicensed = status === 'ACTIVE' || status === 'GRACE'
  const licenceNotRequired = status === 'NOT_REQUIRED'
  const rawMax = q.data?.utilization?.users?.max ?? q.data?.max_users
  const maxUsers =
    (isLicensed || licenceNotRequired) && rawMax != null ? Number(rawMax) : 0
  const activeUsers =
    isLicensed || licenceNotRequired ? Number(q.data?.utilization?.users?.active ?? 0) : 0

  return {
    isLoading: q.isLoading,
    isError: q.isError,
    error: q.error,
    status,
    licenceNotRequired,
    licencePlain: q.data?.licence_plain || q.data?.message || '',
    pack: q.data?.pack || q.data?.effective_pack || '',
    edition: q.data?.edition || '',
    maxUsers,
    activeUsers,
    license: q.data ?? null,
    refetch: q.refetch,
    // Website categories are core: without an active licence the sidecar still grants
    // category_blocking (COMMUNITY_LITE_FEATURES in licensing/entitlements.py), so Lite keeps them.
    isCategoryBlockingEnabled: isLicensed ? features.includes(FEATURE_CATEGORY) : true,
    isEmailFilteringEnabled: isLicensed && features.includes(FEATURE_EMAIL),
    isShadowItEnabled: isLicensed && features.includes(FEATURE_SHADOW),
    isDlpEnabled: isLicensed && features.includes(FEATURE_DLP),
  }
}
