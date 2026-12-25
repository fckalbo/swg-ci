import { useQuery } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { useEdition } from '@/app/EditionContext.jsx'
import { getEffectiveConfig } from '@/shared/lib/adminApi.js'
import { consoleView, switchOnHere } from './ownMonitoringView.js'

/** Shared with the panel: one read of GET /admin/effective-config (require_role("auditor")). */
export const EFFECTIVE_CONFIG_KEY = ['admin', 'effective-config', 'own-monitoring']

/**
 * W9-6: is Grafana off by "Use my monitoring"? Only for the roles that get the Grafana link (admin,
 * superadmin: operatorToolLinks.js), and only while GET /admin/edition says the switch is on
 * (`own_monitoring_probe` set). Then the console view (effective-config modules.obs_full) decides: off
 * only when `views.grafana_ha` is exactly "off_by_choice". Pending, an error, or any other view is not
 * off, so a running Grafana is never hidden.
 * @returns {{ switchOn: boolean, pending: boolean, off: boolean }}
 */
export function useGrafanaOffByChoice() {
  const auth = useAuth()
  const edition = useEdition()
  const roles = Array.isArray(auth?.user?.roles) ? auth.user.roles : Array.isArray(auth?.roles) ? auth.roles : []
  const allowed = roles.includes('admin') || roles.includes('superadmin')
  const switchOn = switchOnHere(edition?.data)
  const enabled = Boolean(allowed && switchOn)
  const q = useQuery({
    queryKey: EFFECTIVE_CONFIG_KEY,
    queryFn: () => getEffectiveConfig(),
    enabled,
    retry: false,
    staleTime: 30_000,
  })
  const grafana = q.isSuccess ? consoleView(q.data).views.find((v) => v.name === 'grafana_ha')?.view : undefined
  return { switchOn, pending: enabled && q.isPending, off: enabled && grafana === 'off_by_choice' }
}
