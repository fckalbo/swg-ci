import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { useEdition } from '@/app/EditionContext.jsx'
import { pickDataPlaneIpv4 } from '@/features/setup/lib/enrollServerUrl.js'
import { pickManagementIpv4 } from '@/features/setup/lib/pickManagementIpv4.js'
import { getNetworkDesired } from '@/shared/lib/adminApi.js'
import { loadSignInOptions } from '@/shared/config/oidc.js'
import { buildOperatorToolLinks } from '@/shared/lib/operatorToolLinks.js'
import { GRAFANA_OFF_PATH } from '@/features/system/settings/ownMonitoringView.js'
import { useGrafanaOffByChoice } from '@/features/system/settings/useOwnMonitoringConsole.js'

/**
 * Security Onion-style Tools rows: Grafana / Keycloak / Prometheus / Alertmanager / remote browser.
 * Same sidebar class as Setup wizard. External hop, new tab.
 * Goblin relay is data :4443. Envoy admin is loopback-only — not listed.
 */
export default function OperatorToolLinks({ className = '' }) {
  const { t } = useTranslation()
  const protocol = typeof window !== 'undefined' ? window.location.protocol : 'http:'
  const grafanaBase =
    typeof import.meta !== 'undefined' && import.meta.env ? import.meta.env.VITE_GRAFANA_BASE_URL : ''
  const envDataIp =
    typeof import.meta !== 'undefined' && import.meta.env ? import.meta.env.VITE_SWG_DATA_IP : ''

  const desiredQ = useQuery({
    queryKey: ['admin', 'network', 'desired', 'operator-tools'],
    queryFn: getNetworkDesired,
    staleTime: 60_000,
    retry: false,
  })
  const ssoQ = useQuery({
    queryKey: ['auth', 'sign-in-options', 'operator-tools'],
    queryFn: () => loadSignInOptions(),
    staleTime: 60_000,
    retry: false,
  })
  const dataHostname = pickDataPlaneIpv4(desiredQ.data) || String(envDataIp || '').trim()
  const managementHostname =
    pickManagementIpv4(desiredQ.data) ||
    (typeof window !== 'undefined' ? window.location.hostname : '')

  // Prometheus is on the management address only on the HA layout (GET /admin/edition `layout`);
  // Grafana opens only for admin / superadmin. Keycloak only with SSO on. Alertmanager only when published.
  const { data: edition } = useEdition()
  const { user } = useAuth()
  const ssoEnabled = ssoQ.data?.sso_enabled === true
  // Product packs publish Alertmanager on loopback only; HA lab can publish it.
  const alertmanagerPublished = edition?.layout === 'ha'
  // W9-6: once Grafana is off by "Use my monitoring", /grafana/ answers 502; open the console page instead.
  const grafanaOff = useGrafanaOffByChoice().off

  const links = buildOperatorToolLinks({
    hostname: managementHostname,
    protocol,
    grafanaBase,
    dataHostname,
    layout: edition?.layout,
    roles: user?.roles,
    managementHostname,
    ssoEnabled,
    alertmanagerPublished,
  })

  const items = [
    {
      id: 'grafana',
      href: links.grafana,
      to: links.grafana && grafanaOff ? GRAFANA_OFF_PATH : '',
      label: grafanaOff ? t('ownMonitoring.grafana.navLabel') : t('nav.grafana', { defaultValue: 'Grafana' }),
    },
    { id: 'keycloak', href: links.keycloak, label: t('nav.keycloak', { defaultValue: 'Keycloak' }) },
    { id: 'prometheus', href: links.prometheus, label: t('nav.prometheus', { defaultValue: 'Prometheus' }) },
    { id: 'alertmanager', href: links.alertmanager, label: t('nav.alertmanager', { defaultValue: 'Alertmanager' }) },
    {
      id: 'remoteBrowser',
      href: links.remoteBrowser,
      label: t('nav.remoteBrowser', { defaultValue: 'Safe browser' }),
    },
  ].filter((item) => item.href)

  return (
    <>
      {items.map((item) =>
        item.to ? (
          <Link key={item.id} to={item.to} className={className}>
            {item.label}
          </Link>
        ) : (
          <a
            key={item.id}
            href={item.href}
            target="_blank"
            rel="noopener noreferrer"
            className={className}
          >
            {item.label}
          </a>
        ),
      )}
    </>
  )
}
