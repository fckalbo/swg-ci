import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getDirectorySyncStatus, getLdapFederation } from '@/shared/lib/adminApi.js'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { identityBadgeTone, identityLdapBadge } from '../lib/identityStatus.js'

function countOrGap(value, t) {
  if (value == null || value === '') return t('identity.connection.notAvailableYet')
  return String(value)
}

function isForbidden(err) {
  const status = err?.response?.status ?? err?.status
  return status === 403 || status === 401
}

/** D01 right-hand status panel (connection tab). P-x: refused status ≠ "Never". */
export default function ConnectionStatusAside() {
  const { t } = useTranslation('people')
  const ldapQ = useQuery({ queryKey: ['admin', 'identity', 'ldap'], queryFn: () => getLdapFederation() })
  const syncQ = useQuery({ queryKey: ['admin', 'directory', 'sync-status'], queryFn: () => getDirectorySyncStatus() })

  if (ldapQ.isPending || syncQ.isPending) {
    return <State kind="skeleton" title={t('identity.connection.statusPanelTitle')} />
  }

  const refused = (ldapQ.isError && isForbidden(ldapQ.error)) || (syncQ.isError && isForbidden(syncQ.error))
  if (refused) {
    return (
      <aside className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4">
        <h2 className="text-sm font-semibold text-ink">{t('identity.connection.statusPanelTitle')}</h2>
        <Notice tone="warning" title={t('identity.connection.notVisibleTitle', 'Not visible to your role')}>
          {t(
            'identity.connection.notVisibleBody',
            'Directory sync status is not available for your role. Ask an admin if you need the last sync time.',
          )}
        </Notice>
      </aside>
    )
  }

  if (ldapQ.isError || syncQ.isError) {
    return (
      <aside className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4">
        <h2 className="text-sm font-semibold text-ink">{t('identity.connection.statusPanelTitle')}</h2>
        <State kind="error" title={t('identity.connection.statusPanelTitle')}>
          {t('identity.connection.notAvailableYet')}
        </State>
      </aside>
    )
  }

  const configured = Boolean(ldapQ.data?.configured)
  const badge = identityLdapBadge({
    configured,
    detail: ldapQ.data?.detail || '',
    lastSyncOk: ldapQ.data?.lastSyncOk,
    keycloakAdminOk: ldapQ.data?.keycloakAdminOk,
  })
  const tone = identityBadgeTone(badge)
  const chipTone = tone === 'ok' ? 'allow' : tone === 'warn' ? 'safe' : 'neutral'

  const sync = syncQ.data || {}
  const secureScheme = ldapQ.data?.tls?.scheme
  const secureLine =
    secureScheme === 'ldaps' || secureScheme === 'LDAPS'
      ? t('identity.connection.secureYes', { scheme: secureScheme })
      : secureScheme
        ? t('identity.connection.securePlain', { scheme: secureScheme })
        : t('identity.connection.notAvailableYet')

  const lastSync = ldapQ.data?.last_sync || sync.last_sync
  const rows = [
    {
      label: t('identity.connection.lastSync'),
      value: lastSync || t('identity.import.never'),
    },
    { label: t('identity.connection.secureConnection'), value: secureLine },
    { label: t('identity.connection.peopleCount'), value: countOrGap(sync.users_count ?? sync.user_count, t) },
    { label: t('identity.connection.computersCount'), value: countOrGap(sync.computers_count ?? sync.computer_count, t) },
    { label: t('identity.connection.groupsCount'), value: countOrGap(sync.groups_synced, t) },
  ]

  return (
    <aside className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4">
      <h2 className="text-sm font-semibold text-ink">{t('identity.connection.statusPanelTitle')}</h2>
      <Chip tone={chipTone}>
        {badge === 'connected'
          ? t('identity.ldap.badgeConnected')
          : badge === 'degraded'
            ? t('identity.ldap.badgeDegraded')
            : t('identity.ldap.badgeOff')}
      </Chip>
      <dl className="flex flex-col gap-2 text-[0.8125rem]">
        {rows.map((row) => (
          <div key={row.label} className="flex flex-col gap-0.5">
            <dt className="text-ink-faint">{row.label}</dt>
            <dd className="font-mono text-ink">{row.value}</dd>
          </div>
        ))}
      </dl>
      <Notice tone="info" title={t('identity.connection.upnTitle')}>
        {t('identity.connection.upnBody')}
      </Notice>
    </aside>
  )
}
