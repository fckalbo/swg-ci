import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { getNetworkIsolation } from '@/shared/lib/adminApi.js'
import { useNetworkCapabilities } from '@/features/network/hooks/useNetworkCapabilities.js'
import ApplianceNetworkWizard from '@/features/network/components/ApplianceNetworkWizard.jsx'

// F-077: real ports per plane (management console is HTTPS :8443, not 8080/8090).
const MANAGEMENT_ENDPOINTS = [
  { key: 'console', ports: '8443' },
]

const DATA_ENDPOINTS = [
  { key: 'web', ports: '80 / 443' },
  { key: 'enrol', ports: '8010 HTTP' },
  { key: 'agent', ports: '8443 HTTPS' },
  { key: 'rbi', ports: '4443' },
]

function isolationModeLabel(mode, t) {
  const m = String(mode || '').toLowerCase()
  if (m === 'linked') return t('network.mode.linked')
  if (m === 'isolated') return t('network.mode.isolated')
  return m || t('common.emptyValue')
}

export default function NetworkOverviewPanel() {
  const { t } = useTranslation()
  const { t: tComputers } = useTranslation('computers')
  const { isSuperadmin, isAdmin } = useAuth()
  const capsQ = useNetworkCapabilities({ enabled: isAdmin })
  const isoQ = useQuery({ queryKey: ['network', 'isolation'], queryFn: getNetworkIsolation, enabled: isAdmin })
  const hostManageable = Boolean(capsQ.data?.host_network_manageable)

  const mgmtAddr = isoQ.data?.management_address || t('common.emptyValue')
  const dataAddr = isoQ.data?.data_address || t('common.emptyValue')
  const modeWord = isolationModeLabel(isoQ.data?.mode ?? isoQ.data?.traffic_mode, t)
  const canIsolate = isoQ.data?.can_isolate === true
  const cannotReason = isoQ.data?.cannot_isolate_reason

  function scrollToWizard() {
    document.getElementById('appliance-network-wizard')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <div className="flex flex-col gap-5">
      <p className="text-sm text-ink-slate">{t('network.addressesHint')}</p>
      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-lg border border-seam bg-panel p-4">
          <h2 className="font-heading text-base font-semibold text-ink">{t('network.roles.management')}</h2>
          <p className="mt-1 text-sm text-ink-slate">{t('network.roles.managementHint')}</p>
          <p className="mt-2 text-sm">
            {t('network.managementAddress')}: <MonoText>{mgmtAddr}</MonoText>
          </p>
          <ul className="mt-3 space-y-2 text-sm">
            {MANAGEMENT_ENDPOINTS.map((e) => (
              <li key={e.key} className="flex justify-between gap-2 border-b border-seam pb-2 last:border-0">
                <span>{t(`network.endpoint.${e.key}`)}</span>
                <MonoText>{e.ports}</MonoText>
              </li>
            ))}
          </ul>
        </section>
        <section className="rounded-lg border border-seam bg-panel p-4">
          <h2 className="font-heading text-base font-semibold text-ink">{t('network.roles.data')}</h2>
          <p className="mt-1 text-sm text-ink-slate">{t('network.roles.dataHint')}</p>
          <p className="mt-2 text-sm">
            {t('network.dataAddress')}: <MonoText>{dataAddr}</MonoText>
          </p>
          <ul className="mt-3 space-y-2 text-sm">
            {DATA_ENDPOINTS.map((e) => (
              <li key={e.key} className="flex justify-between gap-2 border-b border-seam pb-2 last:border-0">
                <span>{t(`network.endpoint.${e.key}`)}</span>
                <MonoText>{e.ports}</MonoText>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section className="rounded-lg border border-seam bg-panel p-4">
        <h2 className="font-heading text-base font-semibold text-ink">{t('network.modeTitle')}</h2>
        <p className="mt-1 text-sm text-ink-slate">{t('network.modeCurrent', { mode: modeWord })}</p>
        {isoQ.isError ? (
          <State kind="error" title={t('network.isolationError')}>
            {formatApiError(isoQ.error)}
          </State>
        ) : null}
        {isSuperadmin ? (
          <>
            <Button
              type="button"
              variant="secondary"
              className="mt-3"
              disabled={!canIsolate}
              title={!canIsolate ? cannotReason || t('network.twoNicRule') : undefined}
              onClick={canIsolate ? scrollToWizard : undefined}
            >
              {t('network.isolateAction')}
            </Button>
            {!canIsolate && cannotReason ? (
              <p className="mt-2 text-sm text-ink-slate">{cannotReason}</p>
            ) : null}
          </>
        ) : (
          <p className="mt-2 text-sm text-ink-slate">{t('network.isolateSuperadmin')}</p>
        )}
        <Notice tone="info">{t('network.twoNicRule')}</Notice>
      </section>

      {isAdmin ? (
        <>
          {capsQ.isPending ? <State kind="skeleton" /> : null}
          {capsQ.isError ? (
            <State kind="error" title={t('network.capabilitiesError')}>
              {formatApiError(capsQ.error)}
            </State>
          ) : null}
          {!hostManageable ? (
            <Notice tone="info" title={tComputers('addressChange.hostExternalTitle')}>
              {tComputers('addressChange.hostExternalBody')}
            </Notice>
          ) : isSuperadmin ? (
            <div id="appliance-network-wizard">
              <ApplianceNetworkWizard />
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  )
}
