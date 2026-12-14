import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { Chip } from '@/components/ksar/Chip.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableSkeleton } from '@/components/ksar/Table.jsx'
import { useEntitlements } from '@/features/billing/api/useEntitlements.js'
import { useEdition } from '@/app/EditionContext.jsx'
import { dlpKeepsEvidence } from '@/app/editionModules.js'
import DataLeaksNotLicensed from './NotLicensed.jsx'
import FlaggedTab, { FlaggedTabActions } from './FlaggedTab.jsx'
import RulesTab from './RulesTab.jsx'
import KnownFilesTab from './KnownFilesTab.jsx'
import ExceptionsTab from './ExceptionsTab.jsx'
import { getDlpEvents, getDlpExceptions, getDlpFingerprints } from '@/shared/lib/adminApi.js'
import { DLP_EVENTS_LIMIT_MAX } from '@/shared/lib/dlpEventsQuery.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const TAB_IDS = ['flagged', 'rules', 'known', 'exceptions']

export default function DataLeaksPage() {
  const { t } = useTranslation('dataleaks')
  const { data: editionData } = useEdition()
  const keepsEvidence = dlpKeepsEvidence(editionData)
  const { isDlpEnabled, isLoading: entitlementsLoading, isError: entitlementsError, error: entitlementsErr } =
    useEntitlements()
  const [searchParams, setSearchParams] = useSearchParams()
  const rawTab = searchParams.get('tab') || 'flagged'
  const tab = TAB_IDS.includes(rawTab) ? rawTab : 'flagged'

  const eventsQ = useQuery({
    queryKey: ['admin', 'dlp-events', 'violations'],
    queryFn: () => getDlpEvents({ limit: DLP_EVENTS_LIMIT_MAX, hours: 168, view: 'violations' }),
    enabled: isDlpEnabled,
    staleTime: 30_000,
  })
  const fpQ = useQuery({
    queryKey: ['admin', 'dlp-fingerprints'],
    queryFn: getDlpFingerprints,
    enabled: isDlpEnabled,
    staleTime: 60_000,
  })
  const exQ = useQuery({
    queryKey: ['admin', 'dlp-exceptions'],
    queryFn: getDlpExceptions,
    enabled: isDlpEnabled,
    staleTime: 60_000,
  })

  if (entitlementsLoading) {
    return (
      <StandardPage title={t('title')} subtitle={t('subtitle')} actions={<Chip tone="neutral">{t('detectOnlyBadge')}</Chip>}>
        <TableSkeleton columns={4} label={t('flagsLoading')} />
      </StandardPage>
    )
  }

  if (entitlementsError) {
    return (
      <StandardPage title={t('title')} subtitle={t('subtitle')}>
        <State kind="error" title={t('entitlementsLoadError')}>
          {formatApiError(entitlementsErr)}
        </State>
      </StandardPage>
    )
  }

  if (!isDlpEnabled) return <DataLeaksNotLicensed />

  const events = eventsQ.data?.items
  const flaggedCount = eventsQ.isSuccess && events ? events.length : null
  const knownCount = fpQ.isSuccess ? (fpQ.data?.items?.length ?? 0) : null
  const exCount = exQ.isSuccess ? (exQ.data?.items?.length ?? 0) : null

  const tabs = [
    {
      id: 'flagged',
      label: flaggedCount == null ? t('tabFlagged') : `${t('tabFlagged')} (${flaggedCount})`,
    },
    { id: 'rules', label: t('tabRules') },
    {
      id: 'known',
      label: knownCount == null ? t('tabKnownFiles') : `${t('tabKnownFiles')} (${knownCount})`,
    },
    {
      id: 'exceptions',
      label: exCount == null ? t('tabExceptions') : `${t('tabExceptions')} (${exCount})`,
    },
  ]

  return (
    <StandardPage
      title={t('title')}
      subtitle={t('subtitle')}
      actions={
        <>
          <Chip tone="neutral">{t('detectOnlyBadge')}</Chip>
          {tab === 'flagged' && events ? <FlaggedTabActions events={events} /> : null}
        </>
      }
      notice={
        keepsEvidence ? null : (
          <p className="text-sm text-ink-slate" data-testid="dlp-detect-only">
            {t('detectOnlyNoCopy')}
          </p>
        )
      }
      tabs={tabs}
      tab={tab}
      onTab={(id) => {
        const next = new URLSearchParams(searchParams)
        if (id === 'flagged') next.delete('tab')
        else next.set('tab', id)
        setSearchParams(next, { replace: true })
      }}
    >
      {tab === 'flagged' ? <FlaggedTab /> : null}
      {tab === 'rules' ? <RulesTab /> : null}
      {tab === 'known' ? <KnownFilesTab /> : null}
      {tab === 'exceptions' ? <ExceptionsTab /> : null}
    </StandardPage>
  )
}
