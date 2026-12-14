import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { api } from '@/shared/lib/api.js'
import { getAppeals, getLicenseStatus, getNotificationInbox } from '@/shared/lib/adminApi.js'
import { useAuth } from '@/app/AuthContext.jsx'
import { useEdition } from '@/app/EditionContext.jsx'
import { usePilotReady } from '@/features/setup/hooks/usePilotReady.js'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { State } from '@/components/ksar/State.jsx'
import { NeedsYouPanel } from './components/NeedsYouPanel.jsx'
import { WebPathSection } from './components/WebPathSection.jsx'
import { WebPathDrawer } from './components/WebPathDrawer.jsx'
import { TrafficSection } from './components/TrafficSection.jsx'
import { SidePanels } from './components/SidePanels.jsx'
import { SectionBoundary } from './components/SectionBoundary.jsx'
import { useSystemHealth } from './api/useSystemHealth.js'
import { useHealthDetails } from './api/useHealthDetails.js'
import { useVerdictCounts } from './api/useVerdictCounts.js'
import { useTrafficSummary } from './api/useTrafficSummary.js'
import { useTopBlockedDomains } from './api/useTopBlockedDomains.js'
import { certAttentionDays } from './lib/certAttentionDays.js'
import { querySourceStatus } from './lib/needsYouSources.js'

export default function OverviewPage() {
  const { t, i18n } = useTranslation('overview')
  const qc = useQueryClient()
  const { canAuditRead, canPolicyEdit, isAdmin, hydrated } = useAuth()
  const pilot = usePilotReady()
  const { isModuleOn } = useEdition()
  const [searchParams, setSearchParams] = useSearchParams()
  const [deniedBanner, setDeniedBanner] = useState(false)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [verdictHours, setVerdictHours] = useState(24)

  useEffect(() => {
    if (searchParams.get('denied') === '1') {
      setDeniedBanner(true)
      setSearchParams({}, { replace: true })
    }
  }, [searchParams, setSearchParams])

  const prefsQ = useQuery({
    queryKey: ['user', 'preferences'],
    queryFn: async () => {
      const { data } = await api.get('/api/user/preferences')
      return data?.preferences ?? null
    },
  })
  const refreshSec = prefsQ.data?.dashboard_refresh_sec ?? 30
  const refetchIntervalMs = refreshSec === 0 ? false : refreshSec * 1000

  const healthQ = useSystemHealth({ refetchIntervalMs })
  const detailsQ = useHealthDetails({ refetchIntervalMs, enabled: canAuditRead })
  const verdictQ = useVerdictCounts({ hours: verdictHours, refetchIntervalMs, enabled: canAuditRead })
  const trafficQ = useTrafficSummary({ hours: verdictHours, refetchIntervalMs, enabled: canAuditRead })
  // F-095: lifetime / since-install totals are independent of the Overview window.
  const lifetimeVerdictQ = useVerdictCounts({ hours: 0, refetchIntervalMs, enabled: canAuditRead })
  const lifetimeTrafficQ = useTrafficSummary({ hours: 0, refetchIntervalMs, enabled: canAuditRead })
  const blockedQ = useTopBlockedDomains({ hours: verdictHours, limit: 8, refetchIntervalMs, enabled: canAuditRead })

  const inboxQ = useQuery({
    queryKey: ['notifications', 'inbox', 'open,acknowledged'],
    queryFn: () => getNotificationInbox('open,acknowledged'),
    refetchInterval: refetchIntervalMs === false ? false : 60_000,
    retry: false,
  })
  const licenseQ = useQuery({
    queryKey: ['admin', 'license', 'status'],
    queryFn: getLicenseStatus,
    retry: false,
  })
  const certQ = useQuery({
    queryKey: ['admin', 'certificates', 'status'],
    queryFn: async () => (await api.get('/admin/certificates/status')).data,
    enabled: isAdmin,
    retry: false,
  })
  const trustQ = useQuery({
    queryKey: ['admin', 'certificates', 'trust-summary'],
    queryFn: async () => (await api.get('/admin/certificates/trust-summary')).data,
    enabled: isAdmin,
    retry: false,
  })
  const appealsQ = useQuery({
    queryKey: ['admin', 'appeals', 'pending', 'overview'],
    queryFn: () => getAppeals({ status: 'pending', limit: 200 }),
    enabled: canAuditRead || canPolicyEdit,
    refetchInterval: refetchIntervalMs === false ? false : refetchIntervalMs,
  })
  const blocksQ = useQuery({
    queryKey: ['security-activity', 'overview', 'block'],
    queryFn: async () => {
      const params = new URLSearchParams({ limit: '8', offset: '0', verdict: 'block' })
      const { data } = await api.get(`/api/dashboard/traffic-requests?${params}`)
      return data
    },
    enabled: canAuditRead,
    refetchInterval: refetchIntervalMs === false ? false : 30_000,
  })

  const aboutQ = useQuery({
    queryKey: ['admin', 'about'],
    queryFn: async () => (await api.get('/admin/about')).data,
    retry: false,
    staleTime: 60_000,
  })
  const host =
    (aboutQ.data?.appliance_name && String(aboutQ.data.appliance_name).trim()) ||
    t('page.appliance')
  const updatedAt = healthQ.dataUpdatedAt
    ? new Date(healthQ.dataUpdatedAt).toLocaleTimeString(i18n.language, { hour: '2-digit', minute: '2-digit' })
    : '—'

  // F-095: "First day" only when no request was ever seen since install (not window-only, not pilot gates).
  // Window charts (verdictQ / trafficQ) stay scoped to verdictHours.
  const firstDay = useMemo(() => {
    if (!canAuditRead) return false
    if (pilot.isLoading || !lifetimeVerdictQ.isSuccess || !lifetimeTrafficQ.isSuccess) return false
    const lifetime =
      (lifetimeVerdictQ.data?.allow ?? 0) +
      (lifetimeVerdictQ.data?.block ?? 0) +
      (lifetimeVerdictQ.data?.rbi ?? 0)
    return lifetime === 0 && (lifetimeTrafficQ.data?.total_requests ?? 0) === 0
  }, [pilot.isLoading, lifetimeVerdictQ, lifetimeTrafficQ, canAuditRead])

  const sourceStates = useMemo(
    () => ({
      inbox: querySourceStatus(inboxQ),
      licence: querySourceStatus(licenseQ),
      cert: querySourceStatus({ ...certQ, enabled: isAdmin }),
      appeals: querySourceStatus({ ...appealsQ, enabled: canAuditRead || canPolicyEdit }),
    }),
    [inboxQ, licenseQ, certQ, appealsQ, isAdmin, canAuditRead, canPolicyEdit],
  )

  const needsLoading = Object.entries(sourceStates).some(([, s]) => s === 'pending')

  const appealsPending = appealsQ.isError ? null : (appealsQ.data?.appeals?.length ?? null)
  const seats = licenseQ.isError ? null : licenseQ.data?.utilization?.named_seats
  const certDays = certQ.isError ? null : certAttentionDays(certQ.data)

  const blockRows = blocksQ.data?.items ?? blocksQ.data?.rows ?? []

  const trustPath = useMemo(() => {
    if (!isAdmin) return { state: 'unavailable' }
    if (trustQ.isPending) return { state: 'loading' }
    if (trustQ.isError) return { state: 'unavailable' }
    const ep = trustQ.data?.endpoints
    if (!ep || ep.total == null) return { state: 'unavailable' }
    return {
      state: 'loaded',
      current: Number(ep.current ?? 0),
      total: Number(ep.total),
    }
  }, [isAdmin, trustQ.isPending, trustQ.isError, trustQ.data])

  const noRole = hydrated && !canAuditRead && !canPolicyEdit && !isAdmin

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ['dashboard'] })
    void qc.invalidateQueries({ queryKey: ['notifications'] })
    void qc.invalidateQueries({ queryKey: ['admin'] })
    void qc.invalidateQueries({ queryKey: ['security-activity'] })
    void qc.invalidateQueries({ queryKey: ['user', 'preferences'] })
  }

  if (noRole) {
    return (
      <StandardPage title={t('page.title')} subtitle={t('page.subtitle', { host })}>
        <State kind="locked" title={t('page.deniedTitle')}>
          {t('page.deniedDetail')}
        </State>
      </StandardPage>
    )
  }

  return (
    <StandardPage
      title={t('page.title')}
      subtitle={t('page.subtitle', { host })}
      actions={
        <div className="flex flex-wrap items-center gap-2 text-sm text-ink-slate">
          <span>
            {t('page.updated', { time: updatedAt })}
            {refreshSec === 0 ? ` · ${t('page.manual')}` : t('page.every', { seconds: refreshSec })}
          </span>
          {refreshSec === 0 ? (
            <Button type="button" variant="secondary" onClick={refreshAll}>
              {t('page.refresh')}
            </Button>
          ) : null}
        </div>
      }
      notice={
        <>
          {deniedBanner ? (
            <Notice
              tone="warning"
              title={t('page.deniedRedirectTitle')}
              action={
                <Button type="button" variant="ghost" onClick={() => setDeniedBanner(false)}>
                  {t('page.dismiss')}
                </Button>
              }
            >
              {t('page.deniedRedirectDetail')}
            </Notice>
          ) : null}
          {refreshSec === 0 ? (
            <Notice tone="info" title={t('page.manualNoticeTitle')}>
              {t('page.manualNoticeDetail')}
            </Notice>
          ) : null}
        </>
      }
    >
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(280px,340px)]">
        <div className="flex flex-col gap-5">
          <SectionBoundary label={t('needsYou.title')}>
            <NeedsYouPanel
              loading={needsLoading}
              inbox={inboxQ.isError ? null : inboxQ.data}
              certDaysLeft={certDays}
              appealsPending={appealsPending}
              licenseSeats={seats?.max ? { active: seats.active, max: seats.max } : null}
              firstDay={firstDay}
              sourceStates={sourceStates}
              onRefresh={refreshAll}
            />
          </SectionBoundary>
          <Notice tone="info" title={t('needsYou.pcSilentTitle')}>
            {t('needsYou.pcSilentUnavailable')}
          </Notice>
          <SectionBoundary label={t('webPath.title')}>
            <WebPathSection
              loading={healthQ.isPending || (canAuditRead && detailsQ.isPending)}
              error={healthQ.isError || (canAuditRead && detailsQ.isError)}
              onRetry={refreshAll}
              onDetail={() => setDrawerOpen(true)}
              components={healthQ.data?.components}
              healthDetails={detailsQ.data}
              trust={trustPath}
              aiOn={isModuleOn('ai-edge')}
            />
          </SectionBoundary>
          <SectionBoundary label={t('traffic.title', { hours: verdictHours })}>
            <TrafficSection
              hours={verdictHours}
              onHours={setVerdictHours}
              loading={verdictQ.isPending || trafficQ.isPending}
              error={verdictQ.isError || trafficQ.isError}
              onRetry={refreshAll}
              verdicts={verdictQ.data}
              hourly={trafficQ.data?.requests_per_hour}
              firstDay={firstDay}
            />
          </SectionBoundary>
        </div>
        <SectionBoundary>
          <SidePanels
            blockedLoading={blockedQ.isPending}
            blockedError={blockedQ.error}
            blockedItems={blockedQ.data?.items}
            blocksLoading={blocksQ.isPending}
            blocksError={blocksQ.error}
            blockRows={blockRows}
            onRefresh={refreshAll}
          />
        </SectionBoundary>
      </div>
      <SectionBoundary label={t('webPath.drawerTitle')}>
        <WebPathDrawer open={drawerOpen} onClose={() => setDrawerOpen(false)} components={healthQ.data?.components} />
      </SectionBoundary>
    </StandardPage>
  )
}
