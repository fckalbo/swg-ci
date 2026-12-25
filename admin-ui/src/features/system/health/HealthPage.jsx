import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CopyIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { shellSurfaceAccess } from '@/app/shellSurfaceAccess.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { Link } from 'react-router-dom'
import { useEdition } from '@/app/EditionContext.jsx'
import { useSystemHealth } from '@/features/overview/api/useSystemHealth.js'
import { healthStaleNotice } from '../lib/healthStale.js'
import { loadSignInOptions } from '@/shared/config/oidc.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { api } from '@/shared/lib/api.js'
import { gatewayRedundancy, groupHealthComponents } from '../lib/healthPlainGroups.js'
import {
  healthComponentLabel,
  healthRowNote,
  internetDownNotice,
  isOffByChoiceRow,
  isOwnMonitoringRow,
} from '../lib/healthComponentLabel.js'
import { OWN_MONITORING_PATH } from '../settings/ownMonitoringView.js'
import { DISK_CATEGORIES, diskUsageView } from '../lib/diskUsageView.js'
import { selfTestView } from '../lib/selfTestView.js'

/** @param {string | undefined} status */
function rowChip(status) {
  if (status === 'healthy') return 'allow'
  if (status === 'unhealthy' || status === 'proxy_down') return 'block'
  if (status === 'unknown') return 'accent'
  if (status === 'not_configured' || status === 'not_in_edition') return 'neutral'
  return 'neutral'
}

const SELFTEST_REASON_KEY = {
  no_report: 'healthPage.selfTestReasonNoReport',
  state_dir_missing: 'healthPage.selfTestReasonStateDirMissing',
}

/** @param {{ items: import('../lib/selfTestView.js').SelfTestItem[], title: string, tone: 'block' | 'safe' | 'neutral' }} props */
function SelfTestGroup({ items, title, tone }) {
  const { t } = useTranslation()
  if (!items.length) return null
  return (
    <div>
      <h3 className="text-sm font-medium">
        <Chip tone={tone}>{title}</Chip>
      </h3>
      <ul className="mt-1 list-disc ps-5 text-ink-slate">
        {items.map((c, i) => (
          <li key={`${c.id}-${i}`}>
            <span className="font-medium text-ink">{c.title || t('common.emptyValue')}</span>
            {c.fix ? <span> — {c.fix}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  )
}

/** @param {{ view: import('../lib/selfTestView.js').SelfTestView, canRun: boolean }} props */
function SelfTestResult({ view, canRun }) {
  const { t } = useTranslation()
  const when = 'when' in view && view.when ? (
    <p className="text-ink-slate">{t('healthPage.selfTestLastRun', { when: view.when.toLocaleString() })}</p>
  ) : null
  const ask = canRun ? null : <p className="text-ink-slate">{t('healthPage.selfTestAskSuperadmin')}</p>
  return (
    <div className="mt-3 space-y-2 text-sm" data-selftest-state={view.kind}>
      {view.kind === 'none' ? (
        <>
          <p className="font-medium text-ink">{t('healthPage.selfTestNoResult')}</p>
          {view.reason ? <p className="text-ink-slate">{t(SELFTEST_REASON_KEY[view.reason])}</p> : null}
          {ask}
        </>
      ) : null}
      {view.kind === 'unreadable' ? (
        <>
          <p className="font-medium text-ink">{t('healthPage.selfTestUnreadable')}</p>
          {ask}
        </>
      ) : null}
      {view.kind === 'empty' ? (
        <>
          {when}
          <p className="font-medium text-ink">{t('healthPage.selfTestNoChecks')}</p>
          {ask}
        </>
      ) : null}
      {view.kind === 'passed' ? (
        <>
          {when}
          <p className="text-ink-slate">{t('healthPage.selfTestAllPassed')}</p>
        </>
      ) : null}
      {view.kind === 'issues' ? (
        <>
          {when}
          <SelfTestGroup items={view.failed} title={t('healthPage.selfTestFailedTitle')} tone="block" />
          <SelfTestGroup items={view.warned} title={t('healthPage.selfTestWarnTitle')} tone="safe" />
          <SelfTestGroup items={view.skipped} title={t('healthPage.selfTestSkippedTitle')} tone="neutral" />
          {ask}
        </>
      ) : null}
    </div>
  )
}

function SelfTestCard() {
  const { t } = useTranslation()
  const auth = useAuth()
  const { isSuperadmin } = auth
  // Server GET /admin/selftest/last is require_role("auditor") (selftest/routes.py:22).
  const offered = shellSurfaceAccess(auth).healthSelfTest
  const toast = useToast()
  const qc = useQueryClient()
  const lastQ = useQuery({
    queryKey: ['admin', 'selftest', 'last'],
    queryFn: async () => {
      const { data } = await api.get('/admin/selftest/last')
      return data
    },
    retry: false,
    enabled: offered,
  })
  const runMut = useMutation({
    mutationFn: async () => (await api.post('/admin/selftest/run')).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'selftest', 'last'] })
      toast(t('healthPage.selfTestStarted'))
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })
  // Every hook above runs on every render: auth can change after the first one (W9 item 9 review).
  if (!offered) return null
  const notAvailable = lastQ.isError && (lastQ.error?.response?.status === 404 || lastQ.error?.response?.status === 501)

  if (notAvailable) {
    return (
      <Notice tone="info" title={t('healthPage.selfTestTitle')}>
        {t('healthPage.selfTestNotAvailable')}
      </Notice>
    )
  }

  // W9 item 9: read the real answer of GET /admin/selftest/last (lib/selfTestView.js). Never "passed"
  // unless a result exists, it has checks and every one is "pass".
  const view = lastQ.isSuccess ? selfTestView(lastQ.data) : null

  return (
    <section className="rounded-lg border border-seam bg-panel p-4">
      <h2 className="font-heading text-base font-semibold text-ink">{t('healthPage.selfTestTitle')}</h2>
      <p className="mt-1 text-sm text-ink-slate">{t('healthPage.selfTestHint')}</p>
      {lastQ.isPending ? <State kind="skeleton" className="mt-3" /> : null}
      {lastQ.isError ? (
        <State kind="error" title={t('healthPage.selfTestLoadError')}>
          {formatApiError(lastQ.error)}
        </State>
      ) : null}
      {view ? <SelfTestResult view={view} canRun={isSuperadmin} /> : null}
      {isSuperadmin ? (
        <div className="mt-3">
          <Button
            type="button"
            variant="secondary"
            disabled={runMut.isPending}
            onClick={() => runMut.mutate()}
          >
            {runMut.isPending ? t('healthPage.selfTestRunning') : t('healthPage.selfTestRun')}
          </Button>
        </div>
      ) : null}
    </section>
  )
}

/** W4-HW-d: the appliance's volumes (measured on the host), what fills them, Use new disk space. */
function DiskUsageCard() {
  const { t } = useTranslation()
  const auth = useAuth()
  const { isSuperadmin } = auth
  const toast = useToast()
  const queryClient = useQueryClient()
  const usageQ = useQuery({
    queryKey: ['dashboard', 'disk-usage'],
    queryFn: async () => (await api.get('/api/dashboard/disk-usage')).data,
    retry: false,
    refetchInterval: (q) => (q.state.data?.grow?.running || q.state.data?.categories_pending ? 5000 : false),
  })
  const growMut = useMutation({
    mutationFn: async () => (await api.post('/api/dashboard/disk-grow')).data,
    onSuccess: () => {
      toast(t('healthPage.diskGrowStarted'))
      queryClient.invalidateQueries({ queryKey: ['dashboard', 'disk-usage'] })
    },
    onError: (err) => toast(t('healthPage.diskGrowFailed', { detail: formatApiError(err) })),
  })
  const view = diskUsageView(usageQ.data)
  return (
    <section className="rounded-lg border border-seam bg-panel p-4" data-testid="disk-usage">
      <h2 className="font-heading text-base font-semibold text-ink">{t('healthPage.diskUsageTitle')}</h2>
      <p className="mt-1 text-sm text-ink-slate">{t('healthPage.diskUsageHint')}</p>
      {usageQ.isPending ? <State kind="skeleton" className="mt-3" /> : null}
      {usageQ.isError ? (
        <State kind="error" title={t('healthPage.diskUsageLoadError')}>
          {formatApiError(usageQ.error)}
        </State>
      ) : null}
      {usageQ.data ? (
        <div className="mt-3 space-y-2 text-sm">
          {view.dataDiskMissing ? (
            <div data-testid="data-disk-missing">
              <p className="text-red-700">{t('healthPage.dataDiskMissing')}</p>
              <p className="mt-1 text-sm text-ink-slate" data-testid="data-disk-journals-note">
                {t('healthPage.dataDiskJournalsNote')}
              </p>
            </div>
          ) : null}
          {view.unknown ? (
            <p className="text-red-700" data-testid="disk-usage-unknown">
              {t('healthPage.diskUsageUnknown')}
            </p>
          ) : (
            <>
              <p>
                {t('healthPage.diskUsageSummary', { percent: view.percent ?? 0 })}
                {view.alert === 'warn' ? (
                  <span className="ms-2 text-amber-700">{t('healthPage.diskUsageWarn')}</span>
                ) : null}
                {view.alert === 'crit' ? (
                  <span className="ms-2 text-red-700">{t('healthPage.diskUsageCrit')}</span>
                ) : null}
                {view.alert && view.alertVolume ? (
                  <span className="ms-1 text-ink-slate">
                    {t('healthPage.diskAlertVolume', { mount: view.alertVolume })}
                  </span>
                ) : null}
              </p>
              <ul className="space-y-1" data-testid="disk-volumes">
                {view.volumes.map((v) => (
                  <li
                    key={v.mount}
                    className={
                      v.alert === 'crit' ? 'text-red-700' : v.alert === 'warn' ? 'text-amber-700' : 'text-ink'
                    }
                  >
                    {t('healthPage.diskVolumeLine', {
                      name: t(`healthPage.diskVolume.${v.name}`),
                      mount: v.mount,
                      percent: v.percent ?? '?',
                      used: v.usedGb ?? '?',
                      total: v.totalGb ?? '?',
                    })}
                  </li>
                ))}
              </ul>
            </>
          )}
          {view.categoriesPending ? (
            <p className="text-ink-slate">{t('healthPage.diskCategoriesPending')}</p>
          ) : (
            <ul className="list-disc ps-5 text-ink-slate">
              {DISK_CATEGORIES.map((k) => (
                <li key={k}>
                  {t(`healthPage.diskCategory.${k}`)}: {Number(view.categories[k] || 0).toLocaleString()}{' '}
                  {t('healthPage.diskBytes')}
                </li>
              ))}
            </ul>
          )}
          {view.growRunning ? <p className="text-ink-slate">{t('healthPage.diskGrowInProgress')}</p> : null}
          {view.growError ? (
            <p className="text-red-700">{t('healthPage.diskGrowLastFailed', { detail: view.growError })}</p>
          ) : null}
          {isSuperadmin ? (
            <div className="mt-3">
              <Button
                type="button"
                variant="secondary"
                disabled={growMut.isPending || view.growRunning || view.dataDiskMissing}
                onClick={() => {
                  const ok = window.confirm(
                    t('healthPage.diskGrowConfirm', { volume: view.growVolume }),
                  )
                  if (ok) growMut.mutate()
                }}
              >
                {growMut.isPending || view.growRunning ? t('healthPage.diskGrowRunning') : t('healthPage.diskGrow')}
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  )
}

/** Unfinished Admin Changes trail entries — superadmin can acknowledge on this page. */
function AuditTrailIncompleteCard() {
  const { t, i18n } = useTranslation()
  const auth = useAuth()
  const { isSuperadmin } = auth
  // Server GET /admin/audit/verify is require_role("audit_reader") (admin.py:1340).
  const offered = shellSurfaceAccess(auth).healthAuditTrail
  const toast = useToast()
  const qc = useQueryClient()
  const [confirmOpen, setConfirmOpen] = useState(false)

  const verifyQ = useQuery({
    queryKey: ['admin', 'audit', 'verify'],
    queryFn: async () => {
      const { data } = await api.get('/admin/audit/verify')
      return data
    },
    retry: false,
    enabled: offered,
  })

  const ackMut = useMutation({
    mutationFn: async () => (await api.post('/admin/audit/incomplete/acknowledge')).data,
    onSuccess: async () => {
      setConfirmOpen(false)
      toast(t('healthPage.auditTrail.ackSuccess'))
      await qc.invalidateQueries({ queryKey: ['admin', 'audit', 'verify'] })
      await verifyQ.refetch()
    },
    onError: (err) => {
      toast(t('healthPage.auditTrail.ackFailed', { detail: formatApiError(err) }))
    },
  })
  // Same as SelfTestCard: every hook above runs on every render, auth can change after the first one.
  if (!offered) return null

  const status =
    verifyQ.data?.status ||
    (verifyQ.data?.issues || []).find((i) => i && i.reason === '_status')?.status
  const entries = Array.isArray(verifyQ.data?.incomplete_started) ? verifyQ.data.incomplete_started : []
  if (verifyQ.isPending || verifyQ.isError || status !== 'incomplete') return null

  return (
    <Notice tone="warning" title={t('health.auditTrail.incomplete.title')}>
      <div className="space-y-3 text-sm">
        <p>{t('health.auditTrail.incomplete.todo')}</p>
        {entries.length ? (
          <div>
            <p className="font-medium text-ink">{t('healthPage.auditTrail.listTitle')}</p>
            <ul className="mt-1 list-disc ps-5 text-ink-slate">
              {entries.map((row) => {
                const when = row?.at
                  ? new Date(String(row.at)).toLocaleString(i18n.language)
                  : t('common.emptyValue')
                return (
                  <li key={`seq-${row.seq}`}>
                    {t('healthPage.auditTrail.entryLine', {
                      seq: row.seq,
                      action: row.action || t('common.emptyValue'),
                      when,
                    })}
                  </li>
                )
              })}
            </ul>
          </div>
        ) : null}
        {isSuperadmin ? (
          <div>
            <Button type="button" variant="secondary" disabled={ackMut.isPending} onClick={() => setConfirmOpen(true)}>
              {t('healthPage.auditTrail.ackButton')}
            </Button>
            <Dialog
              open={confirmOpen}
              title={t('healthPage.auditTrail.ackConfirmTitle')}
              description={t('healthPage.auditTrail.ackConfirmBody')}
              confirmLabel={t('healthPage.auditTrail.ackConfirmLabel')}
              confirmDisabled={ackMut.isPending}
              onClose={() => {
                if (!ackMut.isPending) setConfirmOpen(false)
              }}
              onConfirm={() => ackMut.mutate()}
            />
          </div>
        ) : (
          <p className="text-ink-slate">{t('healthPage.auditTrail.needSuperadmin')}</p>
        )}
      </div>
    </Notice>
  )
}

/**
 * Y01–Y02 Health — plain-language groups, gateway redundancy, self-test when API exists.
 */
export default function HealthPage() {
  const { t } = useTranslation()
  const healthQ = useSystemHealth()
  const { isModuleOn } = useEdition()
  const hasLogStore = isModuleOn('obs_full')
  const ssoQ = useQuery({
    queryKey: ['auth', 'sign-in-options', 'health'],
    queryFn: () => loadSignInOptions(),
    retry: false,
    staleTime: 30_000,
  })
  const groups = useMemo(() => groupHealthComponents(healthQ.data), [healthQ.data])
  const gw = useMemo(() => gatewayRedundancy(healthQ.data), [healthQ.data])
  // W6F LABA-05: the appliance cannot reach the internet (or its DNS servers do not answer).
  const internetDown = useMemo(() => internetDownNotice(healthQ.data, t), [healthQ.data, t])
  const ssoUnknown = ssoQ.data?.sso_unknown === true
  const staleNotice = healthStaleNotice(healthQ.data, t)
  const checkedAt = healthQ.data?.checked_at
    ? new Date(healthQ.data.checked_at).toLocaleString()
    : null
  const nodeIds = useMemo(() => {
    const comps = healthQ.data?.components ?? []
    return ['envoy_a', 'envoy_b'].filter((id) => comps.some((c) => c.id === id))
  }, [healthQ.data])

  const { isAdmin, isSuperadmin } = useAuth()
  const canBundle = Boolean(isAdmin || isSuperadmin)
  const toast = useToast()
  const [copyBusy, setCopyBusy] = useState(false)
  const [bundleBusy, setBundleBusy] = useState(false)

  async function downloadSupportBundle() {
    if (!canBundle || bundleBusy) return
    setBundleBusy(true)
    try {
      const { data } = await api.post(
        '/admin/integrations/diagnostics/support-bundle',
        { consent: true },
        { responseType: 'blob' },
      )
      const blob = data instanceof Blob ? data : new Blob([data], { type: 'application/gzip' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'swg-support-bundle.tar.gz'
      a.click()
      URL.revokeObjectURL(url)
      toast?.success?.(t('healthPage.bundleDownloaded', { defaultValue: 'Support bundle downloaded' }))
    } catch (err) {
      toast?.error?.(formatApiError(err) || t('healthPage.bundleFailed', { defaultValue: 'Support bundle failed' }))
    } finally {
      setBundleBusy(false)
    }
  }

  async function copyForSupport() {
    if (copyBusy) return
    setCopyBusy(true)
    try {
      const lines = [
        'Amastan support summary',
        `checked_at=${healthQ.data?.checked_at || ''}`,
        `nodes=${nodeIds.join(',')}`,
        'Attach swg-support-bundle.tar.gz from Health (secrets redacted).',
      ]
      await navigator.clipboard.writeText(lines.join('\n'))
      toast?.success?.(t('healthPage.copyDone', { defaultValue: 'Copied for support' }))
    } catch {
      toast?.error?.(t('healthPage.copyFailed', { defaultValue: 'Could not copy' }))
    } finally {
      setCopyBusy(false)
    }
  }

  const actions = (
    <div className="flex flex-wrap gap-2">
      <Button type="button" variant="secondary" disabled={copyBusy} onClick={() => void copyForSupport()}>
        <CopyIcon className="size-4" aria-hidden />
        {t('healthPage.copySupport')}
      </Button>
      {canBundle ? (
        <Button type="button" variant="secondary" disabled={bundleBusy} onClick={() => void downloadSupportBundle()}>
          {bundleBusy
            ? t('healthPage.bundleWorking', { defaultValue: 'Building…' })
            : t('healthPage.downloadBundle', { defaultValue: 'Download support bundle' })}
        </Button>
      ) : null}
    </div>
  )

  return (
    <StandardPage
      title={t('healthPage.title')}
      subtitle={t('healthPage.subtitle')}
      honesty={t('healthPage.honesty')}
      actions={actions}
    >
      {staleNotice ? (
        <div data-testid="health-read-only">
          <Notice tone="warning" title={staleNotice.title}>
            {staleNotice.body}
          </Notice>
        </div>
      ) : null}

      {ssoUnknown ? (
        <Notice tone="warning" title={t('healthPage.ssoUnknownTitle')}>
          {t('healthPage.ssoUnknownBody')}
        </Notice>
      ) : null}

      {healthQ.data && healthQ.data.models_ready === false ? (
        // W6F-LABA-ALERTS (LABA-07): Triton stopped is its own case (the AI service does not answer).
        healthQ.data.models_detail === 'ai_service_unreachable' ? (
          <Notice tone="warning" title={t('health.aiServiceDownTitle')}>
            {t('health.aiServiceDownDetail')}
          </Notice>
        ) : (
          <Notice tone="warning" title={t('health.modelsNotLoadedTitle')}>
            {t('health.modelsNotLoadedDetail')}
          </Notice>
        )
      ) : null}

      {(healthQ.data?.settings_warnings?.length || healthQ.data?.warnings?.length) ? (
        <Notice tone="warning" title={t('healthPage.settingsWarningsTitle')}>
          <ul className="list-disc ps-5">
            {(healthQ.data.settings_warnings || healthQ.data.warnings || []).map((w) => (
              <li key={String(w)}>{String(w)}</li>
            ))}
          </ul>
        </Notice>
      ) : null}

      {internetDown ? (
        <Notice tone="warning" title={internetDown.title}>
          {internetDown.body}
        </Notice>
      ) : null}

      {gw.singleGatewayDown ? (
        <Notice tone="warning" title={t('healthPage.oneGatewayDownTitle')}>
          {t('healthPage.oneGatewayDownBody')}
        </Notice>
      ) : null}

      <AuditTrailIncompleteCard />

      {healthQ.isPending ? <State kind="skeleton" /> : null}
      {healthQ.isError ? (
        <State kind="error" title={t('health.loadError')}>
          {formatApiError(healthQ.error)}
        </State>
      ) : null}

      {!healthQ.isPending && !healthQ.isError ? (
        <div className="flex flex-col gap-6">
          <section className="rounded-lg border border-seam bg-panel p-4" data-testid="node-facts">
            <h2 className="font-heading text-base font-semibold text-ink">{t('healthPage.nodeFactsTitle')}</h2>
            <p className="mt-1 text-sm text-ink-slate">{t('healthPage.nodeFactsHint')}</p>
            {(() => {
              const facts = healthQ.data?.node_facts || {}
              const enc = facts.disk_encryption || {}
              const clock = facts.clock_sync || {}
              const encLabel =
                enc.state === 'on'
                  ? t('healthPage.encryptionOn')
                  : enc.state === 'off'
                    ? t('healthPage.encryptionOff')
                    : t('healthPage.factNotKnown')
              const clockLabel =
                clock.synchronised === true
                  ? t('healthPage.clockSynced', { source: clock.source || t('healthPage.factNotKnown') })
                  : clock.synchronised === false
                    ? t('healthPage.clockNotSynced')
                    : t('healthPage.factNotKnown')
              const version =
                facts.product_version && facts.product_version !== 'not_known'
                  ? facts.product_version
                  : t('healthPage.factNotKnown')
              const backup =
                facts.last_backup_at && facts.last_backup_at !== 'not_known'
                  ? new Date(facts.last_backup_at).toLocaleString()
                  : t('healthPage.factNotKnown')
              const readySince = healthQ.data?.ready_since
                ? new Date(healthQ.data.ready_since).toLocaleString()
                : t('healthPage.factNotKnown')
              const images =
                healthQ.data?.images_loaded != null && healthQ.data?.images_total != null
                  ? t('healthPage.imagesLoaded', {
                      loaded: healthQ.data.images_loaded,
                      total: healthQ.data.images_total,
                    })
                  : t('healthPage.factNotKnown')
              const applied = healthQ.data?.policy_applied
              return (
                <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
                  <div>
                    <dt className="text-ink-slate">{t('healthPage.factVersion')}</dt>
                    <dd className="text-ink">{version}</dd>
                  </div>
                  <div>
                    <dt className="text-ink-slate">{t('healthPage.factEncryption')}</dt>
                    <dd className="text-ink">{encLabel}</dd>
                  </div>
                  <div>
                    <dt className="text-ink-slate">{t('healthPage.factClock')}</dt>
                    <dd className="text-ink">{clockLabel}</dd>
                  </div>
                  <div>
                    <dt className="text-ink-slate">{t('healthPage.factLastBackup')}</dt>
                    <dd className="text-ink">{backup}</dd>
                  </div>
                  <div>
                    <dt className="text-ink-slate">{t('healthPage.readySince')}</dt>
                    <dd className="text-ink">{readySince}</dd>
                  </div>
                  <div>
                    <dt className="text-ink-slate">{t('healthPage.imagesLoadedLabel')}</dt>
                    <dd className="text-ink">{images}</dd>
                  </div>
                  <div className="sm:col-span-2">
                    <dt className="text-ink-slate">{t('healthPage.policyAppliedTitle')}</dt>
                    <dd className="text-ink">
                      {applied?.total
                        ? `${applied.applied_count} / ${applied.total}`
                        : t('healthPage.factNotKnown')}
                    </dd>
                  </div>
                </dl>
              )
            })()}
          </section>

          <section className="rounded-lg border border-seam bg-panel p-4">
            <h2 className="font-heading text-base font-semibold text-ink">{t('healthPage.nodesTitle')}</h2>
            <p className="mt-1 text-sm text-ink-slate">{t('healthPage.nodesHint')}</p>
            {checkedAt ? (
              <p className="mt-1 text-xs text-ink-slate">
                {t('healthPage.checkedAt', { defaultValue: 'Checked at {{when}}', when: checkedAt })}
              </p>
            ) : null}
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              {nodeIds.map((id) => {
                const row = (healthQ.data?.components ?? []).find((c) => c.id === id)
                const tone = rowChip(row?.status)
                return (
                  <div
                    key={id}
                    className={`rounded-md border border-seam p-3 ${gw.singleGatewayDown && row?.status === 'unhealthy' ? 'ring-1 ring-block' : ''}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-ink">{t(`healthPage.node.${id}`, id)}</span>
                      <Chip tone={tone}>{t(`healthPage.status.${row?.status || 'unknown'}`)}</Chip>
                    </div>
                    {row?.status === 'unknown' && row?.detail ? (
                      <p className="mt-1 text-xs text-ink-slate">
                        {t('healthPage.unknownReason', { reason: row.detail })}
                      </p>
                    ) : null}
                    <p className="mt-1 text-xs text-ink-slate">{t('healthPage.nodeRole')}</p>
                    <MonoText className="mt-1 text-xs">{id}</MonoText>
                  </div>
                )
              })}
            </div>
          </section>

          {groups.map((g) => (
            <section key={g.id} className="rounded-lg border border-seam bg-panel">
              <div className="border-b border-seam px-4 py-3">
                <h2 className="font-heading text-base font-semibold text-ink">{t(`healthPage.group.${g.id}.title`)}</h2>
                <p className="text-sm text-ink-slate">{t(`healthPage.group.${g.id}.hint`)}</p>
              </div>
              {g.rows.length === 0 ? (
                <p className="p-4 text-sm text-ink-slate">{t('healthPage.groupEmpty')}</p>
              ) : (
                <Table>
                  <TableFrame label={t(`healthPage.group.${g.id}.title`)}>
                    <TableHead>
                      <tr>
                        <TableCell header>{t('healthPage.colPlain')}</TableCell>
                        <TableCell header>{t('healthPage.colState')}</TableCell>
                        <TableCell header>{t('healthPage.colTechnical')}</TableCell>
                      </tr>
                    </TableHead>
                    <tbody>
                      {g.rows.map((row) => (
                        <TableRow key={row.id}>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <span>{healthComponentLabel(String(row.id || ''), row.status, t)}</span>
                              {hasLogStore ? (
                                <Link
                                  to={`/system/logs?service=${encodeURIComponent(String(row.id || ''))}`}
                                  className="text-xs font-medium text-petrol hover:underline"
                                >
                                  {t('healthPage.openLogs', { defaultValue: 'Open logs' })}
                                </Link>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <Chip tone={rowChip(row.status)}>
                                {isOffByChoiceRow(row)
                                  ? t('ownMonitoring.health.offByChoice')
                                  : t(`healthPage.status.${row.status || 'unknown'}`)}
                              </Chip>
                              {healthRowNote(row, t) ? (
                                <span className="text-xs text-ink-slate">{healthRowNote(row, t)}</span>
                              ) : null}
                              {isOwnMonitoringRow(row) ? (
                                <Link to={OWN_MONITORING_PATH} className="text-xs font-medium text-petrol underline">
                                  {t('ownMonitoring.health.open')}
                                </Link>
                              ) : null}
                              {checkedAt ? (
                                <span className="text-xs text-ink-slate">
                                  {t('healthPage.checkedAt', { defaultValue: 'Checked at {{when}}', when: checkedAt })}
                                </span>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell>
                            <MonoText className="text-xs">{String(row.id)}</MonoText>
                          </TableCell>
                        </TableRow>
                      ))}
                    </tbody>
                  </TableFrame>
                </Table>
              )}
            </section>
          ))}

          <DiskUsageCard />
          <SelfTestCard />
        </div>
      ) : null}
    </StandardPage>
  )
}
