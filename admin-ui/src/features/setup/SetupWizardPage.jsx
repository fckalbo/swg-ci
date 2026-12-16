import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CheckIcon,
  CopyIcon,
  Loader2Icon,
  RefreshCwIcon,
} from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { Toast } from '@/components/ksar/Toast.jsx'
import { State } from '@/components/ksar/State.jsx'
import { UnsavedChangesGuard } from '@/components/ksar/UnsavedChangesGuard.jsx'
import { SetupShell } from '@/features/setup/components/SetupShell.jsx'
import { SetupStepRail } from '@/features/setup/components/SetupStepRail.jsx'
import { SetupNetworkFields } from '@/features/setup/components/SetupNetworkFields.jsx'
import { SetupNetworkTrial } from '@/features/setup/components/SetupNetworkTrial.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { useEntitlements } from '@/features/billing/api/useEntitlements.js'
import { useNetworkCapabilities } from '@/features/network/hooks/useNetworkCapabilities.js'
import { createEnrollmentCode, fetchClassifyCanary, listLiveEndpoints, listTrafficRequests } from '@/features/setup/api/setupApi.js'
import { buildAdminUiUrl } from '@/features/setup/lib/buildAdminUiUrl.js'
import { buildLdapTestRequest } from '@/features/setup/lib/buildLdapTestRequest.js'
import {
  endpointIdSet,
  findEndpointAfterCode,
  normalizeEndpointRows,
} from '@/features/setup/lib/firstPcTracking.js'
import { formatLicenseExpiry } from '@/features/setup/lib/formatLicenseExpiry.js'
import { licenseActivationErrorKind, isLicenseBoundToOtherAppliance } from '@/features/setup/lib/licenseBound.js'
import { pickManagementIpv4 } from '@/features/setup/lib/pickManagementIpv4.js'
import {
  trafficRowsForEndpoint,
  trafficRowsLackIdentifyingFields,
} from '@/features/setup/lib/trafficMatch.js'
import { usePilotReady } from '@/features/setup/hooks/usePilotReady.js'
import {
  buildDataProxyAddress,
  buildEnrollServerUrl,
} from '@/features/setup/lib/enrollServerUrl.js'
import {
  loadWizardProgress,
  saveWizardProgress,
} from '@/features/setup/lib/wizardStorage.js'
import { nextScreen, previousScreen, railStepForScreen } from '@/features/setup/lib/wizardSteps.js'
import {
  activateLicense,
  getClientGatewayProfile,
  getDirectorySyncStatus,
  getLdapFederation,
  getNetworkDesired,
  getNetworkIsolation,
  getNetworkStatus,
  postLdapTest,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { api } from '@/shared/lib/api.js'
import WindowsLoginPanel from '@/features/people/directory/WindowsLoginPanel.jsx'

const DEFAULT_SCREEN = 'welcome'

export default function SetupWizardPage() {
  const { t, i18n } = useTranslation(['setup', 'protect'])
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { isSuperadmin } = useAuth()
  const { status: licenseStatus, license, refetch: refetchLicense, isLoading: licenseLoading } = useEntitlements()
  const capsQ = useNetworkCapabilities({ enabled: isSuperadmin })
  const hostManageable = Boolean(capsQ.data?.host_network_manageable)

  const persisted = loadWizardProgress()
  const [screen, setScreen] = useState(persisted?.stepId || DEFAULT_SCREEN)
  const [summaries, setSummaries] = useState(persisted?.summaries || {})
  const [skippedPeople, setSkippedPeople] = useState(Boolean(persisted?.skippedPeople))
  const [toast, setToast] = useState('')
  const [licenseToken, setLicenseToken] = useState('')
  const [enrollCode, setEnrollCode] = useState(null)
  const [trackedDeviceId, setTrackedDeviceId] = useState(persisted?.enrolledDeviceId || '')
  const [canaryOk, setCanaryOk] = useState(false)
  const [baselineEndpointIds, setBaselineEndpointIds] = useState(() => new Set())
  const [baselineReady, setBaselineReady] = useState(false)
  const [networkTrialRolledBack, setNetworkTrialRolledBack] = useState(false)
  const [trackedEndpoint, setTrackedEndpoint] = useState(null)
  const [peopleTest, setPeopleTest] = useState(null)
  const [ldapForm, setLdapForm] = useState({ url: '', base: '', bindDn: '', password: '' })
  const [ldapDirty, setLdapDirty] = useState(false)
  const pilot = usePilotReady()

  const licenseOk =
    licenseStatus === 'ACTIVE' || licenseStatus === 'GRACE' || licenseStatus === 'NOT_REQUIRED'

  const networkQ = useQuery({
    queryKey: ['admin', 'network', 'status'],
    queryFn: getNetworkStatus,
    enabled: isSuperadmin && hostManageable,
  })
  const desiredQ = useQuery({
    queryKey: ['admin', 'network', 'desired'],
    queryFn: getNetworkDesired,
    enabled: isSuperadmin,
    retry: false,
  })
  const isolationQ = useQuery({
    queryKey: ['admin', 'network', 'isolation'],
    queryFn: getNetworkIsolation,
    enabled: isSuperadmin,
    retry: false,
  })
  const gatewayQ = useQuery({
    queryKey: ['admin', 'network', 'client-gateway'],
    queryFn: getClientGatewayProfile,
    enabled: isSuperadmin,
  })
  const ldapQ = useQuery({
    queryKey: ['admin', 'identity', 'ldap'],
    queryFn: getLdapFederation,
    enabled: isSuperadmin,
    retry: false,
  })
  const syncQ = useQuery({
    queryKey: ['admin', 'directory', 'sync-status'],
    queryFn: getDirectorySyncStatus,
    enabled: isSuperadmin,
    retry: false,
  })

  const networkReady = !hostManageable || (networkQ.data?.setup_required === false && networkQ.data?.state === 'CONFIGURED')

  const applianceLabel = useMemo(() => {
    const id = license?.appliance?.deployment_id
    if (id) return String(id).slice(0, 12)
    return t('setup:shell.defaultAppliance')
  }, [license, t])

  const managementIpv4 = useMemo(
    () => pickManagementIpv4(desiredQ.data, isolationQ.data),
    [desiredQ.data, isolationQ.data],
  )

  const enrollUrl = useMemo(
    () =>
      buildEnrollServerUrl({
        desired: desiredQ.data,
        gatewayHost: gatewayQ.data?.gateway_host,
        suggestedGatewayHost: gatewayQ.data?.suggested_gateway_host,
        enrollPort: import.meta.env.VITE_SWG_ENROLL_PORT,
        managementIpv4,
      }),
    [desiredQ.data, gatewayQ.data, managementIpv4],
  )

  const proxyAddress = useMemo(() => buildDataProxyAddress(desiredQ.data), [desiredQ.data])

  const persist = useCallback(
    (patch) => {
      const next = {
        stepId: screen,
        summaries,
        skippedPeople,
        enrolledDeviceId: trackedDeviceId,
        ...patch,
      }
      if (patch.summaries) setSummaries(patch.summaries)
      if (patch.stepId) setScreen(patch.stepId)
      if (patch.skippedPeople != null) setSkippedPeople(patch.skippedPeople)
      if (patch.enrolledDeviceId) setTrackedDeviceId(patch.enrolledDeviceId)
      saveWizardProgress(next)
    },
    [screen, summaries, skippedPeople, trackedDeviceId],
  )

  useEffect(() => {
    saveWizardProgress({ stepId: screen, summaries, skippedPeople, enrolledDeviceId: trackedDeviceId })
  }, [screen, summaries, skippedPeople, trackedDeviceId])

  useEffect(() => {
    if (!license) return
    const pack = license.pack_type || t('setup:license.unknownPack')
    const seats = license.max_endpoints ?? license.utilization?.endpoints?.max
    const summary = seats ? `${pack} · ${seats}` : pack
    setSummaries((s) => (s.license === summary ? s : { ...s, license: summary }))
  }, [license, t])

  useEffect(() => {
    if (!networkReady || !desiredQ.data) return
    const addr = desiredQ.data?.data?.ipv4?.address
    const mode = desiredQ.data?.plane_isolation === 'isolated' ? t('setup:network.linkedShortIsolated') : t('setup:network.linkedShort')
    const text = addr ? `${addr} · ${mode}` : mode
    setSummaries((s) => (s.network === text ? s : { ...s, network: text }))
  }, [networkReady, desiredQ.data, t])

  const endpointsQ = useQuery({
    queryKey: ['admin', 'endpoints', 'live', 'setup'],
    queryFn: () => listLiveEndpoints(),
    enabled: screen === 'firstPc' || screen === 'verify' || screen === 'done',
    refetchInterval: screen === 'firstPc' ? 4000 : false,
  })

  const trafficQ = useQuery({
    queryKey: ['setup', 'traffic'],
    queryFn: () => listTrafficRequests({ hours: '1', limit: '50' }),
    enabled: Boolean(trackedEndpoint) && (screen === 'firstPc' || screen === 'verify'),
    refetchInterval: screen === 'firstPc' ? 5000 : false,
  })

  useEffect(() => {
    if (!enrollCode || !baselineReady || trackedEndpoint) return
    const rows = normalizeEndpointRows(endpointsQ.data)
    const found = findEndpointAfterCode(baselineEndpointIds, rows)
    if (found) {
      setTrackedEndpoint(found)
      const id = String(found.device_id || found.id || '')
      const label = found.hostname || id
      if (id) setTrackedDeviceId(id)
      setSummaries((s) => ({ ...s, firstPc: String(label) }))
    }
  }, [endpointsQ.data, enrollCode, baselineReady, baselineEndpointIds, trackedEndpoint])

  const trafficRows = trafficQ.data?.items ?? trafficQ.data?.rows ?? []
  const matchedTraffic = trackedEndpoint ? trafficRowsForEndpoint(trafficRows, trackedEndpoint) : []
  const firstRequestSeen = matchedTraffic.length > 0
  const firstRequestUnavailable = Boolean(
    trackedEndpoint &&
      trafficQ.isFetched &&
      !trafficQ.isFetching &&
      !trafficQ.isError &&
      matchedTraffic.length === 0 &&
      trafficRowsLackIdentifyingFields(trafficRows),
  )

  const activateMut = useMutation({
    mutationFn: () => activateLicense(licenseToken.trim()),
    onSuccess: () => {
      setToast(t('setup:license.activated'))
      setLicenseToken('')
      void refetchLicense()
      qc.invalidateQueries({ queryKey: ['admin', 'license'] })
      if (screen === 'licenseOther') setScreen('license')
    },
    onError: (err) => {
      if (isLicenseBoundToOtherAppliance(err)) setScreen('licenseOther')
    },
  })

  const codeMut = useMutation({
    mutationFn: () => createEnrollmentCode({ ttl_minutes: 30, max_uses: 1 }),
    onMutate: () => {
      const snap = endpointIdSet(normalizeEndpointRows(endpointsQ.data))
      setBaselineEndpointIds(snap)
      setBaselineReady(true)
      setTrackedEndpoint(null)
      setTrackedDeviceId('')
    },
    onSuccess: async (data) => {
      setEnrollCode(data)
      await qc.refetchQueries({ queryKey: ['admin', 'endpoints', 'live', 'setup'] })
    },
  })

  const ldapTestMut = useMutation({
    mutationFn: () => postLdapTest(buildLdapTestRequest(ldapForm)),
    onSuccess: async (data) => {
      setPeopleTest(data)
      if (data?.ok) {
        setLdapDirty(false)
        const refreshed = await syncQ.refetch()
        const groups = refreshed.data?.groups_synced ?? '—'
        setSummaries((s) => ({
          ...s,
          people: t('setup:people.groupsSummary', { groups }),
        }))
      }
    },
  })

  const canaryMut = useMutation({
    mutationFn: () => fetchClassifyCanary(),
    onSuccess: () => {
      setCanaryOk(true)
      setSummaries((s) => ({ ...s, verify: t('setup:verify.summaryDone') }))
    },
  })

  useEffect(() => {
    if (screen === 'verify' && !canaryOk && !canaryMut.isPending && !canaryMut.isError) {
      canaryMut.mutate()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [screen])

  const needsLicence = !(licenseStatus === 'NOT_REQUIRED' || license?.status === 'NOT_REQUIRED')
  const windowsAgentQ = useQuery({
    queryKey: ['admin', 'windows-agent', 'setup'],
    queryFn: async () => (await api.get('/admin/endpoints/windows-agent')).data,
    retry: false,
    staleTime: 60_000,
  })
  const hasWindowsBundle = windowsAgentQ.data?.available === true && windowsAgentQ.data?.reason !== 'no_bundle'
  const wizardCtx = { hostManageable, skippedPeople, needsLicence, hasWindowsBundle }

  const go = (target) => {
    setScreen(target)
    persist({ stepId: target })
  }

  const onBack = () => go(previousScreen(screen, wizardCtx))

  const onContinue = () => {
    if ((screen === 'license' || screen === 'licenseOther') && !licenseOk && needsLicence) return
    if (screen === 'network' && hostManageable && networkQ.data?.trial_active) {
      go('networkTrial')
      return
    }
    if (screen === 'network' && hostManageable && !networkReady) return
    go(nextScreen(screen, wizardCtx))
  }

  const railActive = railStepForScreen(screen)

  const adminUi = useMemo(
    () => buildAdminUiUrl({ managementIpv4, windowOrigin: typeof window !== 'undefined' ? window.location.origin : '' }),
    [managementIpv4],
  )

  if (!isSuperadmin) {
    return (
      <SetupShell applianceLabel={applianceLabel} sidebar={null}>
        <State kind="locked" title={t('setup:gate.superadminTitle')}>
          {t('setup:gate.superadminBody')}
        </State>
      </SetupShell>
    )
  }

  const rtl = i18n.dir() === 'rtl'
  const BackIcon = rtl ? ArrowRightIcon : ArrowLeftIcon
  const ContinueIcon = rtl ? ArrowLeftIcon : ArrowRightIcon

  const footerNav =
    screen === 'welcome' || screen === 'done' ? null : (
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Button type="button" variant="ghost" onClick={onBack}>
          <BackIcon className="size-4" aria-hidden />
          {t('setup:nav.back')}
        </Button>
        <div className="flex flex-wrap items-center gap-2">
          {screen === 'people' ? (
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setSkippedPeople(true)
                setSummaries((s) => ({ ...s, people: t('setup:people.skippedSummary') }))
                go(nextScreen('people', { ...wizardCtx, skippedPeople: true }))
              }}
            >
              {t('setup:people.skip')}
            </Button>
          ) : null}
          {screen === 'networkTrial' ? null : (
            <Button
              type="button"
              variant="primary"
              disabled={
                ((screen === 'license' || screen === 'licenseOther') && !licenseOk) ||
                (screen === 'network' && hostManageable && !networkReady) ||
                (screen === 'firstPc' && (!enrollCode || !trackedEndpoint)) ||
                (screen === 'verify' && !canaryOk)
              }
              onClick={() => {
                if ((screen === 'licenseOther' || screen === 'license') && !licenseOk) return
                if (screen === 'verify') {
                  go('done')
                  return
                }
                onContinue()
              }}
            >
              {screen === 'verify' ? t('setup:nav.finish') : t('setup:nav.continue')}
              <ContinueIcon className="size-4" aria-hidden />
            </Button>
          )}
        </div>
      </div>
    )

  return (
    <>
      <SetupShell
        applianceLabel={applianceLabel}
        sidebar={
          <SetupStepRail activeStep={railActive} screen={screen} summaries={summaries} />
        }
        footer={footerNav}
      >
        {screen === 'welcome' ? (
          <WelcomePanel
            applianceLabel={applianceLabel}
            onStart={() => go(nextScreen('welcome', wizardCtx))}
          />
        ) : null}

        {screen === 'license' || screen === 'licenseOther' ? (
          <LicensePanel
            screen={screen}
            license={license}
            licenseOk={licenseOk}
            licenseLoading={licenseLoading}
            licenseStatus={licenseStatus}
            token={licenseToken}
            onToken={setLicenseToken}
            onActivate={() => activateMut.mutate()}
            activating={activateMut.isPending}
            activateError={activateMut.error}
            deploymentId={license?.appliance?.deployment_id}
          />
        ) : null}

        {screen === 'network' ? (
          <PanelHead step={2} title={t('setup:network.pageTitle')} body={t('setup:network.pageLead')}>
            {networkTrialRolledBack ? (
              <div className="mb-4">
                <Notice tone="warning" title={t('setup:trial.rolledBackTitle')}>
                  {t('setup:trial.rolledBackBody')}
                </Notice>
              </div>
            ) : null}
            <SetupNetworkFields
              onTrialStarted={() => {
                setNetworkTrialRolledBack(false)
                go('networkTrial')
              }}
            />
          </PanelHead>
        ) : null}

        {screen === 'networkTrial' ? (
          <PanelHead step={2} title={t('setup:trial.pageTitle')} body={t('setup:trial.pageLead')}>
            <SetupNetworkTrial
              onConfirmed={() => go('people')}
              onStayOnNetwork={() => go('network')}
              onTrialRolledBack={() => setNetworkTrialRolledBack(true)}
            />
          </PanelHead>
        ) : null}

        {screen === 'people' ? (
          <PeoplePanel
            ldapQ={ldapQ.data}
            syncQ={syncQ}
            form={ldapForm}
            onForm={setLdapForm}
            onTest={() => ldapTestMut.mutate()}
            testing={ldapTestMut.isPending}
            testError={ldapTestMut.error}
            testResult={peopleTest}
            ldapDirty={ldapDirty}
            onLdapDirty={() => setLdapDirty(true)}
            onUseDirectory={() => navigate('/directory')}
          />
        ) : null}

        {screen === 'firstPc' ? (
          <FirstPcPanel
            enrollCode={enrollCode}
            onGenerate={() => codeMut.mutate()}
            generating={codeMut.isPending}
            codeError={codeMut.error}
            endpointsError={endpointsQ.error}
            enrollUrl={enrollUrl}
            gatewayError={gatewayQ.error}
            desiredError={desiredQ.error}
            proxyAddress={proxyAddress}
            trackedEndpoint={trackedEndpoint}
            firstRequestSeen={firstRequestSeen}
            firstRequestUnavailable={firstRequestUnavailable}
            trafficCount={matchedTraffic.length}
            trackedLabel={summaries.firstPc}
          />
        ) : null}

        {screen === 'verify' ? (
          <VerifyPanel
            canaryOk={canaryOk}
            canaryError={canaryMut.error}
            loading={canaryMut.isPending}
            onRun={() => canaryMut.mutate()}
            deviceLabel={summaries.firstPc}
            trafficNote={firstRequestSeen ? t('setup:verify.trafficSeen', { count: matchedTraffic.length }) : t('setup:verify.trafficGap')}
          />
        ) : null}

        {screen === 'done' ? (
          <DonePanel
            applianceLabel={applianceLabel}
            adminUi={adminUi}
            enrollUrl={enrollUrl}
            proxyAddress={proxyAddress}
            pilotReady={pilot.isReady}
            onOverview={() => navigate('/')}
            onRestart={() => go('welcome')}
          />
        ) : null}
      </SetupShell>
      {toast ? <Toast open message={toast} onClose={() => setToast('')} /> : null}
    </>
  )
}

function PanelHead({ step, title, body, children }) {
  const { t } = useTranslation('setup')
  return (
    <div className="flex flex-col gap-4">
      <p className="text-ink-slate text-xs">{t('steps.of', { step })}</p>
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      <p className="text-ink-slate text-sm">{body}</p>
      {children}
    </div>
  )
}

function WelcomePanel({ applianceLabel, onStart }) {
  const { t, i18n } = useTranslation('setup')
  const ContinueIcon = i18n.dir() === 'rtl' ? ArrowLeftIcon : ArrowRightIcon
  const items = ['licenseFile', 'network', 'directory', 'windowsPc']
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold">{t('welcome.title', { name: applianceLabel })}</h1>
      <p className="text-ink-slate text-sm">{t('welcome.lead')}</p>
      <section className="border border-seam rounded-lg bg-panel" aria-labelledby="setup-hand-head">
        <h2 id="setup-hand-head" className="border-b border-seam px-4 py-3 text-sm font-semibold">
          {t('welcome.checklistTitle')}
        </h2>
        <ul className="divide-y divide-seam">
          {items.map((key) => (
            <li key={key} className="px-4 py-3">
              <p className="text-sm font-medium">{t(`welcome.items.${key}.title`)}</p>
              <p className="text-ink-slate text-xs">{t(`welcome.items.${key}.hint`)}</p>
            </li>
          ))}
        </ul>
      </section>
      <Button type="button" variant="primary" className="self-end" onClick={onStart}>
        {t('welcome.start')}
        <ContinueIcon className="size-4" aria-hidden />
      </Button>
    </div>
  )
}

function LicensePanel({
  screen,
  license,
  licenseOk,
  licenseLoading,
  licenseStatus,
  token,
  onToken,
  onActivate,
  activating,
  activateError,
  deploymentId,
}) {
  const { t, i18n } = useTranslation('setup')
  const errorKind = activateError ? licenseActivationErrorKind(activateError) : null
  const until = formatLicenseExpiry(license?.expires_at, i18n.language)

  if (screen === 'licenseOther') {
    return (
      <div className="flex flex-col gap-4">
        <h1 className="text-2xl font-semibold">{t('license.otherTitle')}</h1>
        <p className="text-ink-slate text-sm">{t('license.otherLead')}</p>
        {deploymentId ? (
          <Notice tone="info" title={t('license.thisApplianceId')} action={
            <Button type="button" variant="secondary" onClick={() => navigator.clipboard?.writeText(String(deploymentId))}>
              <CopyIcon className="size-4" aria-hidden />
              {t('license.copyId')}
            </Button>
          }>
            <span className="font-mono text-xs">{deploymentId}</span>
          </Notice>
        ) : (
          <Notice tone="warning" title={t('license.idGapTitle')}>{t('license.idGapBody')}</Notice>
        )}
        <div className="flex flex-col gap-1.5">
          <label className="text-[0.8125rem] font-medium" htmlFor="license-token-retry">
            {t('license.tokenLabel')}
          </label>
          <textarea
            id="license-token-retry"
            rows={5}
            className="font-mono w-full rounded-md border border-seam-strong bg-panel px-3 py-2 text-xs"
            value={token}
            onChange={(e) => onToken(e.target.value)}
          />
        </div>
        <Button type="button" variant="primary" disabled={activating || token.trim().length < 32} onClick={onActivate}>
          {activating ? t('license.activating') : t('license.activate')}
        </Button>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="text-ink-slate text-xs">{t('steps.of', { step: 1 })}</p>
      <h1 className="text-2xl font-semibold">{t('license.title')}</h1>
      <p className="text-ink-slate text-sm">{t('license.lead')}</p>
      {licenseLoading ? <State kind="skeleton" /> : null}
      {licenseOk && license ? (
        <div className="border border-seam rounded-lg bg-panel p-4">
          <div className="flex flex-wrap items-center gap-2">
            <Chip tone="allow">{t('license.valid')}</Chip>
            <span className="text-sm font-medium">{license.pack_type}</span>
          </div>
          <dl className="mt-3 space-y-2 text-sm">
            <Row label={t('license.seats')} value={String(license.max_endpoints ?? license.utilization?.endpoints?.max ?? '—')} />
            <Row label={t('license.until')} value={until} />
            <Row label={t('license.appliance')} value={deploymentId || t('license.unknownAppliance')} mono />
          </dl>
        </div>
      ) : (
        <Notice tone="warning" title={t('license.requiredTitle')}>
          {t('license.requiredBody', { status: licenseStatus })}
        </Notice>
      )}
      <Field
        id="license-token"
        label={t('license.tokenLabel')}
        hint={t('license.tokenHint')}
        mono
        value={token}
        onChange={(e) => onToken(e.target.value)}
      />
      {errorKind === 'signature' ? (
        <Notice tone="warning" title={t('license.signatureTitle')}>
          {formatApiError(activateError)}
        </Notice>
      ) : null}
      {errorKind === 'generic' && activateError ? (
        <Notice tone="warning" title={t('license.failedTitle')}>{formatApiError(activateError)}</Notice>
      ) : null}
      <Button type="button" variant="secondary" disabled={activating || token.trim().length < 32} onClick={onActivate}>
        {activating ? t('license.activating') : t('license.activate')}
      </Button>
    </div>
  )
}

function Row({ label, value, mono }) {
  return (
    <div className="flex justify-between gap-4">
      <dt className="text-ink-slate">{label}</dt>
      <dd className={mono ? 'font-mono text-xs' : ''}>{value}</dd>
    </div>
  )
}

function PeoplePanel({
  ldapQ,
  syncQ,
  form,
  onForm,
  onTest,
  testing,
  testError,
  testResult,
  ldapDirty,
  onLdapDirty,
  onUseDirectory,
}) {
  const { t } = useTranslation('setup')
  const configured = ldapQ?.configured === true
  const groups = syncQ?.data?.groups_synced
  return (
    <div className="flex flex-col gap-4">
      <UnsavedChangesGuard when={ldapDirty} title={t('people.unsavedTitle')} description={t('people.unsavedBody')} />
      <p className="text-ink-slate text-xs">{t('steps.of', { step: 3 })}</p>
      <h1 className="text-2xl font-semibold">{t('people.title')}</h1>
      <p className="text-ink-slate text-sm">{t('people.lead')}</p>
      {configured ? (
        <Notice tone="info" title={t('people.existingTitle')}>
          {t('people.existingBody')}
          <Button type="button" variant="secondary" className="mt-2" onClick={onUseDirectory}>
            {t('people.openDirectory')}
          </Button>
        </Notice>
      ) : (
        <div className="grid gap-3">
          <Field
            id="ldap-url"
            label={t('people.server')}
            value={form.url}
            onChange={(e) => {
              onLdapDirty()
              onForm({ ...form, url: e.target.value })
            }}
          />
          <Field
            id="ldap-base"
            label={t('people.base')}
            value={form.base}
            onChange={(e) => {
              onLdapDirty()
              onForm({ ...form, base: e.target.value })
            }}
          />
          <Field
            id="ldap-bind"
            label={t('people.bind')}
            value={form.bindDn}
            onChange={(e) => {
              onLdapDirty()
              onForm({ ...form, bindDn: e.target.value })
            }}
          />
          <Field
            id="ldap-pass"
            label={t('people.password')}
            type="password"
            value={form.password}
            onChange={(e) => {
              onLdapDirty()
              onForm({ ...form, password: e.target.value })
            }}
          />
          <Button type="button" variant="secondary" disabled={testing} onClick={onTest}>
            {testing ? t('people.testing') : t('people.test')}
          </Button>
        </div>
      )}
      {testError ? (
        <Notice tone="warning" title={t('people.testFailedTitle')}>{formatApiError(testError)}</Notice>
      ) : null}
      {testResult?.ok ? (
        <Notice tone="info" title={t('people.testOkTitle')}>
          {testResult.detail || t('people.testOkBody')}
          {groups != null ? (
            <p className="mt-1 text-xs">{t('people.groupsLine', { groups })}</p>
          ) : null}
          <p className="text-ink-slate mt-1 text-xs">{t('people.peopleCountGap')}</p>
        </Notice>
      ) : testResult && !testResult.ok ? (
        <Notice tone="warning" title={t('people.testFailedTitle')}>{testResult.detail || t('people.testFailedBody')}</Notice>
      ) : null}
      <WindowsLoginPanel />
    </div>
  )
}

function FirstPcPanel({
  enrollCode,
  onGenerate,
  generating,
  codeError,
  endpointsError,
  gatewayError,
  desiredError,
  enrollUrl,
  proxyAddress,
  trackedEndpoint,
  trafficCount,
  firstRequestSeen,
  firstRequestUnavailable,
  trackedLabel,
}) {
  const { t } = useTranslation('setup')
  const enrolled = Boolean(trackedEndpoint)
  return (
    <div className="flex flex-col gap-4">
      <p className="text-ink-slate text-xs">{t('steps.of', { step: 4 })}</p>
      <h1 className="text-2xl font-semibold">{t('firstPc.title')}</h1>
      <p className="text-ink-slate text-sm">{t('firstPc.lead')}</p>
      {desiredError || gatewayError ? (
        <Notice tone="warning" title={t('firstPc.addressErrorTitle')}>
          {formatApiError(desiredError || gatewayError)}
        </Notice>
      ) : null}
      <div className="bg-petrol-wash border border-seam rounded-lg p-4">
        <p className="text-ink-slate text-xs">{t('firstPc.codeHint')}</p>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <span className="font-mono text-2xl font-semibold">{enrollCode?.code || '····'}</span>
          <Button type="button" variant="secondary" disabled={generating} onClick={onGenerate}>
            {generating ? <Loader2Icon className="size-4 animate-spin" /> : null}
            {enrollCode ? t('firstPc.regenerate') : t('firstPc.generate')}
          </Button>
          {enrollCode ? (
            <Button type="button" variant="ghost" onClick={() => navigator.clipboard?.writeText(enrollCode.code)}>
              <CopyIcon className="size-4" aria-hidden />
              {t('firstPc.copy')}
            </Button>
          ) : null}
        </div>
        {codeError ? (
          <div className="mt-2">
            <Notice tone="warning" title={t('firstPc.codeErrorTitle')}>{formatApiError(codeError)}</Notice>
          </div>
        ) : null}
        {enrollUrl ? (
          <p className="text-ink-slate mt-2 text-xs">
            {t('firstPc.serverUrl')} <span className="font-mono">{enrollUrl}</span>
          </p>
        ) : (
          <div className="mt-2">
            <Notice tone="warning" title={t('firstPc.enrollUrlGapTitle')}>{t('firstPc.enrollUrlGapBody')}</Notice>
          </div>
        )}
      </div>
      <ul className="border border-seam divide-y divide-seam rounded-lg bg-panel text-sm">
        <InstructionRow label={t('firstPc.stepInstall')} detail={t('firstPc.stepInstallHint')} />
        <CheckRow
          done={enrolled}
          pending={Boolean(enrollCode) && !enrolled}
          label={t('firstPc.stepEnrolled')}
          detail={enrolled ? trackedLabel : t('firstPc.waitingEnroll')}
        />
        <CheckRow
          done={firstRequestSeen}
          pending={enrolled && !firstRequestSeen && !firstRequestUnavailable}
          label={t('firstPc.stepTraffic')}
          detail={
            firstRequestSeen
              ? t('firstPc.trafficSeen', { count: trafficCount })
              : firstRequestUnavailable
                ? t('firstPc.trafficGap')
                : t('firstPc.waitingTraffic')
          }
        />
      </ul>
      {endpointsError ? (
        <State kind="error" title={t('firstPc.endpointsErrorTitle')} actionLabel={t('retry')}>
          {formatApiError(endpointsError)}
        </State>
      ) : null}
      {proxyAddress ? <p className="text-ink-slate text-xs">{t('firstPc.browserProxy', { address: proxyAddress })}</p> : null}
    </div>
  )
}

function InstructionRow({ label, detail }) {
  return (
    <li className="flex gap-3 px-4 py-3">
      <span className="text-ink-slate mt-0.5 size-5 shrink-0 text-center text-xs font-semibold" aria-hidden>
        ·
      </span>
      <span>
        <p className="font-medium">{label}</p>
        <p className="text-ink-slate text-xs">{detail}</p>
      </span>
    </li>
  )
}

function CheckRow({ done, pending, label, detail }) {
  return (
    <li className="flex gap-3 px-4 py-3">
      <span className={done ? 'text-allow' : 'text-ink-slate'} aria-hidden>
        {done ? <CheckIcon className="size-5" /> : pending ? <Loader2Icon className="size-5 animate-spin" /> : <span className="inline-block size-5" />}
      </span>
      <span>
        <p className="font-medium">{label}</p>
        <p className="text-ink-slate text-xs">{detail}</p>
      </span>
    </li>
  )
}

function VerifyPanel({ canaryOk, canaryError, loading, onRun, deviceLabel, trafficNote }) {
  const { t } = useTranslation('setup')
  return (
    <div className="flex flex-col gap-4">
      <p className="text-ink-slate text-xs">{t('steps.of', { step: 5 })}</p>
      <h1 className="text-2xl font-semibold">{t('verify.title')}</h1>
      <p className="text-ink-slate text-sm">{t('verify.lead', { device: deviceLabel || t('verify.anyDevice') })}</p>
      <Notice tone="warning" title={t('verify.dualCanaryGapTitle')}>{t('verify.dualCanaryGapBody')}</Notice>
      {canaryError ? (
        <Notice tone="warning" title={t('verify.errorTitle')}>{formatApiError(canaryError)}</Notice>
      ) : null}
      {canaryOk ? (
        <Notice tone="info" title={t('verify.applianceOkTitle')}>{t('verify.applianceOkBody')}</Notice>
      ) : loading ? (
        <State kind="skeleton" title={t('verify.running')} />
      ) : (
        <State kind="empty" title={t('verify.emptyTitle')}>{t('verify.emptyBody')}</State>
      )}
      {trafficNote ? <Notice tone="info" title={t('verify.trafficTitle')}>{trafficNote}</Notice> : null}
      <Button type="button" variant="secondary" disabled={loading} onClick={onRun}>
        {loading ? <Loader2Icon className="size-4 animate-spin" /> : <RefreshCwIcon className="size-4" />}
        {t('verify.runAgain')}
      </Button>
    </div>
  )
}

function DonePanel({ applianceLabel, adminUi, enrollUrl, proxyAddress, pilotReady, onOverview, onRestart }) {
  const { t } = useTranslation('setup')
  const links = [
    { key: 'computers', to: '/computers' },
    { key: 'rules', to: '/rules' },
    { key: 'alerts', to: '/alerts' },
    { key: 'admins', to: '/admins' },
  ]
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold">
        {pilotReady ? t('done.titleReady', { name: applianceLabel }) : t('done.titleProgress', { name: applianceLabel })}
      </h1>
      <p className="text-ink-slate text-sm">{pilotReady ? t('done.leadReady') : t('done.leadProgress')}</p>
      <dl className="border border-seam rounded-lg bg-panel divide-y divide-seam text-sm">
        <SummaryRow
          label={t('done.adminUi')}
          value={adminUi.source === 'browser' ? `${adminUi.url} (${t('done.adminUiBrowser')})` : adminUi.url}
        />
        <SummaryRow label={t('done.enrollUrl')} value={enrollUrl || t('done.enrollPending')} />
        <SummaryRow label={t('done.proxy')} value={proxyAddress || t('done.proxyPending')} />
      </dl>
      <ul className="border border-seam divide-y divide-seam rounded-lg bg-panel">
        {links.map((row) => (
          <li key={row.key}>
            <Link className="hover:bg-panel-sunk flex flex-col gap-0.5 px-4 py-3" to={row.to}>
              <span className="text-sm font-medium">{t(`done.next.${row.key}.title`)}</span>
              <span className="text-ink-slate text-xs">{t(`done.next.${row.key}.hint`)}</span>
            </Link>
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="ghost" onClick={onRestart}>
          {t('done.restart')}
        </Button>
        <Button type="button" variant="primary" onClick={onOverview}>
          {t('done.openOverview')}
        </Button>
      </div>
    </div>
  )
}

function SummaryRow({ label, value }) {
  return (
    <div className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:justify-between">
      <dt className="text-ink-slate">{label}</dt>
      <dd className="font-mono text-xs break-all">{value}</dd>
    </div>
  )
}
