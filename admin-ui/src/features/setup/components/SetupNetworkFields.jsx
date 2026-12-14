import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { RadioCard } from '@/components/ksar/RadioCard.jsx'
import { State } from '@/components/ksar/State.jsx'
import { setupIsolationMessageKey } from '@/features/setup/lib/setupIsolationMessage.js'
import { markWizardTrialPending } from '@/features/setup/lib/trialSession.js'
import {
  buildDesiredPayload,
  defaultDataForm,
  isolationError,
  mgmtFromInterface,
} from '@/features/network/lib/networkDesired.js'
import {
  getHostInterface,
  getNetworkDesired,
  getNetworkInterfaces,
  getNetworkIsolation,
  getNetworkStatus,
  postNetworkApply,
  putNetworkDesired,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const nicSelectClass =
  'w-full rounded-md border border-seam-strong bg-panel py-[9px] ps-3 pe-3 text-sm text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol'

/**
 * @param {{ onTrialStarted?: () => void }} props
 */
export function SetupNetworkFields({ onTrialStarted }) {
  const { t } = useTranslation('setup')
  const qc = useQueryClient()
  const statusQ = useQuery({ queryKey: ['admin', 'network', 'status'], queryFn: getNetworkStatus, refetchInterval: 5000 })
  const ifaceQ = useQuery({ queryKey: ['admin', 'network', 'interface'], queryFn: getHostInterface })
  const ifacesQ = useQuery({ queryKey: ['admin', 'network', 'interfaces'], queryFn: getNetworkInterfaces })
  const isolationQ = useQuery({ queryKey: ['admin', 'network', 'isolation'], queryFn: getNetworkIsolation, retry: false })
  const desiredQ = useQuery({ queryKey: ['admin', 'network', 'desired'], queryFn: getNetworkDesired, retry: false })

  const [mgmt, setMgmt] = useState(() => mgmtFromInterface(null))
  const [data, setData] = useState(() => defaultDataForm())
  const [planeIsolation, setPlaneIsolation] = useState('linked')
  const [dirty, setDirty] = useState(false)
  const [formError, setFormError] = useState('')

  const ifaces = useMemo(() => ifacesQ.data ?? [], [ifacesQ.data])
  const status = statusQ.data
  const networkReady = Boolean(status && status.setup_required === false && status.state === 'CONFIGURED')

  useEffect(() => {
    if (dirty || !desiredQ.data) return
    const d = desiredQ.data
    setPlaneIsolation(d.plane_isolation === 'isolated' ? 'isolated' : 'linked')
    setMgmt(mgmtFromInterface(ifaceQ.data, isolationQ.data))
    if (d.data?.enabled) {
      setData({
        enabled: true,
        interface: d.data.interface || '',
        dhcp4: Boolean(d.data.dhcp4),
        address: d.data.ipv4?.address || '',
        prefix_length: d.data.ipv4?.prefix_length ?? 24,
        route_to: '',
        route_via: '',
      })
    }
  }, [desiredQ.data, ifaceQ.data, isolationQ.data, dirty])

  useEffect(() => {
    if (!ifaceQ.data || dirty) return
    setMgmt((m) => ({ ...mgmtFromInterface(ifaceQ.data, isolationQ.data), interface: m.interface || ifaceQ.data.interface || '' }))
    if (!data.enabled) {
      const other = ifaces.find((i) => i.name !== ifaceQ.data.interface)
      if (other) setData((d) => ({ ...d, enabled: true, interface: d.interface || other.name }))
    }
  }, [ifaceQ.data, isolationQ.data, ifaces, dirty, data.enabled])

  const mgmtDisplay = useMemo(() => {
    const addr = mgmt.dhcp4 ? t('network.dhcp') : `${mgmt.address || '—'} / ${mgmt.prefix_length || '—'}`
    return { iface: mgmt.interface || '—', addr, mode: mgmt.dhcp4 ? t('network.modeDhcp') : t('network.modeStatic') }
  }, [mgmt, t])

  const dataDisplay = useMemo(() => {
    const addr = data.dhcp4 ? t('network.dhcp') : `${data.address || '—'} / ${data.prefix_length || '—'}`
    return { iface: data.interface || '—', addr, mode: data.dhcp4 ? t('network.modeDhcp') : t('network.modeStatic') }
  }, [data, t])

  const applyMut = useMutation({
    mutationFn: async () => {
      const built = buildDesiredPayload(mgmt, data, planeIsolation)
      if (!built.ok) throw new Error(built.error)
      await putNetworkDesired(built.payload)
      return postNetworkApply()
    },
    onSuccess: async () => {
      setFormError('')
      setDirty(false)
      markWizardTrialPending()
      qc.setQueryData(['admin', 'network', 'status'], (prev) => ({
        ...(prev && typeof prev === 'object' ? prev : {}),
        trial_active: true,
        trial_started_at: new Date().toISOString(),
        trial_timeout_seconds: prev?.trial_timeout_seconds ?? 120,
      }))
      await qc.invalidateQueries({ queryKey: ['admin', 'network'] })
      onTrialStarted?.()
    },
    onError: (err) => setFormError(formatApiError(err)),
  })

  if (statusQ.isPending || ifaceQ.isPending) {
    return <State kind="skeleton" title={t('network.loading')} />
  }

  if (statusQ.isError) {
    return (
      <State kind="error" title={t('network.errorTitle')} actionLabel={t('retry')} onAction={() => void statusQ.refetch()}>
        {formatApiError(statusQ.error)}
        <p className="mt-2 text-xs text-ink-slate">{t('network.errorKeepsWorking')}</p>
      </State>
    )
  }

  if (!status?.agent_reachable) {
    return (
      <State kind="error" title={t('network.agentUnreachableTitle')} actionLabel={t('retry')} onAction={() => void statusQ.refetch()}>
        {t('network.agentUnreachableDetail')}
      </State>
    )
  }

  const isoErrRaw = isolationError(mgmt.interface, data, planeIsolation)
  const isoKey = setupIsolationMessageKey(isoErrRaw)

  return (
    <div className="flex flex-col gap-5">
      <Notice tone="info" title={t('network.safeTrialTitle')}>
        {t('network.safeTrialBody')}
      </Notice>

      <div className="grid gap-4 sm:grid-cols-2">
        <section className="border border-seam rounded-lg bg-panel p-4" aria-labelledby="setup-mgmt-head">
          <h3 id="setup-mgmt-head" className="text-sm font-semibold">{t('network.managementTitle')}</h3>
          <p className="text-ink-slate mt-1 text-xs">{t('network.managementHint')}</p>
          <dl className="mt-3 space-y-1 text-sm">
            <Row label={t('network.nic')} value={mgmtDisplay.iface} mono />
            <Row label={t('network.address')} value={mgmtDisplay.addr} mono />
            <Row label={t('network.setBy')} value={mgmtDisplay.mode} />
          </dl>
        </section>
        <section className="border border-seam rounded-lg bg-panel p-4" aria-labelledby="setup-data-head">
          <h3 id="setup-data-head" className="text-sm font-semibold">{t('network.staffTitle')}</h3>
          <p className="text-ink-slate mt-1 text-xs">{t('network.staffHint')}</p>
          <dl className="mt-3 space-y-1 text-sm">
            <Row label={t('network.nic')} value={dataDisplay.iface} mono />
            <Row label={t('network.address')} value={dataDisplay.addr} mono />
            <Row label={t('network.setBy')} value={dataDisplay.mode} />
          </dl>
          <div className="mt-3 grid gap-2">
            <label className="text-[0.8125rem] font-medium text-ink" htmlFor="setup-data-iface">
              {t('network.dataIface')}
            </label>
            <select
              id="setup-data-iface"
              className={nicSelectClass}
              value={data.interface}
              onChange={(e) => {
                setDirty(true)
                setData((d) => ({ ...d, enabled: true, interface: e.target.value }))
              }}
            >
              <option value="">{t('network.chooseNic')}</option>
              {ifaces.map((i) => (
                <option key={i.name} value={i.name}>
                  {i.name}
                </option>
              ))}
            </select>
            <Field
              label={t('network.dataAddress')}
              id="setup-data-addr"
              mono
              value={data.address}
              onChange={(e) => {
                setDirty(true)
                setData((d) => ({ ...d, address: e.target.value, dhcp4: false, enabled: true }))
              }}
            />
          </div>
        </section>
      </div>

      <RadioCard
        label={t('network.isolationQuestion')}
        name="plane-isolation"
        value={planeIsolation}
        onChange={(v) => {
          setDirty(true)
          setPlaneIsolation(v)
        }}
        options={[
          { value: 'linked', title: t('network.linkedTitle'), description: t('network.linkedBody') },
          { value: 'isolated', title: t('network.isolatedTitle'), description: t('network.isolatedBody') },
        ]}
      />

      {isoKey ? <Notice tone="warning" title={t('network.isolatedBlockedTitle')}>{t(isoKey)}</Notice> : null}
      {formError ? <Notice tone="warning" title={t('network.applyFailed')}>{formError}</Notice> : null}

      {!networkReady ? (
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="primary" disabled={Boolean(isoKey) || applyMut.isPending} onClick={() => applyMut.mutate()}>
            {applyMut.isPending ? t('network.applying') : t('network.applyAndTest')}
          </Button>
        </div>
      ) : (
        <Notice tone="info" title={t('network.configuredTitle')}>{t('network.configuredBody')}</Notice>
      )}
    </div>
  )
}

function Row({ label, value, mono }) {
  return (
    <div className="flex justify-between gap-2">
      <dt className="text-ink-slate">{label}</dt>
      <dd className={mono ? 'font-mono text-xs' : 'text-xs'}>{value}</dd>
    </div>
  )
}
