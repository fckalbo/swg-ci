import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CreditCardIcon, Loader2Icon } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { cn } from '@/lib/utils'
import { useAuth } from '@/app/AuthContext.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useEntitlements } from '@/features/billing/api/useEntitlements.js'

/** The sidecar needs this many characters of reason for the audit trail (licensing/routes.py ClockResetBody). */
const CLOCK_RESET_REASON_MIN = 8

/**
 * Licence time in plain words in the console language ("20 minutes", "20 minutes", "٢٠ دقيقة"),
 * with the same steps as the sidecar notice (s under 2 min, min under 2 h, h under 2 days, days).
 * @param {number} seconds @param {string} locale
 */
function licenceTime(seconds, locale) {
  const s = Math.max(0, Math.round(Number(seconds) || 0))
  const [value, unit] =
    s < 120
      ? [s, 'second']
      : s < 7200
        ? [Math.round(s / 60), 'minute']
        : s < 172800
          ? [Math.round(s / 3600), 'hour']
          : [Math.round(s / 86400), 'day']
  try {
    return new Intl.NumberFormat(locale, { style: 'unit', unit, unitDisplay: 'long' }).format(value)
  } catch {
    return new Intl.NumberFormat('en-US', { style: 'unit', unit, unitDisplay: 'long' }).format(value)
  }
}

const STATUS_STYLES = {
  ACTIVE: 'text-emerald-500 bg-emerald-500/10',
  GRACE: 'text-amber-500 bg-amber-500/10',
  EXPIRED: 'text-destructive bg-destructive/10',
  INVALID: 'text-destructive bg-destructive/10',
  UNVERIFIED: 'text-destructive bg-destructive/10',
  MISSING: 'text-muted-foreground bg-muted',
}

/**
 * @param {{ status?: string }} props
 */
function LicenseStatusBlock({ status = 'MISSING' }) {
  const key = String(status || 'MISSING').toUpperCase()
  const label = key.charAt(0) + key.slice(1).toLowerCase()
  return (
    <span
      className={cn(
        'inline-flex rounded-full px-3 py-1 text-xs font-semibold tracking-wide uppercase',
        STATUS_STYLES[key] ?? STATUS_STYLES.MISSING,
      )}
    >
      {label}
    </span>
  )
}

/**
 * @param {{ activeUsers: number, maxUsers: number, unlicensed?: boolean }} props
 */
function ActiveSeatsGauge({ activeUsers, maxUsers, unlicensed = false }) {
  const { t } = useTranslation()

  if (unlicensed || maxUsers <= 0) {
    return (
      <div className="space-y-2" aria-disabled="true">
        <div className="text-muted-foreground flex items-center justify-between gap-2 text-sm">
          <span className="font-medium">{t('billing.activeSeatsUnlicensed')}</span>
          <span className="text-xs">{t('billing.noQuota')}</span>
        </div>
        <div className="bg-muted relative h-3 overflow-hidden rounded-full opacity-60">
          <div className="bg-muted-foreground/20 h-full w-0 rounded-full" />
        </div>
        <p className="text-muted-foreground text-xs">{t('billing.activateToAllocate')}</p>
      </div>
    )
  }

  const safeMax = Math.max(1, maxUsers)
  const safeActive = Math.max(0, activeUsers)
  const pct = Math.min(100, Math.round((safeActive / safeMax) * 100))

  return (
    <div
      className="space-y-2"
      role="meter"
      aria-label={t('billing.activeSeats', { active: safeActive.toLocaleString(), max: safeMax.toLocaleString() })}
      aria-valuenow={safeActive}
      aria-valuemin={0}
      aria-valuemax={safeMax}
    >
      <div className="flex items-center justify-between gap-2 text-sm">
        <span className="text-foreground font-medium">
          {t('billing.activeSeats', { active: safeActive.toLocaleString(), max: safeMax.toLocaleString() })}
        </span>
        <span className="text-muted-foreground tabular-nums text-xs">{pct}%</span>
      </div>
      <div className="bg-muted relative h-3 overflow-hidden rounded-full">
        <div
          className="bg-primary h-full rounded-full transition-all duration-700 ease-out"
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  )
}

/**
 * @param {{ expiresAt?: number | null }} props
 */
function LicenseExpiryCountdown({ expiresAt }) {
  const { t } = useTranslation()

  if (expiresAt == null || !Number.isFinite(expiresAt)) {
    return null
  }
  const nowSec = Math.floor(Date.now() / 1000)
  const remainingSec = expiresAt - nowSec
  if (remainingSec <= 0) {
    return (
      <span className="text-destructive text-xs font-medium">{t('billing.expired')}</span>
    )
  }
  const days = Math.floor(remainingSec / 86400)
  const hours = Math.floor((remainingSec % 86400) / 3600)
  const label =
    days > 0
      ? t('billing.expiresInDays', { count: days })
      : t('billing.expiresInHours', { count: hours })
  return (
    <span className="text-muted-foreground text-xs tabular-nums">{label}</span>
  )
}

/**
 * @param {unknown} err @param {(key: string) => string} t
 */
function activationErrorMessage(err, t) {
  const d = err?.response?.data?.detail
  if (typeof d === 'object' && d !== null) {
    const msg = d.message || d.code
    if (String(msg).toLowerCase().includes('signature')) {
      return t('billing.invalidSignature')
    }
    return String(msg || JSON.stringify(d))
  }
  return formatApiError(err)
}

/**
 * License & billing workspace — status, utilization, and token activation.
 */
export default function BillingFeature() {
  const { t, i18n } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const { isLoading, isError, error, status, maxUsers, activeUsers, license } = useEntitlements()
  const [token, setToken] = useState('')
  const [toast, setToast] = useState('')
  const [toastError, setToastError] = useState('')
  const [clockResetOpen, setClockResetOpen] = useState(false)
  const [clockResetReason, setClockResetReason] = useState('')
  const [clockResetError, setClockResetError] = useState('')

  // W6F LABA-12: GET /admin/license/clock is require_role("auditor"); the reset is superadmin only.
  const clockQ = useQuery({
    queryKey: ['admin', 'license', 'clock'],
    queryFn: async () => {
      const { data } = await api.get('/admin/license/clock')
      return data
    },
    staleTime: 60_000,
    retry: 1,
    refetchOnWindowFocus: false,
  })
  const clockBehind = clockQ.data?.rolled_back ? Number(clockQ.data.behind_seconds) || 0 : 0
  const lost = licenceTime(clockBehind, i18n.language)

  const clockResetMut = useMutation({
    mutationFn: async () => {
      // via: the bell row and the System chat notice say which path the reset came through (round 3).
      const { data } = await api.post('/admin/license/clock/reset', { reason: clockResetReason.trim(), via: 'console' })
      return data
    },
    onSuccess: () => {
      setClockResetOpen(false)
      setClockResetReason('')
      setClockResetError('')
      setToastError('')
      setToast(t('billing.clockResetDone', { lost }))
      qc.invalidateQueries({ queryKey: ['admin', 'license', 'clock'] })
      qc.invalidateQueries({ queryKey: ['admin', 'license', 'status'] })
    },
    onError: (err) => {
      setClockResetOpen(false)
      setClockResetError(formatApiError(err))
    },
  })

  useEffect(() => {
    if (!toast && !toastError) return undefined
    const timer = window.setTimeout(() => {
      setToast('')
      setToastError('')
    }, 6000)
    return () => window.clearTimeout(timer)
  }, [toast, toastError])

  const activateMut = useMutation({
    mutationFn: async () => {
      const { data } = await api.put('/admin/license/activate', { token: token.trim() })
      return data
    },
    onSuccess: () => {
      setToken('')
      setToastError('')
      setToast(t('billing.activated'))
      qc.invalidateQueries({ queryKey: ['admin', 'license', 'status'] })
    },
    onError: (err) => {
      setToast('')
      setToastError(activationErrorMessage(err, t))
    },
  })

  if (isLoading) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-heading text-foreground text-2xl font-semibold tracking-tight">{t('billing.title')}</h1>
          <p className="text-muted-foreground text-sm">{t('billing.subtitle')}</p>
        </div>
        <Skeleton className="h-40 w-full rounded-xl" />
        <Skeleton className="h-32 w-full rounded-xl" />
      </div>
    )
  }

  if (isError) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-heading text-foreground text-2xl font-semibold tracking-tight">{t('billing.title')}</h1>
        </div>
        <Alert variant="destructive">
          <AlertTitle>{t('billing.loadError')}</AlertTitle>
          <AlertDescription>{formatApiError(error)}</AlertDescription>
        </Alert>
      </div>
    )
  }

  const data = license ?? {}

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-heading text-foreground text-2xl font-semibold tracking-tight">{t('billing.title')}</h1>
        <p className="text-muted-foreground text-sm">{t('billing.subtitle')}</p>
      </div>

      {toast ? (
        <Alert className="border-emerald-500/40 bg-emerald-500/10">
          <AlertTitle className="text-emerald-700 dark:text-emerald-300">{t('common.success')}</AlertTitle>
          <AlertDescription className="text-emerald-800 dark:text-emerald-200">{toast}</AlertDescription>
        </Alert>
      ) : null}

      {toastError ? (
        <Alert variant="destructive">
          <AlertTitle>{t('billing.activationFailed')}</AlertTitle>
          <AlertDescription>{toastError}</AlertDescription>
        </Alert>
      ) : null}

      {status === 'UNVERIFIED' ? (
        // W6F LABA-12 round 3: no copy of the licence clock can be read; the server fails closed.
        <Alert variant="destructive" data-testid="licence-unverified-notice">
          <AlertTitle>{t('billing.unverifiedTitle')}</AlertTitle>
          <AlertDescription>{t('billing.unverifiedBody', { command: 'swg-admin license clock-reset' })}</AlertDescription>
        </Alert>
      ) : null}

      {clockBehind > 0 ? (
        <Alert className="border-amber-500/40 bg-amber-500/10" data-testid="licence-clock-notice">
          <AlertTitle>{t('billing.clockBehindTitle')}</AlertTitle>
          <AlertDescription className="space-y-2">
            <p>{t('billing.clockBehindLost', { lost })}</p>
            <p>{t('billing.clockBehindWhat')}</p>
            {isSuperadmin ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={clockResetMut.isPending}
                onClick={() => {
                  setClockResetError('')
                  setClockResetOpen(true)
                }}
              >
                {t('billing.clockResetButton')}
              </Button>
            ) : null}
            {clockResetError ? (
              <p className="text-destructive text-xs">
                {t('billing.clockResetFailed')}: {clockResetError}
              </p>
            ) : null}
          </AlertDescription>
        </Alert>
      ) : null}

      <Dialog
        open={clockResetOpen && isSuperadmin}
        title={t('billing.clockResetConfirmTitle', { lost })}
        description={t('billing.clockResetConfirmBody', { lost })}
        confirmLabel={t('billing.clockResetConfirm', { lost })}
        confirmDisabled={clockResetReason.trim().length < CLOCK_RESET_REASON_MIN || clockResetMut.isPending}
        danger
        onClose={() => setClockResetOpen(false)}
        onConfirm={() => clockResetMut.mutate()}
      >
        <Field
          id="licence-clock-reset-reason"
          label={t('billing.clockResetReason')}
          value={clockResetReason}
          maxLength={500}
          autoComplete="off"
          onChange={(e) => setClockResetReason(e.target.value)}
        />
      </Dialog>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3 space-y-0">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-lg">
              <CreditCardIcon className="text-muted-foreground size-5" />
              {t('billing.licenseStatus')}
            </CardTitle>
            <CardDescription className="flex flex-wrap items-center gap-x-2 gap-y-1">
              {data.lic_id ? (
                <>
                  <span>
                    {t('billing.licenseId')} <span className="text-foreground font-mono">{data.lic_id}</span>
                  </span>
                  {data.pack_type ? (
                    <span className="border-border bg-muted/60 text-foreground inline-flex rounded-full border px-2.5 py-0.5 text-[10px] font-semibold tracking-wide uppercase">
                      {data.pack_type}
                    </span>
                  ) : null}
                  {data.trial ? (
                    <span className="border-amber-500/40 bg-amber-500/15 text-amber-800 dark:text-amber-300 inline-flex rounded-full border px-2.5 py-0.5 text-[10px] font-semibold tracking-wide uppercase">
                      {t('billing.trial')}
                    </span>
                  ) : null}
                  <LicenseExpiryCountdown expiresAt={data.expires_at} />
                </>
              ) : (
                t('billing.noActiveLicense')
              )}
            </CardDescription>
          </div>
          <LicenseStatusBlock status={status} />
        </CardHeader>
        <CardContent>
          {Array.isArray(data.enabled_features) && data.enabled_features.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {data.enabled_features.map((f) => (
                <span
                  key={f}
                  className="border-border bg-muted/60 text-foreground rounded-full border px-2.5 py-0.5 font-mono text-[10px]"
                >
                  {f}
                </span>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">{data.message || t('common.emptyValue')}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-lg">{t('billing.utilization')}</CardTitle>
          <CardDescription>{t('billing.utilizationHint')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <ActiveSeatsGauge
            /* Contract seats = named users + enrolled endpoints (S7 order form, seats.py). */
            activeUsers={data.utilization?.named_seats?.active ?? activeUsers}
            maxUsers={data.utilization?.named_seats?.max ?? maxUsers}
            unlicensed={status === 'MISSING' || status === 'EXPIRED' || status === 'INVALID' || status === 'UNVERIFIED'}
          />
          {data.utilization?.users && data.utilization?.endpoints ? (
            <p className="text-muted-foreground text-xs">
              {t('billing.seatsSplit', {
                users: `${data.utilization.users.active}/${data.utilization.users.max}`,
                endpoints: `${data.utilization.endpoints.active}/${data.utilization.endpoints.max}`,
              })}
            </p>
          ) : null}
          {data.grace_until ? (
            <p className="text-muted-foreground text-xs">
              {t('billing.graceUntil')}:{' '}
              <span className="text-foreground tabular-nums">
                {new Date(Number(data.grace_until) * 1000).toLocaleString()}
              </span>
            </p>
          ) : null}
        </CardContent>
      </Card>

      {Array.isArray(data.feature_catalogue) && data.feature_catalogue.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">{t('billing.catalogueTitle')}</CardTitle>
            <CardDescription>{t('billing.catalogueHint')}</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="space-y-2">
              {data.feature_catalogue.map((row) => {
                const stateKey =
                  row.state === 'included'
                    ? 'billing.stateIncluded'
                    : row.state === 'addon_active'
                      ? 'billing.stateAddon'
                      : 'billing.stateNotLicensed'
                return (
                  <li
                    key={row.id}
                    className="border-border flex flex-wrap items-center justify-between gap-2 border-b py-2 text-sm last:border-0"
                  >
                    <span className="text-foreground">{row.label || row.id}</span>
                    <span className="text-muted-foreground text-xs font-medium tracking-wide uppercase">
                      {t(stateKey)}
                    </span>
                  </li>
                )
              })}
            </ul>
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-lg">{t('billing.thisAppliance')}</CardTitle>
          <CardDescription>{t('billing.thisApplianceHint')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {data.appliance?.deployment_id ? (
            <p className="text-sm">
              {t('billing.deploymentId')}{' '}
              <span className="text-foreground font-mono text-xs">{data.appliance.deployment_id}</span>
            </p>
          ) : (
            <p className="text-muted-foreground text-sm">{t('common.emptyValue')}</p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={async () => {
                const { data: req } = await api.get('/admin/license/request')
                const blob = new Blob([JSON.stringify(req, null, 2)], { type: 'application/json' })
                const url = URL.createObjectURL(blob)
                const a = document.createElement('a')
                a.href = url
                a.download = `amastan-activation-request-${req.deployment_id || 'box'}.json`
                a.click()
                URL.revokeObjectURL(url)
              }}
            >
              {t('billing.downloadRequest')}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={async () => {
                const { data: rep } = await api.get('/admin/license/usage-report')
                const blob = new Blob([JSON.stringify(rep, null, 2)], { type: 'application/json' })
                const url = URL.createObjectURL(blob)
                const a = document.createElement('a')
                a.href = url
                a.download = `amastan-usage-report-${rep.report?.deployment_id || 'box'}.json`
                a.click()
                URL.revokeObjectURL(url)
              }}
            >
              {t('billing.downloadUsage')}
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-lg">{t('billing.activateTitle')}</CardTitle>
          <CardDescription>{t('billing.activateDescription')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {!isSuperadmin ? (
            <p className="text-muted-foreground text-sm">{t('billing.superadminRequired')}</p>
          ) : (
            <>
              <div className="space-y-2">
                <Label htmlFor="license-token">{t('billing.tokenLabel')}</Label>
                <textarea
                  id="license-token"
                  value={token}
                  onChange={(e) => {
                    setToken(e.target.value)
                    if (toastError) setToastError('')
                  }}
                  placeholder={t('billing.tokenPlaceholder')}
                  className="border-input bg-background min-h-[120px] w-full rounded-md border font-mono text-xs"
                  disabled={activateMut.isPending}
                />
              </div>
              <Button
                type="button"
                disabled={activateMut.isPending || token.trim().length < 32}
                onClick={() => activateMut.mutate()}
              >
                {activateMut.isPending ? (
                  <>
                    <Loader2Icon className="mr-2 size-4 animate-spin" />
                    {t('billing.verifying')}
                  </>
                ) : (
                  t('billing.activateLicense')
                )}
              </Button>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
