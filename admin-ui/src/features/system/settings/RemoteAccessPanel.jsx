import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { getAdminUiScheme, putAdminUiScheme } from '@/shared/lib/adminApi.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { SettingsLeaveGuard } from '../lib/SettingsLeaveGuard.jsx'
import R1RemoteAccess from './R1RemoteAccess.jsx'

const MODE_IDS = ['off', 'readonly', 'breakglass']

/**
 * Appliance SSH mode + Admin UI HTTPS scheme (admin). HTTP is a timed hatch.
 * R1 images (host agent profile "r1") get R1RemoteAccess instead.
 */
export default function RemoteAccessPanel() {
  const { t } = useTranslation()
  const toast = useToast()
  const qc = useQueryClient()
  const [currentPassword, setCurrentPassword] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [hours, setHours] = useState(2)
  const [hatchHours, setHatchHours] = useState(2)
  const [confirmHttps, setConfirmHttps] = useState(false)
  const [httpsStayError, setHttpsStayError] = useState('')

  const schemeQ = useQuery({
    queryKey: ['admin', 'preferences', 'admin-ui'],
    queryFn: getAdminUiScheme,
    staleTime: 0,
    refetchOnMount: 'always',
  })

  const applyScheme = useMutation({
    mutationFn: putAdminUiScheme,
    onSuccess: (data, variables) => {
      qc.invalidateQueries({ queryKey: ['admin', 'preferences', 'admin-ui'] })
      if (data?.ok === false) {
        setHttpsStayError(data?.error || t('settingsRemote.httpsErrorStay'))
        toast(t('settingsRemote.httpsErrorStay'))
        return
      }
      setHttpsStayError('')
      toast(t('settingsRemote.saved'))
      const next = data?.https_url
      if (
        variables?.scheme === 'https' &&
        variables?.confirm &&
        data?.https_serving &&
        next &&
        typeof window !== 'undefined'
      ) {
        window.location.assign(next)
      }
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })

  const modeQ = useQuery({
    queryKey: ['admin', 'preferences', 'ssh'],
    queryFn: async () => {
      const { data } = await api.get('/admin/preferences/ssh')
      return data
    },
    staleTime: 0,
    refetchOnMount: 'always',
  })

  const passwordSet = modeQ.isSuccess ? modeQ.data?.password_set === true : true

  const setMode = useMutation({
    mutationFn: async (mode) => {
      const body = { mode }
      if (mode === 'breakglass') body.hours = Number(hours) || 2
      const { data } = await api.put('/admin/preferences/ssh', body)
      return data
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'preferences', 'ssh'] })
      toast(t('settingsRemote.saved'))
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })

  const setPw = useMutation({
    mutationFn: async () => {
      const body = {
        password,
        confirm_password: confirmPassword,
      }
      if (passwordSet) body.current_password = currentPassword
      const { data } = await api.post('/admin/preferences/ssh/password', body)
      return data
    },
    onSuccess: () => {
      setCurrentPassword('')
      setPassword('')
      setConfirmPassword('')
      qc.invalidateQueries({ queryKey: ['admin', 'preferences', 'ssh'] })
      toast(t('settingsRemote.passwordSaved'))
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })

  const dirty = useMemo(
    () => password.length > 0 || confirmPassword.length > 0 || currentPassword.length > 0,
    [password, confirmPassword, currentPassword],
  )

  const current = modeQ.data?.mode || 'readonly'
  const confirmMismatch = confirmPassword.length > 0 && password !== confirmPassword
  const canRotate =
    password.length >= 8 &&
    password === confirmPassword &&
    (!passwordSet || currentPassword.length > 0) &&
    !setPw.isPending

  const modeLabel = (id) => t(`settingsRemote.modes.${id}.label`)
  const breakglassUntil = modeQ.data?.breakglass_expires_at
  const scheme = schemeQ.data?.scheme || 'http'
  const hatchUntil = schemeQ.data?.hatch_expires_at
  const cert = schemeQ.data?.cert || {}
  const mgmtHost = (() => {
    try {
      const raw = schemeQ.data?.https_url || schemeQ.data?.http_url || ''
      return raw ? new URL(raw).hostname : ''
    } catch {
      return ''
    }
  })()

  if (schemeQ.data?.profile === 'r1') {
    return <R1RemoteAccess status={schemeQ.data} />
  }

  return (
    <div className="space-y-4">
      <SettingsLeaveGuard
        dirty={dirty}
        changes={dirty ? [t('settingsRemote.passwordCardTitle')] : []}
      />
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('settingsRemote.httpsCardTitle')}</CardTitle>
          <CardDescription>{t('settingsRemote.httpsCardDescription')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {schemeQ.isError ? (
            <Alert variant="destructive">
              <AlertTitle>{t('settingsRemote.unavailableHttpsTitle')}</AlertTitle>
              <AlertDescription>{formatApiError(schemeQ.error)}</AlertDescription>
            </Alert>
          ) : null}
          <p className="text-sm">{t('settingsRemote.httpsCurrent', { scheme })}</p>
          {schemeQ.data?.https_serving ? (
            <p className="text-sm text-muted-foreground">{t('settingsRemote.httpsServing')}</p>
          ) : (
            <p className="text-sm text-muted-foreground">{t('settingsRemote.httpsNotServing')}</p>
          )}
          {cert.present ? (
            <p className="text-sm text-muted-foreground">
              {t('settingsRemote.httpsCert', {
                source: cert.source || 'ca-issued',
                days: cert.days_left ?? '—',
              })}
            </p>
          ) : (
            <p className="text-sm text-muted-foreground">{t('settingsRemote.httpsCertMissing')}</p>
          )}
          {scheme === 'https' && mgmtHost ? (
            <p className="text-sm text-muted-foreground">
              {t('settingsRemote.httpsRedirectHint', { host: mgmtHost })}
            </p>
          ) : null}
          {hatchUntil ? (
            <p className="text-sm">{t('settingsRemote.httpsHatchUntil', { until: hatchUntil })}</p>
          ) : null}
          {httpsStayError ? <p className="text-destructive text-xs">{httpsStayError}</p> : null}
          {scheme !== 'https' ? (
            <Button
              type="button"
              size="sm"
              disabled={applyScheme.isPending}
              onClick={() => setConfirmHttps(true)}
            >
              {t('settingsRemote.httpsApply')}
            </Button>
          ) : (
            <div className="space-y-3">
              <div>
                <p className="text-sm font-medium">{t('settingsRemote.httpsHatchTitle')}</p>
                <p className="text-muted-foreground text-xs">{t('settingsRemote.httpsHatchDescription')}</p>
              </div>
              <div className="flex flex-wrap items-end gap-2">
                <div>
                  <Label htmlFor="https-hatch-hours">{t('settingsRemote.httpsHatchHours')}</Label>
                  <Input
                    id="https-hatch-hours"
                    type="number"
                    min={0.25}
                    max={24}
                    step={0.25}
                    value={hatchHours}
                    onChange={(e) => setHatchHours(e.target.value)}
                    className="w-24"
                  />
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={applyScheme.isPending}
                  onClick={() => applyScheme.mutate({ hatch_hours: Number(hatchHours) || 2 })}
                >
                  {t('settingsRemote.httpsHatchApply')}
                </Button>
                {hatchUntil ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={applyScheme.isPending}
                    onClick={() => applyScheme.mutate({ scheme: 'https' })}
                  >
                    {t('settingsRemote.httpsHatchEnd')}
                  </Button>
                ) : null}
                {schemeQ.data?.https_url ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => window.location.assign(schemeQ.data.https_url)}
                  >
                    {t('settingsRemote.httpsOpen')}
                  </Button>
                ) : null}
              </div>
            </div>
          )}
          {applyScheme.isError ? (
            <p className="text-destructive text-xs">{formatApiError(applyScheme.error)}</p>
          ) : null}
        </CardContent>
      </Card>
      <Dialog
        open={confirmHttps}
        title={t('settingsRemote.httpsApplyConfirmTitle')}
        description={t('settingsRemote.httpsApplyConfirmBody')}
        confirmLabel={t('settingsRemote.httpsApply')}
        onClose={() => setConfirmHttps(false)}
        onConfirm={() => {
          setConfirmHttps(false)
          applyScheme.mutate({ scheme: 'https', confirm: true })
        }}
      />
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('settingsRemote.modeCardTitle')}</CardTitle>
          <CardDescription>{t('settingsRemote.modeCardDescription')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {modeQ.isError ? (
            <Alert variant="destructive">
              <AlertTitle>{t('settingsRemote.unavailableTitle')}</AlertTitle>
              <AlertDescription>{formatApiError(modeQ.error)}</AlertDescription>
            </Alert>
          ) : null}
          <p className="text-sm">
            {t('settingsRemote.currentMode', { mode: modeLabel(current) })}
            {breakglassUntil ? (
              <span className="text-muted-foreground">
                {' '}
                {t('settingsRemote.breakglassUntil', { until: breakglassUntil })}
              </span>
            ) : null}
          </p>
          <div className="flex flex-col gap-2">
            {MODE_IDS.map((id) => (
              <Button
                key={id}
                type="button"
                variant={current === id ? 'default' : 'outline'}
                size="sm"
                className="h-auto justify-start whitespace-normal py-2 text-start"
                disabled={setMode.isPending}
                onClick={() => setMode.mutate(id)}
              >
                <span>
                  <span className="font-medium">{modeLabel(id)}</span>
                  <span className="text-muted-foreground mt-0.5 block text-xs font-normal">
                    {t(`settingsRemote.modes.${id}.hint`)}
                  </span>
                </span>
              </Button>
            ))}
          </div>
          {current === 'breakglass' ? (
            <div className="flex items-end gap-2">
              <div>
                <Label htmlFor="bg-hours">{t('settingsRemote.breakglassHours')}</Label>
                <Input
                  id="bg-hours"
                  type="number"
                  min={1}
                  max={24}
                  value={hours}
                  onChange={(e) => setHours(e.target.value)}
                  className="w-24"
                />
              </div>
            </div>
          ) : null}
          {setMode.isError ? <p className="text-destructive text-xs">{formatApiError(setMode.error)}</p> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('settingsRemote.passwordCardTitle')}</CardTitle>
          <CardDescription>
            {passwordSet ? t('settingsRemote.passwordCardDescriptionSet') : t('settingsRemote.passwordCardDescriptionUnset')}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {passwordSet ? (
            <div className="max-w-sm">
              <Label htmlFor="op-pw-current">{t('settingsRemote.currentPassword')}</Label>
              <Input
                id="op-pw-current"
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
              />
            </div>
          ) : null}
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[12rem] flex-1">
              <Label htmlFor="op-pw">{t('settingsRemote.newPassword')}</Label>
              <Input
                id="op-pw"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <div className="min-w-[12rem] flex-1">
              <Label htmlFor="op-pw-confirm">{t('settingsRemote.confirmPassword')}</Label>
              <Input
                id="op-pw-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>
            <Button type="button" size="sm" disabled={!canRotate} onClick={() => setPw.mutate()}>
              {t('settingsRemote.rotatePassword')}
            </Button>
          </div>
          {confirmMismatch ? (
            <p className="text-destructive text-xs">{t('settingsRemote.passwordMismatch')}</p>
          ) : null}
          {setPw.isError ? <p className="text-destructive text-xs">{formatApiError(setPw.error)}</p> : null}
          {setPw.isSuccess ? <p className="text-xs text-green-700">{t('settingsRemote.passwordUpdated')}</p> : null}
        </CardContent>
      </Card>
    </div>
  )
}
