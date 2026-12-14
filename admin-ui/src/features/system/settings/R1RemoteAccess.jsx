import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { postSupportBundle, putAdminUiName } from '@/shared/lib/adminApi.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const LABEL_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/

/** Same rule as amastan-cli stackenv.ValidAdminName: DNS labels, ≤ 253 characters. */
export function validAdminName(raw) {
  const name = raw.trim().replace(/\.$/, '')
  if (name === '') return true
  if (name.length > 253) return false
  return name.split('.').every((label) => LABEL_RE.test(label))
}

const MAX_BUNDLE_BYTES = 8192

/**
 * Pick the support bundle pair from the files the customer chose: one .json
 * and one .sig. Returns { json, sig } or { error } (an i18n key).
 */
export function pickBundleFiles(files) {
  const list = [...(files || [])]
  const json = list.filter((f) => /\.json$/i.test(f.name))
  const sig = list.filter((f) => /\.sig$/i.test(f.name))
  if (json.length !== 1 || sig.length !== 1 || list.length !== 2) return { error: 'settingsRemote.r1.bundlePickTwo' }
  if (json[0].size > MAX_BUNDLE_BYTES || sig[0].size > 256) return { error: 'settingsRemote.r1.bundleTooLarge' }
  return { json: json[0], sig: sig[0] }
}

function normalize(raw) {
  return raw.trim().replace(/\.$/, '').toLowerCase()
}

/**
 * Remote access on an R1 appliance (host agent profile "r1"): the Admin UI is
 * HTTPS only, its name can be changed, and vendor support SSH can be closed.
 * There is no HTTP mode and no SSH password on R1.
 */
export default function R1RemoteAccess({ status }) {
  const { t } = useTranslation()
  const toast = useToast()
  const qc = useQueryClient()
  const { isSuperadmin } = useAuth()
  const current = status?.admin_name || ''
  const [name, setName] = useState(current)
  const [confirmName, setConfirmName] = useState(false)
  const [confirmClose, setConfirmClose] = useState(false)
  const [applied, setApplied] = useState(null)
  const [bundle, setBundle] = useState(null) // { json, sig } | { error }
  const [confirmBundle, setConfirmBundle] = useState(false)

  const sshQ = useQuery({
    queryKey: ['admin', 'preferences', 'ssh'],
    queryFn: async () => {
      const { data } = await api.get('/admin/preferences/ssh')
      return data
    },
    staleTime: 0,
    refetchOnMount: 'always',
  })

  const setNameM = useMutation({
    mutationFn: (value) => putAdminUiName(value),
    onSuccess: (data) => {
      if (data?.changed === false) {
        toast(t('settingsRemote.r1.nameUnchanged'))
        return
      }
      setApplied(data?.https_url || '')
      qc.invalidateQueries({ queryKey: ['admin', 'preferences', 'admin-ui'] })
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })

  const closeM = useMutation({
    mutationFn: async () => {
      const { data } = await api.put('/admin/preferences/ssh', { mode: 'off' })
      return data
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'preferences', 'ssh'] })
      toast(t('settingsRemote.r1.supportClosed'))
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })

  const bundleM = useMutation({
    mutationFn: async ({ json, sig }) => postSupportBundle(await json.text(), await sig.text()),
    onSuccess: () => {
      setBundle(null)
      qc.invalidateQueries({ queryKey: ['admin', 'preferences', 'ssh'] })
      toast(t('settingsRemote.r1.bundleOpened'))
    },
    onError: (err) => toast(t('settingsRemote.r1.bundleRefused', { detail: formatApiError(err) })),
  })

  const cert = status?.cert || {}
  const valid = validAdminName(name)
  const unchanged = normalize(name) === normalize(current)
  const running = status?.name_change?.running === true
  const lastError = status?.name_change?.error || ''
  const ssh = sshQ.data || {}

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('settingsRemote.r1.addressTitle')}</CardTitle>
          <CardDescription>{t('settingsRemote.r1.addressDescription')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm">
            {t('settingsRemote.r1.addressCurrent', { url: status?.https_url || '—' })}
          </p>
          <p className="text-sm text-muted-foreground">
            {status?.https_serving ? t('settingsRemote.httpsServing') : t('settingsRemote.r1.httpsNotServing')}
          </p>
          {cert.present ? (
            <p className="text-sm text-muted-foreground">
              {t('settingsRemote.httpsCert', { source: cert.source || 'ca-issued', days: cert.days_left ?? '—' })}
            </p>
          ) : (
            <p className="text-sm text-muted-foreground">{t('settingsRemote.httpsCertMissing')}</p>
          )}
          <div className="max-w-md space-y-1">
            <Label htmlFor="r1-admin-name">{t('settingsRemote.r1.nameLabel')}</Label>
            <div className="flex flex-wrap items-end gap-2">
              <Input
                id="r1-admin-name"
                value={name}
                maxLength={253}
                autoComplete="off"
                spellCheck={false}
                placeholder={status?.mgmt_ip || ''}
                disabled={!isSuperadmin || running || setNameM.isPending}
                onChange={(e) => setName(e.target.value)}
                className="min-w-[14rem] flex-1"
              />
              <Button
                type="button"
                size="sm"
                disabled={!isSuperadmin || !valid || unchanged || running || setNameM.isPending}
                onClick={() => setConfirmName(true)}
              >
                {t('settingsRemote.r1.nameApply')}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {t('settingsRemote.r1.nameHint', { ip: status?.mgmt_ip || '—' })}
            </p>
            {!valid ? <p className="text-destructive text-xs">{t('settingsRemote.r1.nameInvalid')}</p> : null}
            {!isSuperadmin ? (
              <p className="text-muted-foreground text-xs">{t('settingsRemote.r1.nameSuperadminOnly')}</p>
            ) : null}
          </div>
          {running ? <p className="text-sm">{t('settingsRemote.r1.nameRunning')}</p> : null}
          {lastError && !running ? (
            <p className="text-destructive text-xs">{t('settingsRemote.r1.nameFailed', { detail: lastError })}</p>
          ) : null}
          {applied !== null ? (
            <Alert>
              <AlertTitle>{t('settingsRemote.r1.nameAppliedTitle')}</AlertTitle>
              <AlertDescription>
                <p>{t('settingsRemote.r1.nameAppliedBody', { url: applied || '—' })}</p>
                {applied ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="mt-2"
                    onClick={() => window.location.assign(applied)}
                  >
                    {t('settingsRemote.r1.nameOpen')}
                  </Button>
                ) : null}
              </AlertDescription>
            </Alert>
          ) : null}
        </CardContent>
      </Card>
      <Dialog
        open={confirmName}
        title={t('settingsRemote.r1.nameConfirmTitle')}
        description={
          normalize(name)
            ? t('settingsRemote.r1.nameConfirmBody', { name: normalize(name) })
            : t('settingsRemote.r1.nameConfirmClearBody', { ip: status?.mgmt_ip || '—' })
        }
        confirmLabel={t('settingsRemote.r1.nameApply')}
        onClose={() => setConfirmName(false)}
        onConfirm={() => {
          setConfirmName(false)
          setNameM.mutate(normalize(name))
        }}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('settingsRemote.r1.supportTitle')}</CardTitle>
          <CardDescription>{t('settingsRemote.r1.supportDescription')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {sshQ.isError ? (
            <Alert variant="destructive">
              <AlertTitle>{t('settingsRemote.unavailableTitle')}</AlertTitle>
              <AlertDescription>{formatApiError(sshQ.error)}</AlertDescription>
            </Alert>
          ) : null}
          {sshQ.isSuccess ? (
            <p className="text-sm">
              {ssh.open
                ? t('settingsRemote.r1.supportOpen', {
                    until: ssh.breakglass_expires_at || '—',
                    caseId: ssh.case_id || '—',
                  })
                : t('settingsRemote.r1.supportClosedState')}
            </p>
          ) : null}
          {ssh.appliance_id ? (
            <p className="text-muted-foreground text-xs">
              {t('settingsRemote.r1.applianceId', { id: ssh.appliance_id })}
            </p>
          ) : null}
          {(ssh.warnings || []).map((w) => (
            <p key={w} className="text-xs text-amber-700">
              {w}
            </p>
          ))}
          {sshQ.isSuccess && !ssh.open ? (
            <div className="max-w-md space-y-1">
              <Label htmlFor="r1-support-bundle">{t('settingsRemote.r1.bundleLabel')}</Label>
              <p className="text-muted-foreground text-xs">{t('settingsRemote.r1.bundleHint')}</p>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  id="r1-support-bundle"
                  type="file"
                  multiple
                  accept=".json,.sig"
                  disabled={!isSuperadmin || bundleM.isPending}
                  onChange={(e) => setBundle(e.target.files?.length ? pickBundleFiles(e.target.files) : null)}
                  className="min-w-[14rem] flex-1"
                />
                <Button
                  type="button"
                  size="sm"
                  disabled={!isSuperadmin || !bundle?.json || bundleM.isPending}
                  onClick={() => setConfirmBundle(true)}
                >
                  {t('settingsRemote.r1.bundleOpen')}
                </Button>
              </div>
              {bundle?.error ? <p className="text-destructive text-xs">{t(bundle.error)}</p> : null}
              {bundle?.json ? (
                <p className="text-muted-foreground text-xs">
                  {t('settingsRemote.r1.bundleChosen', { json: bundle.json.name, sig: bundle.sig.name })}
                </p>
              ) : null}
              {bundleM.isPending ? <p className="text-sm">{t('settingsRemote.r1.bundleRunning')}</p> : null}
              {!isSuperadmin ? (
                <p className="text-muted-foreground text-xs">{t('settingsRemote.r1.bundleSuperadminOnly')}</p>
              ) : null}
            </div>
          ) : null}
          {ssh.open ? (
            <Button
              type="button"
              size="sm"
              variant="destructive"
              disabled={closeM.isPending}
              onClick={() => setConfirmClose(true)}
            >
              {t('settingsRemote.r1.supportClose')}
            </Button>
          ) : null}
        </CardContent>
      </Card>
      <Dialog
        open={confirmBundle}
        title={t('settingsRemote.r1.bundleConfirmTitle')}
        description={t('settingsRemote.r1.bundleConfirmBody', { ip: status?.mgmt_ip || '—' })}
        confirmLabel={t('settingsRemote.r1.bundleOpen')}
        onClose={() => setConfirmBundle(false)}
        onConfirm={() => {
          setConfirmBundle(false)
          if (bundle?.json) bundleM.mutate(bundle)
        }}
      />
      <Dialog
        open={confirmClose}
        danger
        title={t('settingsRemote.r1.supportCloseConfirmTitle')}
        description={t('settingsRemote.r1.supportCloseConfirmBody')}
        confirmLabel={t('settingsRemote.r1.supportClose')}
        onClose={() => setConfirmClose(false)}
        onConfirm={() => {
          setConfirmClose(false)
          closeM.mutate()
        }}
      />
    </div>
  )
}
