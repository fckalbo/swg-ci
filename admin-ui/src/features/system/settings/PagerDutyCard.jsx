import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { getPagerDuty, removePagerDuty, savePagerDuty } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { looksLikePagerDutyKey, refusalCode } from './chatChannelText.js'

const QK = ['mail-pagerduty']
const REGIONS = ['us', 'eu']
const WAITING = new Set(['saved_waiting_for_alert_service', 'removed_waiting_for_alert_service'])
const selectClass = 'border-input bg-background h-9 rounded-md border px-2 text-sm'

/**
 * W9-5 §6.3: PagerDuty is sent by the alert service (Alertmanager, routing_key_file), never as a chat
 * channel, so there is one path and no double page. The card reads GET /admin/mail/pagerduty (admin):
 * the state comes from the server (the key file and what Alertmanager reports), "active" only when it
 * says so. A super admin saves the key (write-only: never answered, never kept in the field) with the
 * region, or removes it. The console never restarts the alert service (CTO Q12): the two waiting
 * states say the change applies at its next start and how support applies it now.
 * PagerDuty itself is checked in Lab G (W9-7); until then the card says it is not tested yet.
 */
export default function PagerDutyCard() {
  const { t } = useTranslation()
  const { isAdmin, isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: QK, queryFn: getPagerDuty, enabled: Boolean(isAdmin) })
  const [replacing, setReplacing] = useState(false)
  const [key, setKey] = useState('')
  const [region, setRegion] = useState(null)
  const [localError, setLocalError] = useState('')
  const [confirmRemove, setConfirmRemove] = useState(false)

  const st = q.data
  const regionValue = region ?? (REGIONS.includes(st?.region) ? st.region : 'us')
  const done = (data) => {
    setKey('')
    setRegion(null)
    setReplacing(false)
    setConfirmRemove(false)
    if (data) qc.setQueryData(QK, data)
    qc.invalidateQueries({ queryKey: QK })
  }
  const save = useMutation({ mutationFn: () => savePagerDuty(key.trim(), regionValue), onSuccess: done, onSettled: () => setKey('') })
  const remove = useMutation({ mutationFn: removePagerDuty, onSuccess: done })

  function onSave() {
    save.reset()
    if (!looksLikePagerDutyKey(key.trim())) {
      setKey('')
      setLocalError(t('mailSettings.pd.keyInvalid'))
      return
    }
    setLocalError('')
    save.mutate()
  }

  const errorText = (err) => (refusalCode(err) === 'not_valid' ? t('mailSettings.pd.keyInvalid') : formatApiError(err))
  const regionName = (r) => (REGIONS.includes(r) ? t(`mailSettings.pd.region.${r}`) : r)

  let body
  if (!isAdmin) {
    body = <p className="text-muted-foreground text-sm">{t('mailSettings.pd.adminOnly')}</p>
  } else if (q.isPending) {
    body = <Skeleton className="h-16 w-full" />
  } else if (q.isError) {
    body = (
      <div className="flex flex-wrap items-center gap-2">
        <p className="text-destructive text-sm">{formatApiError(q.error)}</p>
        <Button type="button" variant="outline" size="sm" onClick={() => q.refetch()}>
          {t('mailSettings.pd.checkAgain')}
        </Button>
      </div>
    )
  } else {
    const state = st?.state
    const waiting = WAITING.has(state)
    const showForm = isSuperadmin && state !== 'not_available' && (!st?.key_saved || replacing)
    body = (
      <>
        <div data-pd-state={state} className="space-y-1 rounded-md border px-3 py-2 text-sm">
          <p className="flex flex-wrap items-center gap-2">
            <span className="text-muted-foreground">{t('mailSettings.pd.status')}</span>
            <Badge variant={state === 'active' ? 'secondary' : state === 'alert_service_unreachable' ? 'destructive' : 'outline'}>
              {t(`mailSettings.pd.state.${state}`, { defaultValue: state })}
            </Badge>
          </p>
          <p>{t(`mailSettings.pd.meaning.${state}`, { defaultValue: '' })}</p>
          <p className="text-muted-foreground">{t(`mailSettings.pd.todo.${state}`, { defaultValue: '' })}</p>
          {state === 'active' && st?.notifications ? (
            <p>
              {t('mailSettings.pd.counts', { attempted: st.notifications.attempted ?? 0, failed: st.notifications.failed ?? 0 })}
            </p>
          ) : null}
          {state === 'active' ? <p className="text-muted-foreground text-xs">{t('mailSettings.pd.noLastResult')}</p> : null}
          {st?.key_saved && REGIONS.includes(st?.region) ? <p>{t('mailSettings.pd.regionNow', { region: regionName(st.region) })}</p> : null}
          {st?.key_saved && st?.region_loaded && st.region_loaded !== st.region && REGIONS.includes(st.region_loaded) ? (
            <p>{t('mailSettings.pd.regionLoaded', { region: regionName(st.region_loaded) })}</p>
          ) : null}
          {waiting ? <p className="text-muted-foreground text-xs">{t('mailSettings.pd.applyHelp')}</p> : null}
          {waiting || state === 'alert_service_unreachable' ? (
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Button type="button" variant="outline" size="sm" disabled={q.isFetching} onClick={() => q.refetch()}>
                {t('mailSettings.pd.checkAgain')}
              </Button>
              {waiting ? (
                <Link className="text-sm underline" to="/settings/remote-access">
                  {t('mailSettings.pd.openRemoteAccess')}
                </Link>
              ) : (
                <Link className="text-sm underline" to="/health">
                  {t('mailSettings.pd.openHealth')}
                </Link>
              )}
            </div>
          ) : null}
        </div>

        {state !== 'not_available' ? (
          <p data-pd-key-state className="text-sm">
            <span className="text-muted-foreground">{t('mailSettings.pd.keyLabel')}: </span>
            {st?.key_saved ? t('mailSettings.pd.keySaved') : t('mailSettings.pd.keyNotSaved')}
          </p>
        ) : null}

        {showForm ? (
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5 sm:col-span-2">
              <Label htmlFor="pd-key">{t('mailSettings.pd.keyLabel')}</Label>
              <Input
                id="pd-key"
                data-pd-key
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={key}
                onChange={(e) => {
                  setKey(e.target.value)
                  setLocalError('')
                }}
              />
              <p className="text-muted-foreground text-xs">{t('mailSettings.pd.keyHelp')}</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pd-region">{t('mailSettings.pd.regionLabel')}</Label>
              <select id="pd-region" data-pd-region className={selectClass} value={regionValue} onChange={(e) => setRegion(e.target.value)}>
                {REGIONS.map((r) => (
                  <option key={r} value={r}>
                    {t(`mailSettings.pd.region.${r}`)}
                  </option>
                ))}
              </select>
              <p className="text-muted-foreground text-xs">{t('mailSettings.pd.regionHelp')}</p>
            </div>
            <div className="flex flex-wrap gap-2 sm:col-span-3">
              <Button type="button" disabled={!key || save.isPending} onClick={onSave}>
                {t('mailSettings.pd.save')}
              </Button>
              {replacing ? (
                <Button type="button" variant="outline" disabled={save.isPending} onClick={() => done(null)}>
                  {t('mailSettings.pd.cancel')}
                </Button>
              ) : null}
            </div>
          </div>
        ) : null}

        {isSuperadmin && st?.key_saved && !replacing && state !== 'not_available' ? (
          confirmRemove ? (
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span>{t('mailSettings.pd.removeAsk')}</span>
              <Button type="button" variant="destructive" size="sm" disabled={remove.isPending} onClick={() => remove.mutate()}>
                {t('mailSettings.pd.removeConfirm')}
              </Button>
              <Button type="button" variant="outline" size="sm" disabled={remove.isPending} onClick={() => setConfirmRemove(false)}>
                {t('mailSettings.pd.cancel')}
              </Button>
            </div>
          ) : (
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setReplacing(true)}>
                {t('mailSettings.pd.replace')}
              </Button>
              <Button type="button" variant="ghost" size="sm" onClick={() => setConfirmRemove(true)}>
                {t('mailSettings.pd.remove')}
              </Button>
            </div>
          )
        ) : null}

        {!isSuperadmin ? <p className="text-muted-foreground text-xs">{t('mailSettings.pd.superOnly')}</p> : null}
        {localError || save.error || remove.error ? (
          <p data-pd-error className="text-destructive text-sm">
            {localError || errorText(save.error || remove.error)}
          </p>
        ) : null}
      </>
    )
  }

  return (
    <Card data-pd-card>
      <CardHeader>
        <CardTitle>{t('mailSettings.pd.title')}</CardTitle>
        <CardDescription>{t('mailSettings.pd.hint')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950">{t('mailSettings.pd.untested')}</p>
        {body}
      </CardContent>
    </Card>
  )
}
