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
import { getPagerDuty, removePagerDuty, savePagerDuty, testPagerDuty } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { failedPagesCount, looksLikePagerDutyKey, pagerDutyTestRefusal, refusalCode } from './chatChannelText.js'

const QK = ['mail-pagerduty']
const REGIONS = ['us', 'eu']
const WAITING = new Set(['saved_waiting_for_alert_service', 'removed_waiting_for_alert_service'])
const selectClass = 'border-input bg-background h-9 rounded-md border px-2 text-sm'

/**
 * W9-5b §3.2 (CTO Q-COPY): pages the alert service could not deliver since it started. Never "Last
 * page failed": it is a count, set back to 0 by a restart. null is "not known", never 0; 0 is
 * "every page was delivered"; above 0 the plural sentence, the reasons in plain words and what to do.
 */
function FailedPages({ st }) {
  const { t, i18n } = useTranslation()
  const n = failedPagesCount(st)
  const tried = st?.notifications?.attempted
  const byReason = st?.failed_pages_by_reason && typeof st.failed_pages_by_reason === 'object' ? st.failed_pages_by_reason : {}
  const reasons = Object.entries(byReason).filter(([, c]) => Number.isInteger(c) && c > 0)
  const reasonName = (code) =>
    i18n.exists(`mailSettings.pdPages.reason.${code}`)
      ? t(`mailSettings.pdPages.reason.${code}`)
      : t('mailSettings.pdPages.reasonOther', { code })
  return (
    <div data-pd-failed-pages data-pd-failed={n == null ? 'unknown' : String(n)} className="space-y-1 rounded-md border px-3 py-2 text-sm">
      <p className="font-medium">{t('mailSettings.pdPages.title')}</p>
      {n == null ? (
        <>
          <p data-pd-failed-sentence>{t('mailSettings.pdPages.unknown')}</p>
          <p className="text-muted-foreground">{t('mailSettings.pdPages.unknownWhy')}</p>
        </>
      ) : n === 0 ? (
        <p data-pd-failed-sentence>{t('mailSettings.pdPages.none')}</p>
      ) : (
        <>
          <p data-pd-failed-sentence className="text-destructive">
            {t('mailSettings.pdPages.failed', { count: n })}
          </p>
          {reasons.length ? (
            <>
              <p>{t('mailSettings.pdPages.reasonsTitle')}</p>
              <ul className="list-disc ps-5">
                {reasons.map(([code, c]) => (
                  <li key={code}>{t('mailSettings.pdPages.reasonCount', { reason: reasonName(code), count: c })}</li>
                ))}
              </ul>
            </>
          ) : null}
          <p className="text-muted-foreground">{t('mailSettings.pdPages.todo')}</p>
        </>
      )}
      {n != null && Number.isInteger(tried) ? <p>{t('mailSettings.pdPages.tried', { count: tried })}</p> : null}
      {n != null ? <p className="text-muted-foreground text-xs">{t('mailSettings.pdPages.restart')}</p> : null}
    </div>
  )
}

/**
 * W9-5b §3: one test page (POST /admin/mail/pagerduty/test, super admin), asked first. "Accepted"
 * only when the answer's result says so; every other reason in plain words; with every answer the
 * alert service state and what the test proves. A 409 (nothing sent) is said in plain words.
 */
function TestPageAnswer({ data, regionName }) {
  const { t, i18n } = useTranslation()
  const accepted = data?.result === 'accepted'
  const reason = data?.reason
  const reasonText =
    reason && i18n.exists(`mailSettings.pdTest.reason.${reason}`)
      ? t(`mailSettings.pdTest.reason.${reason}`)
      : t('mailSettings.pdTest.reasonOther', { code: reason || '?' })
  const resolve = data?.resolve?.result
  const serviceState = data?.alert_service?.state
  return (
    <div data-pd-test-result data-pd-test={accepted ? 'accepted' : 'not_accepted'} role="status" className="space-y-1 rounded-md border px-3 py-2 text-sm">
      {accepted ? (
        <>
          <p className="text-emerald-700">{t('mailSettings.pdTest.accepted')}</p>
          {resolve === 'accepted' ? <p>{t('mailSettings.pdTest.resolve.accepted')}</p> : null}
          {resolve === 'not_accepted' ? <p className="text-destructive">{t('mailSettings.pdTest.resolve.not_accepted')}</p> : null}
        </>
      ) : (
        <>
          <p className="text-destructive">{t('mailSettings.pdTest.notAccepted')}</p>
          <p>{reasonText}</p>
          {Number.isInteger(data?.http_status) ? (
            <p className="text-muted-foreground text-xs">{t('mailSettings.pdTest.httpStatus', { status: data.http_status })}</p>
          ) : null}
        </>
      )}
      {REGIONS.includes(data?.region) ? <p>{t('mailSettings.pdTest.region', { region: regionName(data.region) })}</p> : null}
      {serviceState && i18n.exists(`mailSettings.pd.state.${serviceState}`) ? (
        <p>{t('mailSettings.pdTest.alertService', { state: t(`mailSettings.pd.state.${serviceState}`) })}</p>
      ) : null}
      <p className="text-muted-foreground">{t('mailSettings.pdTest.proves')}</p>
    </div>
  )
}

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
  const [askTest, setAskTest] = useState(false)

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
  const test = useMutation({
    mutationFn: testPagerDuty,
    onMutate: () => setAskTest(false),
    onSuccess: (data) => {
      if (data?.alert_service && typeof data.alert_service === 'object' && data.alert_service.state) {
        qc.setQueryData(QK, data.alert_service)
      }
    },
    onError: (err) => {
      if (pagerDutyTestRefusal(err)) qc.invalidateQueries({ queryKey: QK })
    },
  })
  const testRefused = test.error ? pagerDutyTestRefusal(test.error) : ''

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
    // W9-5b: the newer read carries failed_pages (null or a count); it replaces the older counts line.
    const hasFailedPages = Boolean(st) && Object.prototype.hasOwnProperty.call(st, 'failed_pages')
    const showFailedPages = hasFailedPages && state !== 'not_available' && state !== 'not_configured'
    const canTest = st?.key_saved === true && state !== 'not_available'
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
          {state === 'active' && st?.notifications && !hasFailedPages ? (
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

        {showFailedPages ? <FailedPages st={st} /> : null}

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

        {canTest && isSuperadmin && !replacing ? (
          <div data-pd-test-section className="space-y-2">
            <p className="text-muted-foreground text-xs">{t('mailSettings.pdTest.testHelp')}</p>
            {askTest ? (
              <div data-pd-test-ask className="flex flex-wrap items-center gap-2 text-sm">
                <span>{t('mailSettings.pdTest.ask')}</span>
                <Button type="button" size="sm" disabled={test.isPending} onClick={() => test.mutate()}>
                  {t('mailSettings.pdTest.confirm')}
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => setAskTest(false)}>
                  {t('mailSettings.pdTest.cancel')}
                </Button>
              </div>
            ) : (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={test.isPending}
                onClick={() => {
                  test.reset()
                  setAskTest(true)
                }}
              >
                {t('mailSettings.pdTest.send')}
              </Button>
            )}
            {test.isPending ? (
              <p role="status" className="text-muted-foreground text-sm">
                {t('mailSettings.pdTest.sending')}
              </p>
            ) : null}
          </div>
        ) : null}
        {canTest && !isSuperadmin ? <p className="text-muted-foreground text-xs">{t('mailSettings.pdTest.superOnly')}</p> : null}
        {test.data && !test.isPending ? <TestPageAnswer data={test.data} regionName={regionName} /> : null}
        {testRefused ? (
          <p data-pd-test-refused role="status" className="text-sm">
            {t(`mailSettings.pdTest.refused.${testRefused}`, { defaultValue: t('mailSettings.pdTest.reasonOther', { code: testRefused }) })}
          </p>
        ) : null}
        {test.error && !testRefused ? (
          <p data-pd-test-error className="text-destructive text-sm">
            {formatApiError(test.error)}
          </p>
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
