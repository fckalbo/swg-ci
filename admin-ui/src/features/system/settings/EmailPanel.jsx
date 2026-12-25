import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { useEdition } from '@/app/EditionContext.jsx'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { getMailDeliveries, getMailStatus, saveMailSettings, sendTestMail } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import M365Sync from './M365Sync.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { SettingsLeaveGuard } from '../lib/SettingsLeaveGuard.jsx'
import { mailFieldsToCorrect } from './emailFormValidation.js'
import { chatReasonPhrase } from './chatChannelText.js'

const selectClass = 'border-input bg-background h-9 w-full rounded-md border px-2 text-sm'
const DEFAULT_PORT = { starttls: 587, ssl: 465, none: 25 }

/**
 * System › Settings › Email (mail engine, founder pack doc 21 §6): the customer's mail server for notifications
 * and reports, a test button and the delivery log. Password is write-only (never sent back).
 */
export default function EmailSettingsPanel() {
  const { t, i18n } = useTranslation()
  const { isSuperadmin } = useAuth()
  const { isModuleOn, moduleState } = useEdition()
  const qc = useQueryClient()
  const status = useQuery({ queryKey: ['mail-status'], queryFn: getMailStatus })
  // R3: effective module state, not the edition name or an FF env string.
  const mailModuleOn = typeof isModuleOn === 'function' ? isModuleOn('mail') : status.data?.enabled === true
  const mailAbsent = typeof moduleState === 'function' && moduleState('mail') === 'absent'
  const enabled = mailModuleOn && status.data?.enabled === true
  const deliveries = useQuery({
    queryKey: ['mail-deliveries'],
    queryFn: () => getMailDeliveries(50),
    enabled,
    refetchInterval: 30_000,
  })
  const [form, setForm] = useState(null)
  const [password, setPassword] = useState('')
  // W9-5 §5.1: the password is write-only. keep = send nothing; replace = send the typed one; remove = send ''.
  const [pwMode, setPwMode] = useState('keep')
  const [testTo, setTestTo] = useState('')

  useEffect(() => {
    const s = status.data?.settings
    if (s && !form) {
      setForm({ host: s.host || '', port: s.port || 587, security: s.security || 'starttls', username: s.username || '', from_addr: s.from_addr || '' })
    }
  }, [status.data, form])

  const toast = useToast()

  const save = useMutation({
    mutationFn: () =>
      saveMailSettings({
        ...form,
        ...(pwMode === 'replace' && password ? { password } : {}),
        ...(pwMode === 'remove' ? { password: '' } : {}),
      }),
    onSuccess: () => {
      setPassword('')
      setPwMode('keep')
      qc.invalidateQueries({ queryKey: ['mail-status'] })
      toast(t('settingsEmail.saved'))
    },
    onError: (err) => toast(t('healthPage.saveFailed', { detail: formatApiError(err) })),
  })
  const test = useMutation({
    mutationFn: () => sendTestMail(testTo),
    onSettled: () => qc.invalidateQueries({ queryKey: ['mail-deliveries'] }),
  })

  const serverSettings = status.data?.settings
  const baseline = useMemo(
    () =>
      serverSettings
        ? {
            host: serverSettings.host || '',
            port: serverSettings.port || 587,
            security: serverSettings.security || 'starttls',
            username: serverSettings.username || '',
            from_addr: serverSettings.from_addr || '',
          }
        : null,
    [serverSettings],
  )

  const passwordChange = (pwMode === 'replace' && password.length > 0) || pwMode === 'remove'

  const dirty = useMemo(() => {
    if (!baseline || !form) return passwordChange
    return (
      passwordChange ||
      form.host !== baseline.host ||
      form.port !== baseline.port ||
      form.security !== baseline.security ||
      form.username !== baseline.username ||
      form.from_addr !== baseline.from_addr
    )
  }, [baseline, form, passwordChange])

  const leaveChanges = useMemo(() => {
    if (!dirty || !baseline || !form) return []
    const out = []
    if (form.host !== baseline.host) out.push(t('mailSettings.host'))
    if (form.port !== baseline.port) out.push(t('mailSettings.port'))
    if (form.security !== baseline.security) out.push(t('mailSettings.security'))
    if (form.username !== baseline.username) out.push(t('mailSettings.user'))
    if (form.from_addr !== baseline.from_addr) out.push(t('mailSettings.from'))
    if (passwordChange) out.push(t('mailSettings.password'))
    return out
  }, [dirty, baseline, form, passwordChange, t])

  const invalidFields = useMemo(() => mailFieldsToCorrect(form), [form])
  // W9-5 §5.1: with Security "None" a user name or a new password would cross the network in clear;
  // the server refuses the save (422) and the send (clear_login_refused). Say it here, send nothing.
  const clearLogin = Boolean(
    form?.security === 'none' && (String(form?.username || '').trim() || (pwMode === 'replace' && password)),
  )

  async function saveAndLeave() {
    if (invalidFields.length || clearLogin) return
    await save.mutateAsync()
  }

  if (status.isLoading) return <Skeleton className="h-64 w-full" />
  if (status.error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{formatApiError(status.error)}</AlertDescription>
      </Alert>
    )
  }
  if (!enabled) {
    return (
      <Alert>
        <AlertDescription>
          {mailAbsent || !mailModuleOn
            ? t('mailSettings.off', 'Not in Lite — email notifications are not included in this edition.')
            : t('mailSettings.off', 'Not in Lite — email notifications are not included in this edition.')}
        </AlertDescription>
      </Alert>
    )
  }
  if (!form) return <Skeleton className="h-64 w-full" />

  const s = status.data.settings
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }))
  const ro = !isSuperadmin

  return (
    <div className="space-y-4">
      <SettingsLeaveGuard dirty={dirty} changes={leaveChanges} onSaveAndLeave={saveAndLeave} saving={save.isPending} />
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            {t('mailSettings.title', 'Mail server')}
            {s.configured ? (
              <Badge variant="secondary">{t('mailSettings.configured', 'Configured')}</Badge>
            ) : (
              <Badge variant="destructive">{t('mailSettings.notConfigured', 'Not set up')}</Badge>
            )}
          </CardTitle>
          <CardDescription>
            {t(
              'mailSettings.subtitle',
              'The appliance sends notifications and reports through your own mail service (an SMTP relay). It is not a mail server itself.',
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="ms-host">{t('mailSettings.host', 'Server')}</Label>
            <Input id="ms-host" value={form.host} disabled={ro} placeholder="smtp.example.com" onChange={set('host')} />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1.5">
              <Label htmlFor="ms-sec">{t('mailSettings.security', 'Security')}</Label>
              <select
                id="ms-sec"
                className={selectClass}
                value={form.security}
                disabled={ro}
                onChange={(e) => setForm((f) => ({ ...f, security: e.target.value, port: DEFAULT_PORT[e.target.value] }))}
              >
                <option value="starttls">STARTTLS</option>
                <option value="ssl">SSL/TLS</option>
                <option value="none">{t('mailSettings.none', 'None (lab only)')}</option>
              </select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ms-port">{t('mailSettings.port', 'Port')}</Label>
              <Input id="ms-port" type="number" value={form.port} disabled={ro} onChange={set('port')} />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ms-user">{t('mailSettings.user', 'User name')}</Label>
            <Input id="ms-user" value={form.username} disabled={ro} autoComplete="off" onChange={set('username')} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={pwMode === 'replace' ? 'ms-pass' : undefined}>{t('mailSettings.password', 'Password')}</Label>
            <p data-password-state={s.password_set ? 'set' : 'not-set'} className="text-sm">
              {s.password_set ? t('mailSettings.passwordSet') : t('mailSettings.passwordNotSet')}
              <span className="text-muted-foreground block text-xs">{t('mailSettings.passwordNeverShown')}</span>
            </p>
            {pwMode === 'replace' ? (
              <div className="flex gap-2">
                <Input
                  id="ms-pass"
                  type="password"
                  value={password}
                  autoComplete="new-password"
                  onChange={(e) => setPassword(e.target.value)}
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    setPassword('')
                    setPwMode('keep')
                  }}
                >
                  {t('mailSettings.passwordCancel')}
                </Button>
              </div>
            ) : pwMode === 'remove' ? (
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span>{t('mailSettings.passwordWillRemove')}</span>
                <Button type="button" variant="outline" size="sm" onClick={() => setPwMode('keep')}>
                  {t('mailSettings.passwordCancel')}
                </Button>
              </div>
            ) : !ro ? (
              <div className="flex flex-wrap gap-2">
                <Button type="button" variant="outline" size="sm" onClick={() => setPwMode('replace')}>
                  {t('mailSettings.passwordReplace')}
                </Button>
                {s.password_set ? (
                  <Button type="button" variant="ghost" size="sm" onClick={() => setPwMode('remove')}>
                    {t('mailSettings.passwordRemove')}
                  </Button>
                ) : null}
              </div>
            ) : null}
          </div>
          <div className="space-y-1.5 sm:col-span-2">
            <Label htmlFor="ms-from">{t('mailSettings.from', 'Send from')}</Label>
            <Input id="ms-from" type="email" value={form.from_addr} disabled={ro} placeholder="swg-alerts@company.com" onChange={set('from_addr')} />
          </div>
          {clearLogin ? (
            <p role="alert" className="text-destructive text-sm sm:col-span-2">
              {t('mailSettings.clearLogin')}
            </p>
          ) : null}
          {invalidFields.length > 0 ? (
            <p className="text-destructive text-sm sm:col-span-2">{t('settingsEmail.fieldsToCorrect', { count: invalidFields.length })}</p>
          ) : null}
          {isSuperadmin ? (
            <div className="flex items-center gap-3 sm:col-span-2">
              <Button onClick={() => save.mutate()} disabled={save.isPending || invalidFields.length > 0 || clearLogin}>
                {save.isPending ? t('notifPrefs.saving', 'Saving…') : t('notifPrefs.save', 'Save')}
              </Button>
              {save.isSuccess ? <span className="text-muted-foreground text-sm">{t('notifPrefs.saved', 'Saved')}</span> : null}
              {save.error ? <span className="text-destructive text-sm">{formatApiError(save.error)}</span> : null}
            </div>
          ) : (
            <p className="text-muted-foreground text-xs sm:col-span-2">{t('mailSettings.superOnly', 'Only a super admin can change the mail server.')}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('mailSettings.testTitle', 'Send a test email')}</CardTitle>
          <CardDescription>{t('mailSettings.testHint', 'Checks the connection end to end. The person who receives it confirms it arrived.')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Input className="max-w-sm" type="email" value={testTo} placeholder="you@company.com" onChange={(e) => setTestTo(e.target.value)} />
            <Button variant="outline" onClick={() => test.mutate()} disabled={!testTo || test.isPending}>
              {test.isPending ? t('mailSettings.sending', 'Sending…') : t('mailSettings.send', 'Send test')}
            </Button>
          </div>
          {test.data ? (
            test.data.status === 'sent' ? (
              <p className="text-sm text-emerald-600">{t('mailSettings.sent', 'Accepted by the mail server. Check the inbox.')}</p>
            ) : (
              <p className="text-destructive text-sm">
                {t(`mailSettings.reason.${test.data.reason}`, test.data.reason || 'failed')}
              </p>
            )
          ) : null}
          {test.error ? <p className="text-destructive text-sm">{formatApiError(test.error)}</p> : null}
        </CardContent>
      </Card>

      <M365Sync />

      <Card>
        <CardHeader>
          <CardTitle>{t('mailSettings.logTitle', 'Recent emails')}</CardTitle>
        </CardHeader>
        <CardContent>
          {deliveries.isLoading ? (
            <Skeleton className="h-24 w-full" />
          ) : (deliveries.data?.items || []).length === 0 ? (
            <p className="text-muted-foreground text-sm">{t('mailSettings.logEmpty', 'No email sent yet.')}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('mailSettings.colTime', 'Time')}</TableHead>
                  <TableHead>{t('mailSettings.colTo', 'To')}</TableHead>
                  <TableHead>{t('mailSettings.colSubject', 'Subject')}</TableHead>
                  <TableHead>{t('mailSettings.colStatus', 'Status')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {deliveries.data.items.map((d) => (
                  <TableRow key={d.id}>
                    <TableCell className="whitespace-nowrap text-xs">{d.created_at ? new Date(d.created_at).toLocaleString() : ''}</TableCell>
                    <TableCell className="text-xs">{(d.to || []).join(', ')}</TableCell>
                    <TableCell className="max-w-xs truncate text-xs">{d.subject}</TableCell>
                    <TableCell className="text-xs">
                      {d.status === 'sent' ? (
                        <Badge variant="secondary">{t('mailSettings.stSent', 'Sent')}</Badge>
                      ) : d.status === 'failed' || d.status === 'refused' ? (
                        <span className="text-destructive">
                          {/* W9-5: chat posts (kind chat / chat_test) share this log; their reasons are chat codes. */}
                          {String(d.kind || '').startsWith('chat')
                            ? chatReasonPhrase(t, i18n, d.reason)
                            : t(`mailSettings.reason.${d.reason}`, d.reason || 'failed')}
                        </span>
                      ) : (
                        d.status
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
