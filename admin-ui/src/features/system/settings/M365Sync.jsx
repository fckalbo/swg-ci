import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/** ME-5: read-only Microsoft 365 mailbox sync — new mail in the listed mailboxes gets its links checked. */
export default function M365Sync() {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['mail-sync'], queryFn: async () => (await api.get('/admin/mail/sync')).data, refetchInterval: 60_000 })
  const [form, setForm] = useState(null)
  const [secret, setSecret] = useState('')
  useEffect(() => {
    if (q.data && !form) {
      setForm({ tenant_id: q.data.tenant_id || '', client_id: q.data.client_id || '', mailboxes: (q.data.mailboxes || []).join('\n'), enabled: Boolean(q.data.enabled) })
    }
  }, [q.data, form])
  const done = () => qc.invalidateQueries({ queryKey: ['mail-sync'] })
  const save = useMutation({
    mutationFn: async () =>
      (await api.put('/admin/mail/sync', {
        ...form,
        mailboxes: form.mailboxes.split(/[\s,;]+/).filter(Boolean),
        ...(secret ? { client_secret: secret } : {}),
      })).data,
    onSuccess: () => {
      setSecret('')
      done()
    },
  })
  const test = useMutation({ mutationFn: async () => (await api.post('/admin/mail/sync/test', {}, { timeout: 45000 })).data })
  const run = useMutation({ mutationFn: async () => (await api.post('/admin/mail/sync/run', {}, { timeout: 125000 })).data, onSettled: done })
  if (!form) return null
  const ro = !isSuperadmin
  const boxes = q.data?.status?.mailboxes || {}

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('mailSettings.m365Title', 'Microsoft 365 mailboxes (read-only)')}</CardTitle>
        <CardDescription>
          {t('mailSettings.m365Hint', 'New mail in these mailboxes has its links checked, like journal mail. The mailboxes are never changed. Needs an Entra ID app with the application permission Mail.Read (admin consent).')}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3 sm:grid-cols-2">
        {!q.data?.inbound_enabled ? (
          <p className="text-muted-foreground text-xs sm:col-span-2">{t('mailSettings.m365InboundOff', 'Inbound mail is off on this appliance (FF_MAIL_ENGINE_INBOUND); settings can be saved but nothing is synced yet.')}</p>
        ) : null}
        <div className="space-y-1.5">
          <Label htmlFor="m365-tenant">{t('mailSettings.m365Tenant', 'Directory (tenant) ID')}</Label>
          <Input id="m365-tenant" value={form.tenant_id} disabled={ro} className="font-mono text-xs" onChange={(e) => setForm((f) => ({ ...f, tenant_id: e.target.value }))} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="m365-client">{t('mailSettings.m365Client', 'Application (client) ID')}</Label>
          <Input id="m365-client" value={form.client_id} disabled={ro} className="font-mono text-xs" onChange={(e) => setForm((f) => ({ ...f, client_id: e.target.value }))} />
        </div>
        <div className="space-y-1.5 sm:col-span-2">
          <Label htmlFor="m365-secret">{t('mailSettings.m365Secret', 'Client secret')}</Label>
          <Input id="m365-secret" type="password" autoComplete="new-password" value={secret} disabled={ro}
            placeholder={q.data?.secret_set ? t('mailSettings.passwordKeep', 'Saved — leave empty to keep') : ''} onChange={(e) => setSecret(e.target.value)} />
        </div>
        <div className="space-y-1.5 sm:col-span-2">
          <Label htmlFor="m365-boxes">{t('mailSettings.m365Boxes', 'Mailboxes (one per line)')}</Label>
          <textarea id="m365-boxes" rows={3} disabled={ro} className="border-input bg-background w-full rounded-md border px-3 py-2 font-mono text-xs"
            value={form.mailboxes} onChange={(e) => setForm((f) => ({ ...f, mailboxes: e.target.value }))} />
        </div>
        <label className="flex items-center gap-2 text-sm sm:col-span-2">
          <input type="checkbox" checked={form.enabled} disabled={ro} onChange={(e) => setForm((f) => ({ ...f, enabled: e.target.checked }))} />
          {t('mailSettings.m365Enabled', 'Sync every 2 minutes')}
        </label>
        <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
          {isSuperadmin ? (
            <Button type="button" disabled={save.isPending} onClick={() => save.mutate()}>
              {save.isPending ? t('notifPrefs.saving', 'Saving…') : t('notifPrefs.save', 'Save')}
            </Button>
          ) : null}
          <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
            {t('mailSettings.m365Test', 'Test connection')}
          </Button>
          {q.data?.enabled && q.data?.inbound_enabled ? (
            <Button type="button" variant="outline" disabled={run.isPending} onClick={() => run.mutate()}>
              {run.isPending ? t('mailSettings.m365Running', 'Syncing…') : t('mailSettings.m365Run', 'Sync now')}
            </Button>
          ) : null}
          {test.data ? (
            <span className={test.data.ok ? 'text-sm text-emerald-600' : 'text-destructive text-sm'}>
              {test.data.ok
                ? t('mailSettings.m365Ok', 'Connected — {{box}} can be read.', { box: test.data.mailbox })
                : t(`mailSettings.m365Reason.${test.data.reason}`, test.data.detail || test.data.reason)}
            </span>
          ) : null}
          {run.data?.ran ? <span className="text-muted-foreground text-sm">{t('mailSettings.m365Ran', '{{n}} new messages queued for checking.', { n: run.data.messages })}</span> : null}
          {[save.error, test.error, run.error].filter(Boolean).map((e, i) => (
            <span key={i} className="text-destructive text-sm">{formatApiError(e)}</span>
          ))}
        </div>
        {Object.keys(boxes).length ? (
          <ul className="text-muted-foreground space-y-0.5 text-xs sm:col-span-2">
            {Object.entries(boxes).map(([box, st]) => (
              <li key={box} className={st.ok ? '' : 'text-destructive'}>
                {box}: {st.ok ? t('mailSettings.m365BoxOk', 'last sync {{when}}, {{n}} new', { when: new Date(st.last).toLocaleTimeString(), n: st.new }) : st.error}
              </li>
            ))}
          </ul>
        ) : null}
      </CardContent>
    </Card>
  )
}
