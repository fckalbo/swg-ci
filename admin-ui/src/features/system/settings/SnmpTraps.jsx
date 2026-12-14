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

/** ME-6: SNMP v2c traps to the customer's monitoring tool for System / Security problems. */
export default function SnmpTraps() {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['mail-snmp'], queryFn: async () => (await api.get('/admin/mail/snmp')).data })
  const [form, setForm] = useState(null)
  const [community, setCommunity] = useState('')
  useEffect(() => {
    if (q.data && !form) setForm({ host: q.data.host || '', port: q.data.port || 162, enabled: Boolean(q.data.enabled) })
  }, [q.data, form])
  const save = useMutation({
    mutationFn: async () => (await api.put('/admin/mail/snmp', { ...form, ...(community ? { community } : {}) })).data,
    onSuccess: () => {
      setCommunity('')
      qc.invalidateQueries({ queryKey: ['mail-snmp'] })
    },
  })
  const test = useMutation({
    mutationFn: async () => (await api.post('/admin/mail/snmp/test', {}, { timeout: 25000 })).data,
    onSettled: () => qc.invalidateQueries({ queryKey: ['mail-deliveries'] }),
  })
  if (!form) return null
  const ro = !isSuperadmin

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('mailSettings.snmpTitle', 'SNMP traps')}</CardTitle>
        <CardDescription>
          {t('mailSettings.snmpHint', 'Send System and Security problems as SNMP v2c traps to your monitoring tool (PRTG, Zabbix, Nagios…).')}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3 sm:grid-cols-3">
        <div className="space-y-1.5 sm:col-span-2">
          <Label htmlFor="snmp-host">{t('mailSettings.snmpHost', 'Trap receiver (IP or host name)')}</Label>
          <Input id="snmp-host" value={form.host} disabled={ro} placeholder="10.0.0.20" onChange={(e) => setForm((f) => ({ ...f, host: e.target.value }))} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="snmp-port">{t('mailSettings.port', 'Port')}</Label>
          <Input id="snmp-port" type="number" value={form.port} disabled={ro} onChange={(e) => setForm((f) => ({ ...f, port: e.target.value }))} />
        </div>
        <div className="space-y-1.5 sm:col-span-2">
          <Label htmlFor="snmp-community">{t('mailSettings.snmpCommunity', 'Community')}</Label>
          <Input
            id="snmp-community"
            type="password"
            autoComplete="new-password"
            value={community}
            disabled={ro}
            placeholder={q.data?.community_set ? t('mailSettings.passwordKeep', 'Saved — leave empty to keep') : ''}
            onChange={(e) => setCommunity(e.target.value)}
          />
        </div>
        <label className="flex items-end gap-2 pb-2 text-sm">
          <input type="checkbox" checked={form.enabled} disabled={ro} onChange={(e) => setForm((f) => ({ ...f, enabled: e.target.checked }))} />
          {t('mailSettings.snmpEnabled', 'Send traps')}
        </label>
        <div className="flex flex-wrap items-center gap-2 sm:col-span-3">
          {isSuperadmin ? (
            <Button type="button" disabled={save.isPending} onClick={() => save.mutate()}>
              {save.isPending ? t('notifPrefs.saving', 'Saving…') : t('notifPrefs.save', 'Save')}
            </Button>
          ) : null}
          {q.data?.host ? (
            <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
              {t('mailSettings.snmpTest', 'Send test trap')}
            </Button>
          ) : null}
          {test.data ? (
            <span className={test.data.status === 'sent' ? 'text-sm text-emerald-600' : 'text-destructive text-sm'}>
              {test.data.status === 'sent'
                ? t('mailSettings.snmpSent', 'Trap sent. Check your monitoring tool (traps are not acknowledged).')
                : t(`mailSettings.reason.${test.data.reason}`, test.data.reason || 'failed')}
            </span>
          ) : null}
          {[save.error, test.error].filter(Boolean).map((e, i) => (
            <span key={i} className="text-destructive text-sm">{formatApiError(e)}</span>
          ))}
        </div>
        <p className="text-muted-foreground text-[11px] sm:col-span-3">
          {t('mailSettings.snmpOid', 'Trap OID {{oid}}; fields .1 title, .2 severity, .3 category, .4 problem id, .5 state.', { oid: q.data?.trap_oid })}
        </p>
      </CardContent>
    </Card>
  )
}
