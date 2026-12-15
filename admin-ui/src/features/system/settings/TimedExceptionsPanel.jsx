import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/** W4-H r2: timed site exception — gateway scope is everyone only. */
export default function TimedExceptionsPanel() {
  const { t } = useTranslation()
  const toast = useToast()
  const qc = useQueryClient()
  const [domain, setDomain] = useState('')
  const [hours, setHours] = useState('24')
  const [requester, setRequester] = useState('')
  // Only "everyone" is offered; person/group would widen silently at the edge.
  const [scopeKind] = useState('everyone')

  const q = useQuery({
    queryKey: ['admin', 'identity', 'timed-exceptions'],
    queryFn: async () => (await api.get('/api/v1/admin/identity/timed-exceptions')).data,
    retry: false,
  })

  const grantMut = useMutation({
    mutationFn: async (body) => (await api.post('/api/v1/admin/identity/timed-exceptions', body)).data,
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ['admin', 'identity', 'timed-exceptions'] })
      setDomain('')
      toast?.success?.(t('settingsTimedExceptions.granted', { defaultValue: 'Timed exception granted' }))
      if (data?.mail?.status === 'not_sent') {
        toast?.info?.(String(data.mail.message || t('settingsTimedExceptions.mailNotSent', { defaultValue: 'Email not sent' })))
      }
    },
    onError: (err) => {
      toast?.error?.(formatApiError(err) || t('settingsTimedExceptions.grantFailed', { defaultValue: 'Could not grant' }))
    },
  })

  const revokeMut = useMutation({
    mutationFn: async (id) => (await api.delete(`/api/v1/admin/identity/timed-exceptions/${encodeURIComponent(id)}`)).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'identity', 'timed-exceptions'] })
      toast?.success?.(t('settingsTimedExceptions.revoked', { defaultValue: 'Timed exception revoked' }))
    },
    onError: (err) => {
      toast?.error?.(formatApiError(err) || t('settingsTimedExceptions.revokeFailed', { defaultValue: 'Could not revoke' }))
    },
  })

  if (q.isPending) return <State kind="skeleton" />
  if (q.isError) {
    return (
      <Notice tone="warning" title={t('settingsTimedExceptions.loadError', { defaultValue: 'Could not load timed exceptions' })}>
        {formatApiError(q.error)}
      </Notice>
    )
  }

  const honesty = q.data?.honesty || ''
  const refusal =
    q.data?.person_group_refusal ||
    t('settingsTimedExceptions.personGroupRefusal', {
      defaultValue:
        "This appliance cannot yet limit an exception to one person at the gateway; choose 'everyone' or use a group rule",
    })
  const rows = q.data?.exceptions || []

  function onGrant() {
    const h = Number(hours)
    if (!domain.trim() || !requester.trim()) return
    grantMut.mutate({
      scope_kind: scopeKind,
      scope: 'everyone',
      domain: domain.trim(),
      hours: Number.isFinite(h) && h >= 1 ? h : 24,
      requester_user_id: requester.trim(),
    })
  }

  return (
    <div className="flex flex-col gap-4">
      {honesty ? (
        <Notice tone="info" title={t('settingsTimedExceptions.honestyTitle', { defaultValue: 'Who this applies to' })}>
          {honesty}
        </Notice>
      ) : null}
      <Notice tone="info" title={t('settingsTimedExceptions.scopeTitle', { defaultValue: 'Scope' })}>
        {refusal}
      </Notice>

      <div className="flex flex-col gap-3 rounded-lg border border-seam bg-panel p-4">
        <label className="flex flex-col gap-1 text-sm text-ink">
          <span>{t('settingsTimedExceptions.scopeLabel', { defaultValue: 'Applies to' })}</span>
          <select
            className="rounded border border-seam bg-background px-2 py-1"
            value="everyone"
            disabled
            aria-label={t('settingsTimedExceptions.scopeEveryone', { defaultValue: 'everyone' })}
          >
            <option value="everyone">
              {t('settingsTimedExceptions.scopeEveryone', { defaultValue: 'everyone' })}
            </option>
          </select>
        </label>
        <label className="flex flex-col gap-1 text-sm text-ink">
          <span>{t('settingsTimedExceptions.domain', { defaultValue: 'Site (domain)' })}</span>
          <input
            className="rounded border border-seam bg-background px-2 py-1"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="needed.example"
          />
        </label>
        <label className="flex flex-col gap-1 text-sm text-ink">
          <span>{t('settingsTimedExceptions.hours', { defaultValue: 'Hours (default 24, max 720)' })}</span>
          <input
            type="number"
            min={1}
            max={720}
            className="w-32 rounded border border-seam bg-background px-2 py-1"
            value={hours}
            onChange={(e) => setHours(e.target.value)}
          />
        </label>
        <label className="flex flex-col gap-1 text-sm text-ink">
          <span>{t('settingsTimedExceptions.requester', { defaultValue: 'Requester (notice)' })}</span>
          <input
            className="rounded border border-seam bg-background px-2 py-1"
            value={requester}
            onChange={(e) => setRequester(e.target.value)}
            placeholder="alice@example.com"
          />
        </label>
        <div>
          <Button type="button" disabled={grantMut.isPending || !domain.trim() || !requester.trim()} onClick={onGrant}>
            {t('settingsTimedExceptions.grant', { defaultValue: 'Grant timed exception' })}
          </Button>
        </div>
      </div>

      <ul className="divide-y divide-seam rounded-lg border border-seam bg-panel">
        {rows.length === 0 ? (
          <li className="px-4 py-3 text-sm text-ink-slate">
            {t('settingsTimedExceptions.empty', { defaultValue: 'No active timed exceptions.' })}
          </li>
        ) : (
          rows.map((row) => (
            <li key={row.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <div>
                <p className="font-medium text-ink">{row.domain}</p>
                <p className="text-sm text-ink-slate">
                  {t('settingsTimedExceptions.rowMeta', {
                    scope: row.scope_kind || 'everyone',
                    expires: row.expires_at,
                    defaultValue: `${row.scope_kind || 'everyone'} · until ${row.expires_at}`,
                  })}
                </p>
              </div>
              <Button
                type="button"
                variant="secondary"
                disabled={revokeMut.isPending}
                onClick={() => revokeMut.mutate(row.id)}
              >
                {t('settingsTimedExceptions.revoke', { defaultValue: 'Revoke' })}
              </Button>
            </li>
          ))
        )}
      </ul>
    </div>
  )
}
